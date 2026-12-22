//! Minimal bounded native member-execution trace for differential comparison.
//!
//! Records fixed-shape integer events for Get/Call/Set operations with source-free value tags.
//! Bounded at 4096 events per handler run. Enabled by a Run-local flag.

use crate::vm::value::Value;

/// Maximum trace events per handler run.
pub(super) const MAX_TRACE_EVENTS: usize = 4096;

/// Event kind discriminant (V8 schema: Get=1, Call=2, Set=3).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub(super) enum EventKind {
    /// Property read (Get).
    Get = 1,
    /// Function call.
    Call = 2,
    /// Property write (Set).
    Set = 3,
}

/// A single trace event with fixed integer shape.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct TraceEvent {
    /// Monotonic sequence number within one handler run.
    pub seq: u32,
    /// Event kind.
    pub kind: EventKind,
    /// Target identifier (register index, field hash, or callee hash).
    pub target: u64,
    /// Key hash for member operations.
    pub keyhash: u64,
    /// Value tag (discriminant of Value enum).
    pub value: u8,
    /// Argument count for calls, 0 otherwise.
    pub argc: u8,
    /// Site identifier (0 for now, reserved for future use).
    pub site: u8,
}

/// Source-free value tag mapping.
pub(super) fn value_tag(value: &Value<'_>) -> u8 {
    match value {
        Value::Undefined => 0,
        Value::Null => 1,
        Value::Bool(_) => 2,
        Value::Number(_) => 3,
        Value::String(_) => 4,
        Value::Array(_) => 5,
        Value::Object(_) => 6,
        Value::Function(_) => 7,
        Value::Symbolic(_) => 8,
        Value::Machine => 9,
        Value::Registers => 10,
        Value::Program => 11,
        Value::Cells => 12,
        Value::Cell(_) => 13,
        Value::Namespace(_) => 14,
        Value::Set(_) => 15,
        Value::Map(_) => 16,
        Value::RegisterSlots(_) => 17,
        Value::Symbol(_) => 18,
        Value::Unavailable(_) => 19,
    }
}

/// FNV-1a 32-bit hash (identical to instrument.cjs).
pub(super) fn stable_hash(text: &str) -> u64 {
    const FNV_OFFSET: u32 = 0x811c9dc5;
    const FNV_PRIME: u32 = 0x01000193;

    let mut hash = FNV_OFFSET;
    for byte in text.bytes() {
        hash ^= byte as u32;
        hash = hash.wrapping_mul(FNV_PRIME);
    }
    hash as u64
}

/// Trace buffer for a single handler run.
#[derive(Debug, Default)]
pub(super) struct Trace {
    events: Vec<TraceEvent>,
    enabled: bool,
}

impl Trace {
    /// Creates a new trace with the given enabled state.
    pub(super) fn new(enabled: bool) -> Self {
        Self {
            events: Vec::with_capacity(if enabled { 64 } else { 0 }),
            enabled,
        }
    }

    /// Records a Get event.
    pub(super) fn get(&mut self, target: u64, keyhash: u64, value: u8) {
        self.push(EventKind::Get, target, keyhash, value, 0, 0);
    }

    /// Records a Set event.
    pub(super) fn set(&mut self, target: u64, keyhash: u64, value: u8) {
        self.push(EventKind::Set, target, keyhash, value, 0, 0);
    }

    /// Records a Call event.
    pub(super) fn call(&mut self, target: u64, keyhash: u64, value: u8, argc: u8) {
        self.push(EventKind::Call, target, keyhash, value, argc, 0);
    }

    fn push(&mut self, kind: EventKind, target: u64, keyhash: u64, value: u8, argc: u8, site: u8) {
        if !self.enabled || self.events.len() >= MAX_TRACE_EVENTS {
            return;
        }
        let seq = self.events.len() as u32;
        self.events.push(TraceEvent {
            seq,
            kind,
            target,
            keyhash,
            value,
            argc,
            site,
        });
    }

    /// Returns the recorded events.
    #[allow(dead_code)]
    pub(super) fn events(&self) -> &[TraceEvent] {
        &self.events
    }

    /// Returns whether tracing is enabled.
    pub(super) fn enabled(&self) -> bool {
        self.enabled
    }

    /// Returns a fixed-shape summary string for differential comparison.
    /// Format: seq:kind:target:keyhash:value:argc:site;
    #[allow(dead_code)]
    pub(super) fn summary(&self) -> String {
        use std::fmt::Write;
        let mut out = String::with_capacity(self.events.len() * 32);
        for event in &self.events {
            let _ = write!(
                out,
                "{}:{}:{}:{}:{}:{}:{};",
                event.seq,
                event.kind as u8,
                event.target,
                event.keyhash,
                event.value,
                event.argc,
                event.site
            );
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn event_shape() {
        let mut trace = Trace::new(true);
        trace.get(42, 100, 3);
        trace.call(50, 200, 7, 2);
        trace.set(42, 100, 4);

        let events = trace.events();
        assert_eq!(events.len(), 3);

        assert_eq!(events[0].seq, 0);
        assert_eq!(events[0].kind, EventKind::Get);
        assert_eq!(events[0].target, 42);
        assert_eq!(events[0].keyhash, 100);
        assert_eq!(events[0].value, 3);
        assert_eq!(events[0].argc, 0);
        assert_eq!(events[0].site, 0);

        assert_eq!(events[1].seq, 1);
        assert_eq!(events[1].kind, EventKind::Call);
        assert_eq!(events[1].target, 50);
        assert_eq!(events[1].keyhash, 200);
        assert_eq!(events[1].value, 7);
        assert_eq!(events[1].argc, 2);
        assert_eq!(events[1].site, 0);

        assert_eq!(events[2].seq, 2);
        assert_eq!(events[2].kind, EventKind::Set);
        assert_eq!(events[2].target, 42);
        assert_eq!(events[2].keyhash, 100);
        assert_eq!(events[2].value, 4);
        assert_eq!(events[2].argc, 0);
        assert_eq!(events[2].site, 0);
    }

    #[test]
    fn cap_at_4096() {
        let mut trace = Trace::new(true);
        for i in 0..5000 {
            trace.get(i as u64, 0, 0);
        }
        assert_eq!(trace.events().len(), MAX_TRACE_EVENTS);
        assert_eq!(trace.events().last().unwrap().seq, 4095);
    }

    #[test]
    fn disabled_trace_records_nothing() {
        let mut trace = Trace::new(false);
        trace.get(1, 2, 3);
        trace.call(4, 5, 6, 7);
        trace.set(8, 9, 10);
        assert!(trace.events().is_empty());
    }

    #[test]
    fn summary_format() {
        let mut trace = Trace::new(true);
        trace.get(10, 100, 3);
        trace.call(20, 200, 7, 2);
        trace.set(30, 300, 4);
        assert_eq!(
            trace.summary(),
            "0:1:10:100:3:0:0;1:2:20:200:7:2:0;2:3:30:300:4:0:0;"
        );
    }

    #[test]
    fn value_tags() {
        assert_eq!(value_tag(&Value::Undefined), 0);
        assert_eq!(value_tag(&Value::Null), 1);
        assert_eq!(value_tag(&Value::Bool(true)), 2);
        assert_eq!(value_tag(&Value::Number(42.0)), 3);
        assert_eq!(value_tag(&Value::Machine), 9);
        assert_eq!(value_tag(&Value::Registers), 10);
    }

    #[test]
    fn fnv1a_hash_deterministic() {
        let h1 = stable_hash("test_field");
        let h2 = stable_hash("test_field");
        assert_eq!(h1, h2);

        let h3 = stable_hash("other_field");
        assert_ne!(h1, h3);

        // Verify FNV-1a 32-bit known values
        assert_eq!(stable_hash(""), 0x811c9dc5);
        assert_eq!(stable_hash("a"), 0xe40c292c);
        assert_eq!(stable_hash("foobar"), 0xbf9cf968);
    }
}
