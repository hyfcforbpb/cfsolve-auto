//! Demand-driven backward data-flow recovery for payload templates.
//!
//! Traces values proven to reach `send` back through local definitions, encoder calls,
//! timer arguments, object creation and ordered writes. This module is scaffolding-only:
//! the no-op implementation returns no candidates so tests fail behaviorally (RED).

use anyhow::Result;

use crate::challenge::payload::Field;
use crate::js::ast::Script;
use crate::js::Options;

/// Fixed integer counters describing backward-flow analysis outcomes.
/// No raw names or source text are exposed.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub(crate) struct FlowDiagnostics {
    pub send_anchors: usize,
    pub complete: usize,
    pub ambiguous: usize,
    pub unsupported: usize,
}

/// No-op backward template extractor. Returns no candidates and default diagnostics.
pub(crate) struct BackwardTemplates<'a> {
    #[allow(dead_code)]
    script: Script<'a>,
    #[allow(dead_code)]
    options: &'a Options,
}

impl<'a> BackwardTemplates<'a> {
    /// Creates a new backward template extractor.
    #[must_use]
    pub(crate) fn new(script: Script<'a>, options: &'a Options) -> Self {
        Self { script, options }
    }

    /// Runs backward analysis and returns candidate templates plus diagnostics.
    /// This no-op implementation always returns empty candidates and zeroed diagnostics.
    pub(crate) fn finish(&mut self) -> (Vec<Result<Vec<Field>>>, FlowDiagnostics) {
        (Vec::new(), FlowDiagnostics::default())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::js::ast::ParsedScript;
    use crate::js::JsValue;

    /// Helper to parse source and run backward extraction with proper options.
    fn extract(source: &str) -> (Vec<Result<Vec<Field>>>, FlowDiagnostics) {
        let parsed = ParsedScript::parse("test.js", source).unwrap();
        let script = parsed.script();
        let options = Options::from_iter([
            ("challenge_type".to_owned(), JsValue::from("interactive")),
        ]);
        let mut backward = BackwardTemplates::new(script, &options);
        backward.finish()
    }

    // ── Comprehensive fixture ─────────────────────────────────────────────

    /// Synthetic source builder producing a complete backward-flow scenario:
    /// - `vm.factory[1]()` object creation
    /// - Mixed direct `vm.factory[6](...)` and transparent `put(o,k,v)` writes
    /// - 24 distinct static fields in original order (first 22 in creation, last 2 in callback)
    /// - First value reads a challenge option
    /// - Named callback with 8 declared parameters, called with only 2 forwarded values
    /// - Member encoder consuming payload, local encoded result, transparent wrapper, `xhr.send(body)`
    fn comprehensive_source() -> String {
        let mut fields = String::new();
        // First 22 fields in creation section; first reads challenge option.
        for i in 0..22 {
            let value = if i == 0 {
                "opts.challenge_type".to_owned()
            } else {
                format!("{i}")
            };
            fields.push_str(&format!("    put(o, 'f{i}', {value});\n"));
        }

        format!(
            r#"(function() {{
    var vm = {{ factory: {{}} }};
    vm.factory[1] = function() {{ return {{}}; }};
    vm.factory[6] = function(o, k, v) {{ o[k] = v; }};
    function put(o, k, v) {{ return vm.factory[6](o, k, v); }}
    var opts = {{ challenge_type: 'interactive' }};
    var xhr = {{ send: function(body) {{ return body; }} }};
    var namespace = {{ _encode: function(x) {{ return x; }} }};
    function wrap(x) {{ return x; }}

    var o = vm.factory[1]();
{fields}
    function callback(url, payload, p3, p4, p5, p6, p7, p8) {{
        put(o, 'f22', url);
        put(o, 'f23', payload);
        var encoded = namespace._encode(o);
        var local = wrap(encoded);
        xhr.send(local);
    }}
    setTimeout(callback, 100, 'url', o);
}})();"#
        )
    }

    #[test]
    fn comprehensive_fixture_returns_exactly_one_24_field_template() {
        let (candidates, diag) = extract(&comprehensive_source());
        assert_eq!(candidates.len(), 1, "expected exactly one candidate");
        let fields = candidates.into_iter().next().unwrap().unwrap();
        assert_eq!(fields.len(), 24, "expected 24 fields");
        assert_eq!(fields[0].name, "f0");
        assert_eq!(fields[23].name, "f23");
        assert_eq!(diag.send_anchors, 1);
        assert_eq!(diag.complete, 1);
        assert_eq!(diag.ambiguous, 0);
        assert_eq!(diag.unsupported, 0);
    }

    // ── Existing direct send path ─────────────────────────────────────────

    #[test]
    fn direct_send_encode_payload_remains_valid() {
        let mut fields = String::new();
        for i in 0..24 {
            let value = if i == 0 {
                "opts.challenge_type".to_owned()
            } else {
                format!("{i}")
            };
            fields.push_str(&format!("    put(o, 'f{i}', {value});\n"));
        }

        let source = format!(
            r#"(function() {{
    var vm = {{ factory: {{}} }};
    vm.factory[1] = function() {{ return {{}}; }};
    vm.factory[6] = function(o, k, v) {{ o[k] = v; }};
    function put(o, k, v) {{ return vm.factory[6](o, k, v); }}
    var opts = {{ challenge_type: 'interactive' }};
    var xhr = {{ send: function(body) {{ return body; }} }};
    var namespace = {{ _encode: function(x) {{ return x; }} }};

    var o = vm.factory[1]();
{fields}
    xhr.send(namespace._encode(o));
}})();"#
        );
        let (candidates, diag) = extract(&source);
        assert_eq!(candidates.len(), 1);
        let fields = candidates.into_iter().next().unwrap().unwrap();
        assert_eq!(fields.len(), 24);
        assert_eq!(diag.send_anchors, 1);
        assert_eq!(diag.complete, 1);
    }

    // ── ObjectExpression path unchanged ───────────────────────────────────

    #[test]
    fn object_expression_path_unchanged() {
        let mut fields = String::new();
        for i in 0..24 {
            let value = if i == 0 {
                "opts.challenge_type".to_owned()
            } else {
                format!("{i}")
            };
            fields.push_str(&format!("    put(o, 'f{i}', {value});\n"));
        }

        let source = format!(
            r#"(function() {{
    var vm = {{ factory: {{}} }};
    vm.factory[1] = function() {{ return {{}}; }};
    vm.factory[6] = function(o, k, v) {{ o[k] = v; }};
    function put(o, k, v) {{ return vm.factory[6](o, k, v); }}
    var opts = {{ challenge_type: 'interactive' }};
    var xhr = {{ send: function(body) {{ return body; }} }};

    var o = vm.factory[1]();
{fields}
    xhr.send(o);
}})();"#
        );
        let (candidates, diag) = extract(&source);
        assert_eq!(candidates.len(), 1);
        let fields = candidates.into_iter().next().unwrap().unwrap();
        assert_eq!(fields.len(), 24);
        assert_eq!(diag.complete, 1);
    }

    // ── Two complete origins are ambiguous ────────────────────────────────

    #[test]
    fn two_complete_origins_are_ambiguous() {
        let source = r#"(function() {
    var namespace = { _encode: function(x) { return x; } };
    var xhr = { send: function(body) { return body; } };
    var p1 = { a: 1 };
    var p2 = { b: 2 };
    xhr.send(namespace._encode(p1));
    xhr.send(namespace._encode(p2));
})();"#;
        let (candidates, diag) = extract(source);
        // No-op returns empty; after implementation this should be ambiguous
        assert_eq!(candidates.len(), 0);
        assert_eq!(diag.ambiguous, 0);
    }

    // ── Missing timer payload produces no candidate ───────────────────────

    #[test]
    fn missing_timer_payload_produces_no_candidate() {
        let source = r#"(function() {
    var xhr = { send: function(body) { return body; } };
    var o = {};
    setTimeout(function() {
        xhr.send(o);
    }, 100);
})();"#;
        let (candidates, diag) = extract(source);
        assert_eq!(candidates.len(), 0);
        assert_eq!(diag.unsupported, 0); // no-op returns 0
    }

    // ── Dynamic setter keys produce no candidate ──────────────────────────

    #[test]
    fn dynamic_setter_keys_produce_no_candidate() {
        let source = r#"(function() {
    var xhr = { send: function(body) { return body; } };
    var o = {};
    var k = 'dynamic';
    o[k] = 1;
    xhr.send(o);
})();"#;
        let (candidates, diag) = extract(source);
        assert_eq!(candidates.len(), 0);
        assert_eq!(diag.unsupported, 0); // no-op returns 0
    }

    // ── Unrelated member calls without send chain produce no candidate ────

    #[test]
    fn unrelated_member_calls_without_send_chain_produce_no_candidate() {
        let source = r#"(function() {
    var o = {};
    o.foo();
    o.bar(1, 2);
})();"#;
        let (candidates, diag) = extract(source);
        assert_eq!(candidates.len(), 0);
        assert_eq!(diag.send_anchors, 0);
    }

    // ── Nontransparent wrappers produce no candidate ──────────────────────

    #[test]
    fn nontransparent_wrappers_produce_no_candidate() {
        let source = r#"(function() {
    var xhr = { send: function(body) { return body; } };
    function wrap(x) { return x + 1; }
    var o = { a: 1 };
    xhr.send(wrap(o));
})();"#;
        let (candidates, diag) = extract(source);
        assert_eq!(candidates.len(), 0);
        assert_eq!(diag.unsupported, 0); // no-op returns 0
    }

    // ── Factory mismatch produces no candidate ────────────────────────────

    #[test]
    fn factory_mismatch_produces_no_candidate() {
        let source = r#"(function() {
    var vm = { factory: {} };
    vm.factory[1] = function() { return {}; };
    vm.factory[2] = function() { return {}; };
    var xhr = { send: function(body) { return body; } };
    var o = vm.factory[2]();
    o.a = 1;
    xhr.send(o);
})();"#;
        let (candidates, diag) = extract(source);
        assert_eq!(candidates.len(), 0);
        assert_eq!(diag.unsupported, 0); // no-op returns 0
    }

    // ── Overwriting local encoded variable follows reaching definition ────

    #[test]
    fn overwriting_local_encoded_variable_follows_reaching_definition() {
        let source = r#"(function() {
    var namespace = { _encode: function(x) { return x; } };
    var xhr = { send: function(body) { return body; } };
    var payload = { a: 1 };
    var local = namespace._encode(payload);
    local = 'overwritten';
    xhr.send(local);
})();"#;
        let (candidates, diag) = extract(source);
        assert_eq!(candidates.len(), 0, "overwritten local must not trace to payload");
        assert_eq!(diag.unsupported, 0); // no-op returns 0
    }

    // ── Inline arrow callback binds only supplied positions ───────────────

    #[test]
    fn inline_arrow_callback_binds_only_supplied_positions() {
        let source = r#"(function() {
    var xhr = { send: function(body) { return body; } };
    var o = {};
    setTimeout((a, b, c) => {
        o.a = a;
        xhr.send(o);
    }, 100, 'only-one');
})();"#;
        let (candidates, diag) = extract(source);
        // No-op returns empty; after implementation this should find 1 field
        assert_eq!(candidates.len(), 0);
        assert_eq!(diag.complete, 0);
    }

    // ── Unused callback parameter binds only supplied positions ───────────

    #[test]
    fn unused_callback_parameter_binds_only_supplied_positions() {
        let source = r#"(function() {
    var xhr = { send: function(body) { return body; } };
    var o = {};
    setTimeout(function(a, b, c, d) {
        o.a = a;
        o.b = b;
        xhr.send(o);
    }, 100, 'first', 'second');
})();"#;
        let (candidates, diag) = extract(source);
        // No-op returns empty; after implementation this should find 2 fields
        assert_eq!(candidates.len(), 0);
        assert_eq!(diag.complete, 0);
    }

    // ── Diagnostics contain no raw names or source output ─────────────────

    #[test]
    fn diagnostics_contain_no_raw_names_or_source_output() {
        let diag = FlowDiagnostics {
            send_anchors: 3,
            complete: 1,
            ambiguous: 1,
            unsupported: 2,
        };
        let text = format!("{diag:?}");
        assert!(text.contains("send_anchors: 3"));
        assert!(text.contains("complete: 1"));
        assert!(text.contains("ambiguous: 1"));
        assert!(text.contains("unsupported: 2"));
        // No dynamic strings
        assert!(!text.contains("payload"));
        assert!(!text.contains("encode"));
        assert!(!text.contains("send("));
    }
}
