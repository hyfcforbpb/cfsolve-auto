//! Tests for the minimal bounded native member-execution trace.

use crate::js::ast::ParsedScript;
use crate::vm::interpret::run::Run;
use crate::vm::session::Session;
use crate::vm::value::{Callable, Value};

#[test]
fn trace_disabled_by_default() {
    let parsed = ParsedScript::parse("t", "function f(x) { return x + 1; }")
        .expect("the source parses");
    let session = Session::empty(parsed.script());
    let run = Run::method(&session);
    assert!(!run.trace.enabled());
    assert!(run.trace.events().is_empty());
}

#[test]
fn trace_enabled_records_events() {
    let parsed = ParsedScript::parse("t", "function f(x) { return x + 1; }")
        .expect("the source parses");
    let session = Session::empty(parsed.script());
    let mut run = Run::method(&session);
    run.trace = crate::vm::interpret::trace::Trace::new(true);

    let function = Callable::Script {
        name: None,
        function: session.declared("f"),
        scope: None,
    };
    let result = run.invoke(&function, Value::Undefined, vec![Value::Number(5.0)]);
    assert!(result.is_ok());

    // The trace should have recorded the call event
    assert!(!run.trace.events().is_empty());
}

#[test]
fn normal_execution_unchanged_with_trace_disabled() {
    let source = "function f(a) { var b = a + 3; b *= 2; return b; }";
    let parsed = ParsedScript::parse("t", source).expect("the source parses");
    let session = Session::empty(parsed.script());
    let function = session.declared("f");

    let execute = |trace_enabled| {
        let mut run = Run::method(&session);
        run.trace = crate::vm::interpret::trace::Trace::new(trace_enabled);
        let result = run.invoke(
            &Callable::Script {
                name: None,
                function,
                scope: None,
            },
            Value::Number(0.0),
            vec![Value::Number(2.0)],
        );
        match result {
            Ok(value) => format!("{:?}", value.expr()),
            Err(_) => "error".to_string(),
        }
    };

    let without_trace = execute(false);
    let with_trace = execute(true);
    assert_eq!(without_trace, with_trace);
}

#[test]
fn trace_summary_format() {
    let parsed = ParsedScript::parse("t", "function f(x) { return x; }")
        .expect("the source parses");
    let session = Session::empty(parsed.script());
    let mut run = Run::method(&session);
    run.trace = crate::vm::interpret::trace::Trace::new(true);

    let function = Callable::Script {
        name: None,
        function: session.declared("f"),
        scope: None,
    };
    let _ = run.invoke(&function, Value::Undefined, vec![Value::Number(1.0)]);

    let summary = run.trace.summary();
    // Summary should be a semicolon-separated list of seq:kind:target:keyhash:value:argc:site
    if !summary.is_empty() {
        assert!(summary.ends_with(';'));
        let parts: Vec<_> = summary.trim_end_matches(';').split(';').collect();
        for part in parts {
            let fields: Vec<_> = part.split(':').collect();
            assert_eq!(fields.len(), 7, "each event has 7 fields");
        }
    }
}

#[test]
fn trace_string_charcodeat() {
    let source = "function f(s) { return s.charCodeAt(0); }";
    let parsed = ParsedScript::parse("t", source).expect("the source parses");
    let session = Session::empty(parsed.script());
    let mut run = Run::method(&session);
    run.trace = crate::vm::interpret::trace::Trace::new(true);

    let function = Callable::Script {
        name: None,
        function: session.declared("f"),
        scope: None,
    };
    let string = Value::string("hello");
    let result = run.invoke(&function, Value::Undefined, vec![string]);
    assert!(result.is_ok());

    // Should have Get event for charCodeAt and Call event
    let events = run.trace.events();
    assert!(events.len() >= 2);
    assert!(events.iter().any(|e| e.kind == crate::vm::interpret::trace::EventKind::Get));
    assert!(events.iter().any(|e| e.kind == crate::vm::interpret::trace::EventKind::Call));
}

#[test]
fn trace_string_fromcharcode() {
    let source = "function f(n) { return String.fromCharCode(n); }";
    let parsed = ParsedScript::parse("t", source).expect("the source parses");
    let session = Session::empty(parsed.script());
    let mut run = Run::method(&session);
    run.trace = crate::vm::interpret::trace::Trace::new(true);

    let function = Callable::Script {
        name: None,
        function: session.declared("f"),
        scope: None,
    };
    let result = run.invoke(&function, Value::Undefined, vec![Value::Number(65.0)]);
    assert!(result.is_ok());

    // Should have Get event for fromCharCode and Call event
    let events = run.trace.events();
    assert!(events.len() >= 2);
}

#[test]
fn trace_function_apply() {
    let source = "function add(a, b) { return a + b; } function f(fn, args) { return fn.apply(null, args); }";
    let parsed = ParsedScript::parse("t", source).expect("the source parses");
    let session = Session::empty(parsed.script());
    let mut run = Run::method(&session);
    run.trace = crate::vm::interpret::trace::Trace::new(true);

    let target = session.declared("add");
    let callee = Callable::Script {
        name: None,
        function: target,
        scope: None,
    };
    let function = Callable::Script {
        name: None,
        function: session.declared("f"),
        scope: None,
    };
    let args = Value::array(vec![Value::Number(1.0), Value::Number(2.0)]);
    let result = run.invoke(&function, Value::Undefined, vec![Value::function(callee), args]);
    assert!(result.is_ok());

    // Should have Get event for apply and Call event
    let events = run.trace.events();
    assert!(events.iter().any(|e| e.kind == crate::vm::interpret::trace::EventKind::Get));
}

#[test]
fn trace_array_push() {
    let source = "function f(arr) { arr.push(42); return arr.length; }";
    let parsed = ParsedScript::parse("t", source).expect("the source parses");
    let session = Session::empty(parsed.script());
    let mut run = Run::method(&session);
    run.trace = crate::vm::interpret::trace::Trace::new(true);

    let function = Callable::Script {
        name: None,
        function: session.declared("f"),
        scope: None,
    };
    let array = Value::array(vec![]);
    let result = run.invoke(&function, Value::Undefined, vec![array]);
    assert!(result.is_ok());

    // Should have Get event for push, Call event, Get event for length
    let events = run.trace.events();
    assert!(events.len() >= 3);
    let get_count = events.iter().filter(|e| e.kind == crate::vm::interpret::trace::EventKind::Get).count();
    assert!(get_count >= 2); // push and length
}

#[test]
fn trace_array_length() {
    let source = "function f(arr) { return arr.length; }";
    let parsed = ParsedScript::parse("t", source).expect("the source parses");
    let session = Session::empty(parsed.script());
    let mut run = Run::method(&session);
    run.trace = crate::vm::interpret::trace::Trace::new(true);

    let function = Callable::Script {
        name: None,
        function: session.declared("f"),
        scope: None,
    };
    let array = Value::array(vec![Value::Number(1.0), Value::Number(2.0)]);
    let result = run.invoke(&function, Value::Undefined, vec![array]);
    assert!(result.is_ok());

    // Should have Get event for length
    let events = run.trace.events();
    assert!(events.iter().any(|e| e.kind == crate::vm::interpret::trace::EventKind::Get));
}

#[test]
fn trace_error_path() {
    let source = "function f(x) { return x.undefinedProperty; }";
    let parsed = ParsedScript::parse("t", source).expect("the source parses");
    let session = Session::empty(parsed.script());
    let mut run = Run::method(&session);
    run.trace = crate::vm::interpret::trace::Trace::new(true);

    let function = Callable::Script {
        name: None,
        function: session.declared("f"),
        scope: None,
    };
    let result = run.invoke(&function, Value::Undefined, vec![Value::Number(42.0)]);
    assert!(result.is_err());

    // Should have recorded the error with value tag 255
    let events = run.trace.events();
    assert!(events.iter().any(|e| e.value == 255));
}
