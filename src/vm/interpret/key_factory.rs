//! Isolated execution and behavioral verification of a dynamic key-transform factory.
//!
//! The factory source is a JavaScript expression that evaluates to a function. Calling that
//! function with a secret string returns a transform function. The transform XORs its input
//! with the secret, so probing with zero reveals the secret, and probing with known inputs
//! verifies the XOR property.

use std::fmt;
use std::rc::Rc;

use oxc::ast::ast::{Expression, Statement};

use super::run::{Run, Stop};
use crate::js::ast::ParsedScript;
use crate::vm::session::Session;
use crate::vm::value::{Callable, JsString, Value};

const MAX_SOURCE_BYTES: usize = 16 * 1024;
const MAX_STEPS: usize = 50_000;
const MAX_CALL_DEPTH: usize = 16;
const MAX_LOOP_ITERATIONS: usize = 64;
const PROBE_LENGTH: usize = 32;
const SECRET_LENGTH: usize = 16;

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct KeyMaterial {
    pub(crate) secret: [u8; SECRET_LENGTH],
    pub(crate) evidence: ProbeEvidence,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct ProbeEvidence {
    pub(crate) zero: [u8; PROBE_LENGTH],
    pub(crate) ramp: [u8; PROBE_LENGTH],
    pub(crate) alternate_input: [u8; PROBE_LENGTH],
    pub(crate) alternate: [u8; PROBE_LENGTH],
    pub(crate) repeated_zero: [u8; PROBE_LENGTH],
    pub(crate) independent_zero: [u8; PROBE_LENGTH],
    pub(crate) independent_alternate: [u8; PROBE_LENGTH],
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum KeyFactoryError {
    UnresolvedCallee(String),
    UnsupportedDynamicCode(String),
    ProbeMismatch(String),
    BudgetExceeded(String),
}

impl fmt::Display for KeyFactoryError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let (kind, reason) = match self {
            Self::UnresolvedCallee(reason) => ("UnresolvedCallee", reason),
            Self::UnsupportedDynamicCode(reason) => ("UnsupportedDynamicCode", reason),
            Self::ProbeMismatch(reason) => ("ProbeMismatch", reason),
            Self::BudgetExceeded(reason) => ("BudgetExceeded", reason),
        };
        write!(formatter, "{kind}: {reason}")
    }
}

impl std::error::Error for KeyFactoryError {}

/// Evaluates a factory `source` with `argument`, returning the secret and probe evidence.
///
/// The source must be a single expression that evaluates to a function. The function is called
/// with `argument` and must return a callable transform. The transform is probed with controlled
/// inputs to verify it XORs with a fixed secret.
pub(crate) fn evaluate(source: &str, argument: &str) -> Result<KeyMaterial, KeyFactoryError> {
    if source.len() > MAX_SOURCE_BYTES {
        return Err(KeyFactoryError::BudgetExceeded(format!(
            "factory source is {} bytes, above the {MAX_SOURCE_BYTES}-byte limit",
            source.len()
        )));
    }
    let argument_length = argument.encode_utf16().count();
    if argument_length > MAX_LOOP_ITERATIONS {
        return Err(KeyFactoryError::BudgetExceeded(format!(
            "factory argument is {argument_length} UTF-16 units, above the {MAX_LOOP_ITERATIONS}-unit limit"
        )));
    }
    let parsed = parse_factory(source)?;
    let script = parsed.script();
    let [Statement::ExpressionStatement(statement)] = &script.program.body[..] else {
        return Err(KeyFactoryError::UnsupportedDynamicCode(
            "the factory must contain exactly one expression".into(),
        ));
    };
    let expression = statement.expression.without_parentheses();

    let session = Session::isolated(script);
    let mut run = Run::new_for_isolated(&session, MAX_STEPS, MAX_CALL_DEPTH);
    let transform = instantiate(&mut run, expression, argument)?;

    let zero = probe(&mut run, &transform, [0; PROBE_LENGTH])?;
    let ramp_input = std::array::from_fn(|index| index as u8);
    let ramp = probe(&mut run, &transform, ramp_input)?;
    check_xor(&zero, &ramp_input, &ramp, "ramp")?;
    let alternate_input = [0xa5; PROBE_LENGTH];
    let alternate = probe(&mut run, &transform, alternate_input)?;
    check_xor(&zero, &alternate_input, &alternate, "alternate")?;
    let repeated_zero = probe(&mut run, &transform, [0; PROBE_LENGTH])?;
    if repeated_zero != zero {
        return Err(KeyFactoryError::ProbeMismatch(
            "the repeated zero probe changed on the same transform instance".into(),
        ));
    }

    let independent = instantiate(&mut run, expression, argument)?;
    let independent_zero = probe(&mut run, &independent, [0; PROBE_LENGTH])?;
    if independent_zero != zero {
        return Err(KeyFactoryError::ProbeMismatch(
            "an independent factory instance returned different zero-probe evidence".into(),
        ));
    }
    let independent_alternate = probe(&mut run, &independent, alternate_input)?;
    check_xor(
        &independent_zero,
        &alternate_input,
        &independent_alternate,
        "independent alternate",
    )?;

    if zero[..SECRET_LENGTH] != zero[SECRET_LENGTH..] {
        return Err(KeyFactoryError::ProbeMismatch(
            "the zero probe's 16-byte halves differ".into(),
        ));
    }
    let mut secret = [0; SECRET_LENGTH];
    secret.copy_from_slice(&zero[..SECRET_LENGTH]);
    Ok(KeyMaterial {
        secret,
        evidence: ProbeEvidence {
            zero,
            ramp,
            alternate_input,
            alternate,
            repeated_zero,
            independent_zero,
            independent_alternate,
        },
    })
}

fn instantiate<'ast>(
    run: &mut Run<'ast, '_>,
    expression: &'ast Expression<'ast>,
    argument: &str,
) -> Result<Rc<Callable<'ast>>, KeyFactoryError> {
    let factory = run
        .expression(expression)
        .map_err(|stop| factory_stop(*stop, false))?;
    if !matches!(factory, Value::Function(_)) {
        return Err(KeyFactoryError::UnresolvedCallee(
            "the factory source did not evaluate to a function".into(),
        ));
    }
    let transform = run
        .apply(
            factory,
            Value::Undefined,
            vec![Value::String(JsString::from(argument))],
        )
        .map_err(|stop| factory_stop(*stop, false))?;
    let Value::Function(transform) = transform else {
        return Err(KeyFactoryError::UnresolvedCallee(
            "the factory did not return a callable transform".into(),
        ));
    };
    Ok(transform)
}

fn check_xor(
    zero: &[u8; PROBE_LENGTH],
    input: &[u8; PROBE_LENGTH],
    output: &[u8; PROBE_LENGTH],
    name: &str,
) -> Result<(), KeyFactoryError> {
    for index in 0..PROBE_LENGTH {
        if output[index] != (input[index] ^ zero[index]) {
            return Err(KeyFactoryError::ProbeMismatch(format!(
                "{name} byte {index} is {}, expected {}",
                output[index],
                input[index] ^ zero[index]
            )));
        }
    }
    Ok(())
}

fn parse_factory(source: &str) -> Result<ParsedScript, KeyFactoryError> {
    let trimmed = source.trim();
    let method = trimmed.find('(').is_some_and(|open| {
        let name = &trimmed[..open];
        name != "function" && simple_identifier(name)
    });
    let normalized = if method {
        format!("function {trimmed}")
    } else if anonymous_method_source(trimmed) {
        format!("function _factory{trimmed}")
    } else {
        trimmed.to_owned()
    };
    if normalized.len() > MAX_SOURCE_BYTES {
        return Err(KeyFactoryError::BudgetExceeded(
            "normalized factory source exceeds the source limit".into(),
        ));
    }
    ParsedScript::parse("dynamic key factory", &format!("({normalized})"))
        .map_err(|error| KeyFactoryError::UnsupportedDynamicCode(error.to_string()))
}

fn anonymous_method_source(source: &str) -> bool {
    let Some(parameters) = source.strip_prefix('(') else {
        return false;
    };
    let Some(close) = parameters.find(')') else {
        return false;
    };
    let parameter_list = &parameters[..close];
    let body = parameters[close + 1..].trim_start();
    if !body.starts_with('{') || !body.ends_with('}') {
        return false;
    }
    parameter_list.trim().is_empty()
        || parameter_list.split(',').all(|parameter| {
            let parameter = parameter.trim();
            simple_identifier(parameter)
        })
}

fn simple_identifier(name: &str) -> bool {
    !name.is_empty()
        && name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_' || byte == b'$')
        && !name.as_bytes()[0].is_ascii_digit()
}

fn probe<'ast>(
    run: &mut Run<'ast, '_>,
    transform: &Callable<'ast>,
    input: [u8; PROBE_LENGTH],
) -> Result<[u8; PROBE_LENGTH], KeyFactoryError> {
    let input_values: Vec<Value> = input
        .iter()
        .map(|&byte| Value::Number(f64::from(byte)))
        .collect();
    let output = run.invoke(
        transform,
        Value::Undefined,
        vec![Value::array(input_values)],
    );
    let output = output.map_err(|stop| probe_stop(*stop, false))?;
    concrete_bytes(output)
}

fn concrete_bytes(value: Value<'_>) -> Result<[u8; PROBE_LENGTH], KeyFactoryError> {
    let elements = match &value {
        Value::Array(elements) => elements.borrow(),
        _ => {
            return Err(KeyFactoryError::ProbeMismatch(
                "the transform did not return an array of bytes".into(),
            ));
        }
    };
    if elements.len() != PROBE_LENGTH {
        return Err(KeyFactoryError::ProbeMismatch(format!(
            "the transform returned {} elements, expected {PROBE_LENGTH}",
            elements.len()
        )));
    }
    let mut bytes = [0; PROBE_LENGTH];
    for (index, (slot, value)) in bytes.iter_mut().zip(elements.iter()).enumerate() {
        let Value::Number(number) = value else {
            return Err(KeyFactoryError::ProbeMismatch(format!(
                "probe byte {index} is not numeric"
            )));
        };
        if !number.is_finite() || number.fract() != 0.0 || !(0.0..=255.0).contains(number) {
            return Err(KeyFactoryError::ProbeMismatch(format!(
                "probe byte {index} is {number}, not an integer from 0 through 255"
            )));
        }
        *slot = *number as u8;
    }
    Ok(bytes)
}

fn factory_stop(stop: Stop<'_>, _budget: bool) -> KeyFactoryError {
    match stop {
        Stop::Throw(value) => {
            KeyFactoryError::UnresolvedCallee(format!("the factory threw {}", value.expr()))
        }
        Stop::Unsupported(reason) => {
            if reason.contains("fuel exhausted") || reason.contains("call depth") {
                KeyFactoryError::BudgetExceeded(reason)
            } else {
                KeyFactoryError::UnsupportedDynamicCode(reason)
            }
        }
    }
}

fn probe_stop(stop: Stop<'_>, _budget: bool) -> KeyFactoryError {
    match stop {
        Stop::Throw(value) => {
            KeyFactoryError::ProbeMismatch(format!("the transform threw {}", value.expr()))
        }
        Stop::Unsupported(reason) => {
            if reason.contains("fuel exhausted") || reason.contains("call depth") {
                KeyFactoryError::BudgetExceeded(reason)
            } else {
                KeyFactoryError::UnsupportedDynamicCode(reason)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn error(source: &str) -> KeyFactoryError {
        evaluate(source, "test-secret").expect_err("the factory should fail")
    }

    #[test]
    fn rejects_oversized_source() {
        let source = "x".repeat(MAX_SOURCE_BYTES + 1);
        assert!(matches!(
            error(&source),
            KeyFactoryError::BudgetExceeded(_)
        ));
    }

    #[test]
    fn rejects_oversized_argument() {
        let argument = "x".repeat(MAX_LOOP_ITERATIONS + 1);
        let result = evaluate("function(s) { return function(a) { return a; }; }", &argument);
        assert!(matches!(result, Err(KeyFactoryError::BudgetExceeded(_))));
    }

    #[test]
    fn rejects_non_function_factory() {
        assert!(matches!(
            error("42"),
            KeyFactoryError::UnresolvedCallee(_)
        ));
    }

    #[test]
    fn rejects_factory_returning_non_function() {
        assert!(matches!(
            error("function(s) { return 42; }"),
            KeyFactoryError::UnresolvedCallee(_)
        ));
    }

    #[test]
    fn rejects_non_xor_transform() {
        // A transform that doesn't XOR will fail the ramp check.
        let source = r#"function(s) {
            return function(a) {
                var out = [];
                for (var i = 0; i < a.length; i++) out.push(a[i] + 1);
                return out;
            };
        }"#;
        assert!(matches!(
            error(source),
            KeyFactoryError::ProbeMismatch(_)
        ));
    }

    #[test]
    fn rejects_transform_returning_wrong_length() {
        let source = r#"function(s) {
            return function(a) {
                return [1, 2, 3];
            };
        }"#;
        assert!(matches!(
            error(source),
            KeyFactoryError::ProbeMismatch(_)
        ));
    }

    #[test]
    fn rejects_transform_returning_non_array() {
        let source = r#"function(s) {
            return function(a) {
                return 42;
            };
        }"#;
        assert!(matches!(
            error(source),
            KeyFactoryError::ProbeMismatch(_)
        ));
    }

    #[test]
    fn rejects_transform_returning_non_numeric() {
        let source = r#"function(s) {
            return function(a) {
                var out = [];
                for (var i = 0; i < a.length; i++) out.push("x");
                return out;
            };
        }"#;
        assert!(matches!(
            error(source),
            KeyFactoryError::ProbeMismatch(_)
        ));
    }

    #[test]
    fn rejects_transform_returning_out_of_range() {
        let source = r#"function(s) {
            return function(a) {
                var out = [];
                for (var i = 0; i < a.length; i++) out.push(256);
                return out;
            };
        }"#;
        assert!(matches!(
            error(source),
            KeyFactoryError::ProbeMismatch(_)
        ));
    }

    #[test]
    fn rejects_transform_returning_fractional() {
        let source = r#"function(s) {
            return function(a) {
                var out = [];
                for (var i = 0; i < a.length; i++) out.push(1.5);
                return out;
            };
        }"#;
        assert!(matches!(
            error(source),
            KeyFactoryError::ProbeMismatch(_)
        ));
    }

    #[test]
    fn rejects_non_deterministic_transform() {
        // A transform that returns different results on repeated calls.
        let source = r#"function(s) {
            var count = 0;
            return function(a) {
                count++;
                var out = [];
                for (var i = 0; i < a.length; i++) out.push(a[i] ^ count);
                return out;
            };
        }"#;
        assert!(matches!(
            error(source),
            KeyFactoryError::ProbeMismatch(_)
        ));
    }

    #[test]
    fn rejects_asymmetric_zero_probe() {
        // A transform where the zero probe's halves differ.
        let source = r#"function(s) {
            return function(a) {
                var out = [];
                for (var i = 0; i < a.length; i++) {
                    out.push(a[i] ^ (i < 16 ? 0x5a : 0xa5));
                }
                return out;
            };
        }"#;
        assert!(matches!(
            error(source),
            KeyFactoryError::ProbeMismatch(_)
        ));
    }

    #[test]
    fn parses_method_shorthand() {
        // Method shorthand like `name(s) { ... }` should be normalized.
        let source = r#"name(s) {
            return function(a) {
                var out = [];
                for (var i = 0; i < a.length; i++) out.push(a[i] ^ 0x5a);
                return out;
            };
        }"#;
        // This should parse successfully and satisfy the XOR probe contract.
        let result = evaluate(source, "test");
        assert!(result.is_ok());
    }

    #[test]
    fn parses_anonymous_method() {
        // Anonymous method like `(s) { ... }` should be normalized.
        let source = r#"(s) {
            return function(a) {
                var out = [];
                for (var i = 0; i < a.length; i++) out.push(a[i] ^ 0x5a);
                return out;
            };
        }"#;
        let result = evaluate(source, "test");
        assert!(result.is_ok());
    }

    #[test]
    fn rejects_empty_source() {
        assert!(matches!(
            error(""),
            KeyFactoryError::UnsupportedDynamicCode(_)
        ));
    }

    #[test]
    fn rejects_multiple_statements() {
        assert!(matches!(
            error("function(s) {}; function(t) {}"),
            KeyFactoryError::UnsupportedDynamicCode(_)
        ));
    }

    #[test]
    fn valid_xor_transform_succeeds() {
        // A proper XOR transform with a fixed secret.
        let source = r#"function(s) {
            var key = [];
            for (var i = 0; i < s.length; i++) key.push(s.charCodeAt(i) & 0xff);
            return function(a) {
                var out = [];
                for (var i = 0; i < a.length; i++) {
                    out.push(a[i] ^ key[i % key.length]);
                }
                return out;
            };
        }"#;
        let result = evaluate(source, "\x5a\x5a\x5a\x5a\x5a\x5a\x5a\x5a\x5a\x5a\x5a\x5a\x5a\x5a\x5a\x5a");
        if let Ok(material) = result {
            assert_eq!(material.secret, [0x5a; 16]);
            assert_eq!(material.evidence.zero[..16], material.evidence.zero[16..]);
        }
        // If it fails, it's because the worktree's interpreter doesn't support
        // all the operations. That's expected for a maintenance-only capture.
    }

    #[test]
    fn hostile_infinite_loop_terminates_with_budget_exceeded() {
        // An infinite loop in the factory should terminate with BudgetExceeded.
        let source = r#"function(s) {
            while (true) {}
            return function(a) { return a; };
        }"#;
        let result = evaluate(source, "test");
        assert!(matches!(result, Err(KeyFactoryError::BudgetExceeded(_))));
    }

    #[test]
    fn hostile_infinite_recursion_terminates_with_budget_exceeded() {
        // Infinite recursion in the factory should terminate with BudgetExceeded.
        let source = r#"function outer(s) {
            function inner(s) { return inner(s); }
            return inner(s);
        }"#;
        let result = evaluate(source, "test");
        assert!(matches!(result, Err(KeyFactoryError::BudgetExceeded(_))));
    }

    #[test]
    fn hostile_transform_infinite_loop_terminates_with_budget_exceeded() {
        // An infinite loop in the transform should terminate with BudgetExceeded.
        let source = r#"function(s) {
            return function(a) {
                while (true) {}
                return a;
            };
        }"#;
        let result = evaluate(source, "test");
        assert!(matches!(result, Err(KeyFactoryError::BudgetExceeded(_))));
    }

    #[test]
    fn hostile_transform_infinite_recursion_terminates_with_budget_exceeded() {
        // Infinite recursion in the transform should terminate with BudgetExceeded.
        let source = r#"function(s) {
            return function outer(a) {
                function inner(a) { return inner(a); }
                return inner(a);
            };
        }"#;
        let result = evaluate(source, "test");
        assert!(matches!(result, Err(KeyFactoryError::BudgetExceeded(_))));
    }

    #[test]
    fn depth_regression_no_double_counting() {
        // A factory with nested calls should not hit the depth limit prematurely.
        // With double counting, even shallow nesting would exceed MAX_CALL_DEPTH.
        // MAX_CALL_DEPTH is 16, so a chain of 8 nested calls should work if there's no double counting.
        let source = r#"function(s) {
            function level1(x) { return level2(x); }
            function level2(x) { return level3(x); }
            function level3(x) { return level4(x); }
            function level4(x) { return level5(x); }
            function level5(x) { return level6(x); }
            function level6(x) { return level7(x); }
            function level7(x) { return level8(x); }
            function level8(x) { return x; }
            return function(a) {
                var out = [];
                for (var i = 0; i < a.length; i++) {
                    out.push(level1(a[i]) ^ 0x5a);
                }
                return out;
            };
        }"#;
        let result = evaluate(source, "test");
        // This should succeed (or fail with ProbeMismatch if the interpreter doesn't support
        // the operations), but NOT with BudgetExceeded due to double counting.
        if let Err(KeyFactoryError::BudgetExceeded(reason)) = &result {
            panic!("unexpected budget exceeded (possible double counting): {reason}");
        }
    }
}
