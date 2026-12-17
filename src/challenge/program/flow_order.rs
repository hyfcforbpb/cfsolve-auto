//! Recognizes static-string `charCodeAt(counter++)` dispatchers inside `while (true)` loops.
//!
//! Task 2 implements the real recognizer and ordered traversal integration with `Collector`.

use std::collections::HashMap;

use oxc::ast::ast::{
    Expression, Statement, SwitchCase, SwitchStatement, WhileStatement,
};
use oxc::syntax::operator::UpdateOperator;

use crate::js::ast;

/// Result of recognizing a linear dispatcher.
#[derive(Debug)]
pub(super) enum LinearDispatcher<'a> {
    /// Not a dispatcher pattern at all.
    NotDispatcher,
    /// Looks like a dispatcher but is malformed or unsupported.
    Unsupported,
    /// Recognized dispatcher with cases in execution order.
    Ordered(Vec<&'a SwitchCase<'a>>),
}

/// Attempts to recognize a `while (true)` loop containing a static-string `charCodeAt` switch.
///
/// Returns `Ordered` with case references in encoded execution order, `Unsupported` for
/// malformed dispatcher-like shapes, and `NotDispatcher` for unrelated loops.
pub(super) fn linear_dispatch<'a>(statement: &'a WhileStatement<'a>) -> LinearDispatcher<'a> {
    // Must be `while (true)`.
    if !is_true_literal(&statement.test) {
        return LinearDispatcher::NotDispatcher;
    }

    // Body must be a block containing exactly one switch statement and an optional trailing break.
    let Statement::BlockStatement(block) = &statement.body else {
        return LinearDispatcher::NotDispatcher;
    };
    let switch = match block.body.as_slice() {
        [Statement::SwitchStatement(switch)] => switch,
        [Statement::SwitchStatement(switch), Statement::BreakStatement(break_stmt)]
            if break_stmt.label.is_none() =>
        {
            switch
        }
        _ => return LinearDispatcher::NotDispatcher,
    };

    // Discriminant must be `"static".charCodeAt(counter++)`.
    let Some(encoded) = extract_static_string(&switch.discriminant) else {
        // Only a charCodeAt member call that failed extraction is dispatcher-like (Unsupported).
        // Other call expressions (e.g. `foo()`, `text.slice(i++)`) are NotDispatcher.
        if looks_like_dispatcher_switch(switch) {
            return LinearDispatcher::Unsupported;
        }
        return LinearDispatcher::NotDispatcher;
    };

    // Empty string encodes zero cases — cannot form a valid dispatcher.
    if encoded.is_empty() {
        return LinearDispatcher::Unsupported;
    }

    // Convert the string to UTF-16 code units.
    let codes: Vec<u16> = encoded.encode_utf16().collect();

    // Require unique codes.
    let unique_codes: std::collections::HashSet<u16> = codes.iter().copied().collect();
    if unique_codes.len() != codes.len() {
        return LinearDispatcher::Unsupported;
    }

    // Build a map from integer case label to case reference, validating each case body.
    let mut label_map: HashMap<i64, &SwitchCase> = HashMap::new();
    for case in &switch.cases {
        let Some(test) = &case.test else {
            // default case — not supported in linear dispatchers.
            return LinearDispatcher::Unsupported;
        };
        let Some(label) = integer_label(test) else {
            return LinearDispatcher::Unsupported;
        };
        // Each case body must end with `continue` (unlabeled) or an abrupt statement
        // (`return`/`throw`). A `break` inside a case would break the switch, not continue
        // the dispatcher loop, so it cannot be ordered linearly.
        if !valid_case_body(case) {
            return LinearDispatcher::Unsupported;
        }
        if label_map.insert(label, case).is_some() {
            // Duplicate label.
            return LinearDispatcher::Unsupported;
        }
    }

    // Every code must have a matching case label, and every case label must be consumed.
    let mut ordered = Vec::with_capacity(codes.len());
    for &code in &codes {
        let label = i64::from(code);
        match label_map.remove(&label) {
            Some(case) => ordered.push(case),
            None => return LinearDispatcher::Unsupported,
        }
    }
    if !label_map.is_empty() {
        // Extra case labels not covered by the encoded string.
        return LinearDispatcher::Unsupported;
    }

    LinearDispatcher::Ordered(ordered)
}

/// Checks whether an expression is the boolean literal `true`.
fn is_true_literal(expression: &Expression<'_>) -> bool {
    matches!(
        expression.get_inner_expression(),
        Expression::BooleanLiteral(lit) if lit.value
    )
}

/// Extracts the static string from `"literal".charCodeAt(identifier++)`.
///
/// Returns the string value if the discriminant matches the expected shape.
fn extract_static_string<'a>(discriminant: &Expression<'a>) -> Option<&'a str> {
    let call = match discriminant.get_inner_expression() {
        Expression::CallExpression(call) => call,
        _ => return None,
    };

    // Callee must be a static member expression: `something.charCodeAt`.
    let member = match call.callee.get_inner_expression() {
        Expression::StaticMemberExpression(member) => member,
        _ => return None,
    };
    if member.property.name.as_str() != "charCodeAt" {
        return None;
    }

    // Object must be a static string literal.
    let string_value = ast::static_str(&member.object)?;

    // Must have exactly one argument: `counter++`.
    if call.arguments.len() != 1 {
        return None;
    }
    let arg = call.arguments[0].as_expression()?;
    let update = match arg.get_inner_expression() {
        Expression::UpdateExpression(update) => update,
        _ => return None,
    };
    if update.operator != UpdateOperator::Increment || update.prefix {
        return None;
    }
    // Argument must be a simple identifier.
    if !matches!(
        &update.argument,
        oxc::ast::ast::SimpleAssignmentTarget::AssignmentTargetIdentifier(_)
    ) {
        return None;
    }

    Some(string_value)
}

/// Checks whether the switch discriminant is a `charCodeAt` member call (dispatcher-like shape).
/// Only this specific method name qualifies — other calls like `foo()` or `text.slice(i++)`
/// are unrelated and should return `NotDispatcher`.
fn looks_like_dispatcher_switch(switch: &SwitchStatement<'_>) -> bool {
    if let Expression::CallExpression(call) = switch.discriminant.get_inner_expression() {
        if let Expression::StaticMemberExpression(member) = call.callee.get_inner_expression() {
            return member.property.name.as_str() == "charCodeAt";
        }
    }
    false
}

/// Extracts an integer label from a case test expression.
fn integer_label(expression: &Expression<'_>) -> Option<i64> {
    match expression.get_inner_expression() {
        Expression::NumericLiteral(lit) => {
            let value = lit.value;
            // Must be a non-negative integer that fits in the expected range.
            if value >= 0.0 && value == value.floor() && value <= i64::MAX as f64 {
                Some(value as i64)
            } else {
                None
            }
        }
        _ => None,
    }
}

/// Validates that a case body ends with `continue` (unlabeled) or a direct `return`/`throw`.
/// Only direct abrupt statements are accepted — nested `if`/`block` abrupt is not supported
/// because the visitor does not execute branches. A `break` inside a case would exit the
/// switch, not continue the dispatcher loop, making linear ordering impossible.
fn valid_case_body(case: &SwitchCase<'_>) -> bool {
    match case.consequent.last() {
        Some(Statement::ContinueStatement(jump)) => jump.label.is_none(),
        Some(Statement::ReturnStatement(_)) | Some(Statement::ThrowStatement(_)) => true,
        None => false,
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::js::ast::ParsedScript;
    use oxc::ast::AstKind;

    /// Finds the first `WhileStatement` in the parsed source via `AstKind`, so sources
    /// can be wrapped in a function body when they contain `return` or other
    /// function-only statements.
    fn with_while<R>(source: &str, f: impl FnOnce(&WhileStatement<'_>) -> R) -> R {
        let parsed = ParsedScript::parse("test.js", source).unwrap();
        let script = parsed.script();
        let while_stmt = script.nodes.iter().find_map(|node| {
            if let AstKind::WhileStatement(w) = node.kind() {
                Some(w)
            } else {
                None
            }
        }).expect("expected a while statement in source");
        f(while_stmt)
    }

    fn is_not_dispatcher(source: &str) -> bool {
        with_while(source, |stmt| {
            matches!(linear_dispatch(stmt), LinearDispatcher::NotDispatcher)
        })
    }

    fn is_unsupported(source: &str) -> bool {
        with_while(source, |stmt| {
            matches!(linear_dispatch(stmt), LinearDispatcher::Unsupported)
        })
    }

    fn ordered_labels(source: &str) -> Option<Vec<i64>> {
        with_while(source, |stmt| {
            match linear_dispatch(stmt) {
                LinearDispatcher::Ordered(cases) => Some(
                    cases
                        .iter()
                        .map(|case| {
                            case.test.as_ref().and_then(|expr| {
                                if let oxc::ast::ast::Expression::NumericLiteral(lit) = expr {
                                    Some(lit.value as i64)
                                } else {
                                    None
                                }
                            })
                        })
                        .collect::<Option<Vec<_>>>()?,
                ),
                _ => None,
            }
        })
    }

    #[test]
    fn three_case_static_string_returns_ordered_in_encoded_order() {
        // Encoded order: case 100, case 101, case 102 (via charCodeAt indices 0,1,2)
        // Source order is deliberately scrambled: 102, 100, 101
        // Use \u0064\u0065\u0066 = "def" with code points 100, 101, 102
        let source = r#"
            while (true) {
                switch ("\u0064\u0065\u0066".charCodeAt(counter++)) {
                    case 102: continue;
                    case 100: continue;
                    case 101: continue;
                }
            }
        "#;
        let labels = ordered_labels(source).expect("expected Ordered dispatcher");
        assert_eq!(labels, vec![100, 101, 102], "cases must be in encoded order, not source order");
    }

    #[test]
    fn dynamic_sequence_returns_unsupported() {
        let source = r#"
            while (true) {
                switch (dynamicString.charCodeAt(counter++)) {
                    case 100: continue;
                }
            }
        "#;
        assert!(is_unsupported(source));
    }

    #[test]
    fn duplicate_labels_return_unsupported() {
        let source = r#"
            while (true) {
                switch ("ab".charCodeAt(counter++)) {
                    case 100: continue;
                    case 100: continue;
                }
            }
        "#;
        assert!(is_unsupported(source));
    }

    #[test]
    fn missing_labels_return_unsupported() {
        // String has 3 chars (code points 100, 101, 102) but only 2 cases
        let source = r#"
            while (true) {
                switch ("\u0064\u0065\u0066".charCodeAt(counter++)) {
                    case 100: continue;
                    case 101: continue;
                }
            }
        "#;
        assert!(is_unsupported(source));
    }

    #[test]
    fn repeated_encoded_codes_return_unsupported() {
        // String "aa" has two chars with same code point 97, but only one case 97
        // This means the second 'a' has no matching case -> missing coverage
        let source = r#"
            while (true) {
                switch ("aa".charCodeAt(counter++)) {
                    case 97: continue;
                }
            }
        "#;
        assert!(is_unsupported(source));
    }

    #[test]
    fn non_postfix_increment_counter_returns_unsupported() {
        let source = r#"
            while (true) {
                switch ("ab".charCodeAt(++counter)) {
                    case 97: continue;
                    case 98: continue;
                }
            }
        "#;
        assert!(is_unsupported(source));
    }

    #[test]
    fn ordinary_while_returns_not_dispatcher() {
        let source = "while (x < 10) { x++; }";
        assert!(is_not_dispatcher(source));
    }

    #[test]
    fn non_charcodeat_switch_returns_not_dispatcher() {
        let source = r#"
            while (true) {
                switch (value) {
                    case 1: break;
                }
            }
        "#;
        assert!(is_not_dispatcher(source));
    }

    #[test]
    fn case_break_returns_unsupported() {
        // A `break` inside a case exits the switch, not the loop — cannot be ordered linearly.
        let source = r#"
            while (true) {
                switch ("\u0064\u0065".charCodeAt(counter++)) {
                    case 100: break;
                    case 101: continue;
                }
            }
        "#;
        assert!(is_unsupported(source));
    }

    #[test]
    fn case_return_is_valid_and_stops_later_cases() {
        // A `return` inside a case is abrupt — valid. The recognizer should accept it.
        // Wrapped in a function body because `return` is only valid inside functions.
        let source = r#"
            function test() {
                while (true) {
                    switch ("\u0064\u0065".charCodeAt(counter++)) {
                        case 100: return;
                        case 101: continue;
                    }
                }
            }
        "#;
        let labels = ordered_labels(source).expect("expected Ordered dispatcher with return");
        assert_eq!(labels, vec![100, 101]);
    }

    #[test]
    fn case_throw_is_valid() {
        let source = r#"
            while (true) {
                switch ("\u0064\u0065".charCodeAt(counter++)) {
                    case 100: throw new Error("x");
                    case 101: continue;
                }
            }
        "#;
        let labels = ordered_labels(source).expect("expected Ordered dispatcher with throw");
        assert_eq!(labels, vec![100, 101]);
    }

    #[test]
    fn case_empty_body_returns_unsupported() {
        // An empty case body has no continue/abrupt — unsupported.
        let source = r#"
            while (true) {
                switch ("\u0064\u0065".charCodeAt(counter++)) {
                    case 100:
                    case 101: continue;
                }
            }
        "#;
        assert!(is_unsupported(source));
    }

    #[test]
    fn case_labeled_continue_returns_unsupported() {
        // `continue outer` has a label — unsupported. The `outer:` label is on the while loop.
        let source = r#"
            outer: while (true) {
                switch ("\u0064\u0065".charCodeAt(counter++)) {
                    case 100: continue outer;
                    case 101: continue;
                }
            }
        "#;
        assert!(is_unsupported(source));
    }

    #[test]
    fn trailing_break_after_switch_is_allowed() {
        // The optional trailing `break` after the switch (inside the while block) is fine.
        let source = r#"
            while (true) {
                switch ("\u0064\u0065".charCodeAt(counter++)) {
                    case 100: continue;
                    case 101: continue;
                }
                break;
            }
        "#;
        let labels = ordered_labels(source).expect("expected Ordered with trailing break");
        assert_eq!(labels, vec![100, 101]);
    }

    #[test]
    fn non_charcodeat_call_returns_not_dispatcher() {
        // `foo()` is a call expression but not charCodeAt — NotDispatcher.
        let source = r#"
            while (true) {
                switch (foo()) {
                    case 1: break;
                }
            }
        "#;
        assert!(is_not_dispatcher(source));
    }

    #[test]
    fn slice_call_returns_not_dispatcher() {
        // `text.slice(i++)` is a member call but not charCodeAt — NotDispatcher.
        let source = r#"
            while (true) {
                switch (text.slice(i++)) {
                    case 1: break;
                }
            }
        "#;
        assert!(is_not_dispatcher(source));
    }

    #[test]
    fn empty_encoded_string_returns_unsupported() {
        // Empty string has zero code units — cannot form a valid dispatcher.
        let source = r#"
            while (true) {
                switch ("".charCodeAt(counter++)) {
                    case 100: continue;
                }
            }
        "#;
        assert!(is_unsupported(source));
    }

    #[test]
    fn nested_if_abrupt_returns_unsupported() {
        // Nested if/block abrupt is not accepted — only direct return/throw.
        // Wrapped in a function body because `return` is only valid inside functions.
        let source = r#"
            function test() {
                while (true) {
                    switch ("\u0064\u0065".charCodeAt(counter++)) {
                        case 100: if (x) { return; } else { return; }
                        case 101: continue;
                    }
                }
            }
        "#;
        assert!(is_unsupported(source));
    }
}
