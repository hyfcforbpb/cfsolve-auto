//! Recognizes static-string `charCodeAt(counter++)` dispatchers inside `while (true)` loops.
//!
//! Task 1 provides only the no-op scaffold and parser contract tests. Task 2 will implement
//! ordered traversal and integrate with `Collector`.

use oxc::ast::ast::{SwitchCase, WhileStatement};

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
/// Task 1 no-op: always returns `NotDispatcher`.
#[allow(dead_code)]
pub(super) fn linear_dispatch<'a>(statement: &'a WhileStatement<'a>) -> LinearDispatcher<'a> {
    let _ = statement;
    LinearDispatcher::NotDispatcher
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::js::ast::ParsedScript;
    use oxc::ast::ast::Statement;

    fn is_not_dispatcher(source: &str) -> bool {
        let parsed = ParsedScript::parse("test.js", source).unwrap();
        let script = parsed.script();
        let stmt = match &script.program.body[0] {
            Statement::WhileStatement(w) => w,
            _ => panic!("expected while statement"),
        };
        matches!(linear_dispatch(stmt), LinearDispatcher::NotDispatcher)
    }

    fn is_unsupported(source: &str) -> bool {
        let parsed = ParsedScript::parse("test.js", source).unwrap();
        let script = parsed.script();
        let stmt = match &script.program.body[0] {
            Statement::WhileStatement(w) => w,
            _ => panic!("expected while statement"),
        };
        matches!(linear_dispatch(stmt), LinearDispatcher::Unsupported)
    }

    fn ordered_labels(source: &str) -> Option<Vec<i64>> {
        let parsed = ParsedScript::parse("test.js", source).unwrap();
        let script = parsed.script();
        let stmt = match &script.program.body[0] {
            Statement::WhileStatement(w) => w,
            _ => panic!("expected while statement"),
        };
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
    }

    #[test]
    fn three_case_static_string_returns_ordered_in_encoded_order() {
        // Encoded order: case 100, case 101, case 102 (via charCodeAt indices 0,1,2)
        // Source order is deliberately scrambled: 102, 100, 101
        // Use \u0064\u0065\u0066 = "def" with code points 100, 101, 102
        let source = r#"
            while (true) {
                switch ("\u0064\u0065\u0066".charCodeAt(counter++)) {
                    case 102: break;
                    case 100: break;
                    case 101: break;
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
                    case 100: break;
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
                    case 100: break;
                    case 100: break;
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
                    case 100: break;
                    case 101: break;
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
                    case 97: break;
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
                    case 97: break;
                    case 98: break;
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
}
