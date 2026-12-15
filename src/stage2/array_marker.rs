//! Recovers the environment audit's code for `window.Array` from the iframe script.
//!
//! The audit groups every property it reads under a code for the value's type. The iframe's
//! classifier tests `value === window.Array` before the other types and returns a code reserved
//! for it, which changes between builds: `D` in build b9d4778be3d9, `q0` (written as
//! `String.fromCharCode(113) + String.fromCharCode(48)`) in ea9f21c91213. A stored audit
//! therefore names the build it was recorded from until replay moves `Array` to this session's
//! code.

use oxc::ast::AstKind;
use oxc::ast::ast::{Expression, Statement};
use oxc::ast_visit::{Visit, walk};
use oxc::syntax::operator::BinaryOperator;

use crate::candidates;
use crate::js::ast;
use crate::script::Source;

/// Returns the code the audit classifier gives `window.Array`: the constant string returned by
/// the branch taken when a value is strictly equal to some object's `Array`. Returns `None`
/// unless exactly one such code exists.
#[must_use]
pub fn recover(source: &Source) -> Option<String> {
    let script = source.script();
    let mut markers = Vec::new();
    for function in script.nodes.iter().filter_map(|node| match node.kind() {
        AstKind::Function(function) => Some(function),
        _ => None,
    }) {
        let mut classifier = Classifier::default();
        classifier.visit_function(function, oxc::syntax::scope::ScopeFlags::empty());
        if classifier.complete() {
            markers.extend(classifier.marker);
        }
    }
    candidates::at_most_one_distinct(markers, "audit Array marker")
        .ok()
        .flatten()
}

/// The value a branch returns: `return value;`, alone or as a block's only statement.
fn returned<'b, 'a>(statement: &'b Statement<'a>) -> Option<&'b Expression<'a>> {
    match statement {
        Statement::ReturnStatement(statement) => statement.argument.as_ref(),
        Statement::BlockStatement(block) => match block.body.as_slice() {
            [only] => returned(only),
            _ => None,
        },
        _ => None,
    }
}

/// Evidence that one function is the audit's value classifier, not an unrelated Array check.
#[derive(Default)]
struct Classifier {
    marker: Option<String>,
    arrays: bool,
    booleans: bool,
    functions: bool,
    native: bool,
}

impl Classifier {
    fn complete(&self) -> bool {
        self.marker.is_some() && self.arrays && self.booleans && self.functions && self.native
    }
}

impl<'a> Visit<'a> for Classifier {
    fn visit_if_statement(&mut self, statement: &oxc::ast::ast::IfStatement<'a>) {
        if is_array_identity(&statement.test)
            && let Some(marker) = returned(&statement.consequent).and_then(constant_string)
        {
            self.marker = Some(marker);
        }
        walk::walk_if_statement(self, statement);
    }

    fn visit_call_expression(&mut self, call: &oxc::ast::ast::CallExpression<'a>) {
        if call
            .callee
            .as_member_expression()
            .is_some_and(|member| ast::member_str(member) == Some("isArray"))
        {
            self.arrays = true;
        }
        if call
            .callee
            .as_member_expression()
            .is_some_and(|member| ast::member_str(member) == Some("indexOf"))
        {
            self.native = true;
        }
        walk::walk_call_expression(self, call);
    }

    fn visit_binary_expression(&mut self, binary: &oxc::ast::ast::BinaryExpression<'a>) {
        if matches!(binary.left, Expression::BooleanLiteral(_))
            || matches!(binary.right, Expression::BooleanLiteral(_))
        {
            self.booleans = true;
        }
        if binary
            .left
            .as_member_expression()
            .is_some_and(|member| ast::member_str(member) == Some("Function"))
            || binary
                .right
                .as_member_expression()
                .is_some_and(|member| ast::member_str(member) == Some("Function"))
        {
            self.functions = true;
        }
        walk::walk_binary_expression(self, binary);
    }

    fn visit_string_literal(&mut self, literal: &oxc::ast::ast::StringLiteral<'a>) {
        if literal.value == "[native code]" {
            self.native = true;
        }
        walk::walk_string_literal(self, literal);
    }
}

/// `value === object.Array`, in either order.
fn is_array_identity(test: &Expression<'_>) -> bool {
    let Expression::BinaryExpression(binary) = test.without_parentheses() else {
        return false;
    };
    let names_array = |side: &Expression<'_>| {
        side.without_parentheses()
            .as_member_expression()
            .is_some_and(|member| ast::member_str(member) == Some("Array"))
    };
    binary.operator == BinaryOperator::StrictEquality
        && names_array(&binary.left) != names_array(&binary.right)
}

/// Evaluates string literals, `String.fromCharCode` calls with numeric literals, and their
/// concatenation. Rejects lone surrogates, which a Rust string cannot hold.
fn constant_string(expression: &Expression<'_>) -> Option<String> {
    let expression = expression.without_parentheses();
    if let Some(text) = ast::static_str(expression) {
        return Some(text.to_owned());
    }
    if let Expression::BinaryExpression(binary) = expression
        && binary.operator == BinaryOperator::Addition
    {
        return Some(constant_string(&binary.left)? + &constant_string(&binary.right)?);
    }
    let (object, arguments) = ast::method_call(expression, "fromCharCode")?;
    if !matches!(object, Expression::Identifier(name) if name.name == "String") {
        return None;
    }
    let units = arguments
        .iter()
        .map(|argument| {
            let value = ast::number(ast::argument_expression(argument))?;
            // `String.fromCharCode` applies ToUint16 to each argument.
            (value.is_finite() && value.fract() == 0.0).then(|| value.rem_euclid(65536.0) as u16)
        })
        .collect::<Option<Vec<u16>>>()?;
    String::from_utf16(&units).ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn marker(script: &str) -> Option<String> {
        recover(&Source::try_new(script).unwrap())
    }

    #[test]
    fn reads_a_literal_or_char_code_marker() {
        let classifier = |code: &str| {
            format!(
                "function Av(w, v) {{ if (v == null) return `u`; \
                 if (w.Array.isArray(v)) {{ return `a`; }} else {{ \
                 if (v === w.Array) {{ return {code}; }} else {{ \
                 if (v === true) return `T`; if (v === false) return `F`; \
                 if (v instanceof w.Function) {{ \
                 if (w.Function.prototype.toString.call(v).indexOf('[native code]') > 0) \
                 return `N`; return `f`; }} return `o`; }} }} }}"
            )
        };
        assert_eq!(marker(&classifier("`D`")).as_deref(), Some("D"));
        assert_eq!(
            marker(&classifier(
                "String.fromCharCode(113) + String.fromCharCode(48)"
            ))
            .as_deref(),
            Some("q0")
        );
        assert_eq!(marker(&classifier("'x' + `y`")).as_deref(), Some("xy"));
    }

    #[test]
    fn unrelated_array_checks_do_not_supply_the_audit_marker() {
        let unrelated = "function other(w, v) { if (v === w.Array) return 'wrong'; }";
        assert_eq!(marker(unrelated), None);
        let audit = "function audit(w, v) { if (w.Array.isArray(v)) return `a`; \
            if (v === w.Array) return `q0`; if (v === true) return `T`; \
            if (v === false) return `F`; if (v instanceof w.Function) { \
            if (w.Function.prototype.toString.call(v).indexOf('[native code]') > 0) return `N`; \
            return `f`; } return `o`; }";
        assert_eq!(
            marker(&format!("{unrelated}{audit}")).as_deref(),
            Some("q0")
        );
    }

    #[test]
    fn conflicting_or_missing_markers_give_none() {
        assert_eq!(marker("function f(w, v) { return v; }"), None);
        assert_eq!(
            marker(
                "function f(w, v) { if (v === w.Array) return 'D'; } \
                 function g(w, v) { if (v === w.Array) return 'E'; }"
            ),
            None
        );
    }
}
