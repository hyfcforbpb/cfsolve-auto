//! Initializes the VM's enclosing scope once before handler execution.

use std::mem;

use oxc::ast::ast::{
    AssignmentExpression, BindingPattern, Expression, SimpleAssignmentTarget, Statement,
    UpdateExpression, VariableDeclarator,
};
use oxc::ast_visit::{Visit, walk};

use super::run::{CallScope, Frame, Run, Stop};
use crate::js::ast::{Binding, Script};
use crate::vm::HashMap;
use crate::vm::session::Session;
use crate::vm::value::{Env, Scope, Value};

/// Runs the enclosing scope's `prelude`, then the VM's setup `statements`. Returns setup
/// bindings and errors associated with bindings that interrupted statements may have written.
///
/// Setup can read prelude values, but handlers cannot assume they remain unchanged. Prelude
/// bindings and failures are therefore excluded from the session. Functions created during
/// setup use session bindings afterward.
#[must_use]
pub(crate) fn setup<'a>(
    session: &Session<'a>,
    prelude: &[&'a Statement<'a>],
    statements: &'a [Statement<'a>],
    arguments: &[(Binding<'a>, &'a Expression<'a>)],
) -> (
    HashMap<Binding<'a>, Value<'a>>,
    HashMap<Binding<'a>, String>,
) {
    let mut run = Run::new(session, &[], Vec::new(), None);
    let around = Env::scope(HashMap::default(), None);
    run.run_setup(around.clone(), prelude.iter().copied());
    run.unavailable.to_mut().clear();
    let mut provided = HashMap::default();
    for (binding, expression) in arguments {
        if let Ok(value) = run.expression(expression) {
            provided.insert(*binding, value);
        }
    }
    if session.members.is_realm() {
        around
            .borrow_mut()
            .variables
            .retain(|_, value| matches!(value, Value::Namespace(_)));
    } else {
        around.borrow_mut().variables.clear();
    }
    let own = Env::scope(provided, Some(around.clone()));
    run.run_setup(own.clone(), statements);
    around.borrow_mut().variables.clear();
    let bindings = mem::take(&mut own.borrow_mut().variables);
    (bindings, run.unavailable.into_owned())
}

impl<'ast> Run<'ast, '_> {
    /// Runs setup `statements` in `scope`, which functions declared beside the class share until
    /// setup ends. Records the bindings interrupted statements may have written.
    fn run_setup(
        &mut self,
        scope: Scope<'ast>,
        statements: impl IntoIterator<Item = &'ast Statement<'ast>>,
    ) {
        self.frames.push(Frame {
            this: Value::Undefined,
            scope: CallScope::Own(scope.clone()),
        });
        self.setup = Some(scope);
        for statement in statements {
            self.setup_writes.clear();
            self.setup_attempted.clear();
            let mut written = Written {
                script: self.session.script,
                bindings: Vec::new(),
            };
            written.visit_statement(statement);
            match self.statement(statement) {
                Ok(_) => {
                    for binding in self.setup_writes.drain(..) {
                        self.unavailable.to_mut().remove(&binding);
                    }
                }
                Err(stop) => {
                    let reason = match *stop {
                        Stop::Throw(value) => format!("it throws {}", value.expr()),
                        Stop::Unsupported(reason) => reason,
                    };
                    let completed = std::mem::take(&mut self.setup_writes);
                    for binding in written.bindings {
                        if completed.contains(&binding) || !self.setup_attempted.contains(&binding)
                        {
                            continue;
                        }
                        // Global-object members are not tracked, so writes to them do not
                        // invalidate a tracked binding.
                        if let Ok(Value::Namespace(_)) = self.lookup(binding) {
                            continue;
                        }
                        self.frame_mut()
                            .own_scope()
                            .borrow_mut()
                            .variables
                            .remove(&binding);
                        self.unavailable.to_mut().insert(binding, reason.clone());
                    }
                }
            }
        }
    }
}

/// Bindings a statement may declare, assign, or mutate through property writes.
struct Written<'a> {
    script: Script<'a>,
    bindings: Vec<Binding<'a>>,
}

impl<'a> Visit<'a> for Written<'a> {
    fn visit_variable_declarator(&mut self, declarator: &VariableDeclarator<'a>) {
        if let BindingPattern::BindingIdentifier(name) = &declarator.id {
            self.bindings.push(Binding::Symbol(name.symbol_id()));
        }
        walk::walk_variable_declarator(self, declarator);
    }

    fn visit_assignment_expression(&mut self, assignment: &AssignmentExpression<'a>) {
        if let Some(target) = assignment.left.as_simple_assignment_target() {
            self.target(target);
        }
        walk::walk_assignment_expression(self, assignment);
    }

    fn visit_update_expression(&mut self, update: &UpdateExpression<'a>) {
        self.target(&update.argument);
        walk::walk_update_expression(self, update);
    }
}

impl<'a> Written<'a> {
    /// Records an assigned name, or the root of an assigned member.
    fn target(&mut self, target: &SimpleAssignmentTarget<'a>) {
        match target {
            SimpleAssignmentTarget::AssignmentTargetIdentifier(name) => {
                self.bindings.push(self.script.binding(name));
            }
            target => {
                if let Some(member) = target.as_member_expression() {
                    self.root(member.object());
                }
            }
        }
    }

    /// Records the binding at the root of a member-expression chain.
    fn root(&mut self, mut expression: &Expression<'a>) {
        loop {
            match expression {
                Expression::Identifier(name) => {
                    return self.bindings.push(self.script.binding(name));
                }
                Expression::ParenthesizedExpression(paren) => expression = &paren.expression,
                other => match other.as_member_expression() {
                    Some(member) => expression = member.object(),
                    None => return,
                },
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::js::ast::ParsedScript;
    use oxc::ast::AstKind;

    fn initialized(source: &str, names: &[&str]) -> (Vec<Value<'static>>, Vec<String>) {
        let parsed = Box::leak(Box::new(ParsedScript::parse("t", source).unwrap()));
        let session = Session::empty(parsed.script());
        let (bindings, unavailable) = setup(&session, &[], &parsed.script().program.body, &[]);
        let values: Vec<Value<'static>> = names
            .iter()
            .map(|name| {
                let binding = parsed
                    .script()
                    .nodes
                    .iter()
                    .filter_map(|node| match node.kind() {
                        AstKind::BindingIdentifier(identifier) if identifier.name == *name => {
                            Some(Binding::Symbol(identifier.symbol_id()))
                        }
                        _ => None,
                    })
                    .next()
                    .expect("test binding exists");
                bindings.get(&binding).cloned().unwrap_or(Value::Undefined)
            })
            .collect();
        let errors = unavailable.into_values().collect();
        (values, errors)
    }

    #[test]
    fn completed_writes_survive_a_later_error_in_the_same_statement() {
        let (values, errors) = initialized(
            "var ready, later; (ready = 42, later = 1, /unsupported/);",
            &["ready"],
        );
        assert!(matches!(values.as_slice(), [Value::Number(42.0)]));
        assert!(errors.is_empty(), "no failed write: {errors:?}");
    }

    #[test]
    fn untaken_and_nested_function_writes_are_not_invalidated() {
        let (values, errors) = initialized(
            "var untaken = 7, nested = 8; \
             if (false) { untaken = null.missing; } \
             function deferred() { nested = null.missing; } \
             with ({}) {}",
            &["untaken", "nested"],
        );
        assert!(matches!(
            values.as_slice(),
            [Value::Number(7.0), Value::Number(8.0)]
        ));
        assert!(errors.is_empty(), "no write was attempted: {errors:?}");
    }

    #[test]
    fn deferred_table_initialization_does_not_cascade_from_unexecuted_writes() {
        let (values, errors) = initialized(
            "var IY, IK = (0, IY = [function handler() {}], 1); \
             function deferred() { IY = null.missing; } \
             if (false) { IY = null.missing; } \
             var decoder = IY[0];",
            &["IY", "decoder"],
        );
        assert!(matches!(
            values.as_slice(),
            [Value::Array(_), Value::Function(_)]
        ));
        assert!(errors.is_empty(), "unexpected setup failures: {errors:?}");
    }

    #[test]
    fn genuinely_failed_write_remains_unavailable() {
        let (values, errors) = initialized(
            "var ready = 1, broken; (ready = 2, broken = 1, /unsupported/);",
            &["ready", "broken"],
        );
        assert!(matches!(
            values.as_slice(),
            [Value::Number(2.0), Value::Number(1.0)]
        ));
        assert!(errors.is_empty(), "no failed write: {errors:?}");
    }

    #[test]
    fn failed_member_write_remains_unavailable() {
        let (values, errors) =
            initialized("var object = {}; object[/unsupported/] = 1;", &["object"]);
        assert!(matches!(values.as_slice(), [Value::Object(_)]));
        assert!(
            errors.is_empty(),
            "member key was never evaluated: {errors:?}"
        );
    }

    #[test]
    fn member_write_failure_during_right_hand_side_is_not_a_completed_write() {
        let (values, errors) = initialized(
            "var object = {}; object.field = /unsupported/;",
            &["object"],
        );
        assert!(matches!(values.as_slice(), [Value::Object(_)]));
        assert!(
            errors.is_empty(),
            "member value was never evaluated: {errors:?}"
        );
    }

    #[test]
    fn successful_member_write_recovers_an_earlier_failed_write() {
        let (values, errors) = initialized(
            "var object = {}; object[/unsupported/] = 1; object.field = 3;",
            &["object"],
        );
        assert!(matches!(values.as_slice(), [Value::Object(_)]));
        assert!(errors.is_empty(), "unexpected setup failures: {errors:?}");
    }
}
