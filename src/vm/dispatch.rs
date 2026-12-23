//! Decodes opcodes by executing the decoding statements from the dispatch loop.
//!
//! Decoding varies by build. The current build mixes a hash of the program position into each
//! opcode, so a table indexed by dispatch key and byte is insufficient.
//!
//! The loop tries an inline fast path for common instructions, then falls back to decoding. Skip
//! the fast path and execute only the fallback statements. These advance the program counter,
//! produce the switch value as the opcode, and store the next dispatch key in its register.

use std::{ptr, slice};

use anyhow::{Context, Result, bail};
use oxc::ast::ast::{Expression, ForStatementInit, Function, Statement, VariableDeclaration};
use oxc::span::GetSpan;
use oxc::syntax::operator::BinaryOperator;

use super::extract::{Argument, DispatchLoop, array_dispatch_call, resolve_table_array};
use super::interpret::{self, Routine};
use super::session::Session;
use super::value::Value;
use crate::js::ast::Script;

/// The opcode decoder extracted from the dispatch loop.
pub(crate) struct Dispatch<'a> {
    pub(super) decoder: Decoder<'a>,
    /// Values passed to each loop parameter.
    pub(super) arguments: Vec<Argument>,
}

/// The dispatch loop's decoding statements, run as
/// `function(<loop parameters>) { var <loop locals>; <decoding>; return <opcode>; }`.
pub(crate) struct Decoder<'a> {
    /// The dispatch loop, whose parameters the decoder takes.
    pub(crate) function: &'a Function<'a>,
    /// The loop's local declarations, run without their initializers.
    pub(crate) declarations: Vec<&'a VariableDeclaration<'a>>,
    pub(crate) initializer: Option<&'a ForStatementInit<'a>>,
    pub(crate) decoding: &'a [Statement<'a>],
    /// The switch discriminant, a local holding the opcode.
    pub(crate) opcode: &'a Expression<'a>,
}

impl Decoder<'_> {
    /// The decoder as a routine the interpreter runs.
    pub(crate) fn routine(&self) -> Routine<'_> {
        Routine {
            parameters: &self.function.params,
            declarations: &self.declarations,
            initializer: self.initializer,
            statements: self.decoding,
            returns: Some(self.opcode),
            address: ptr::from_ref(self).addr(),
        }
    }
}

/// Decoded opcode and dispatch key for one program byte.
#[derive(Clone, Copy, Debug, PartialEq)]
pub(crate) struct Decoded {
    /// The handler position after decoding and any re-entry.
    pub(crate) pc: u32,
    pub(crate) opcode: u8,
    /// Key used to decode the instruction operands and the next opcode.
    pub(crate) key: u8,
}

impl<'a> Dispatch<'a> {
    pub(crate) fn from_loop(script: Script<'a>, dispatch: &DispatchLoop<'a>) -> Result<Self> {
        let function = dispatch.function;
        let body = function
            .body
            .as_deref()
            .context("the dispatch loop function has no body")?;
        let (looping, initializer) = body
            .statements
            .iter()
            .find_map(|statement| match statement {
                Statement::WhileStatement(looping) => Some((&looping.body, None)),
                Statement::ForStatement(looping) => Some((&looping.body, looping.init.as_ref())),
                _ => None,
            })
            .context("the dispatch loop function has no loop")?;
        let statements = block_statements(looping);

        // Try switch-based dispatch first.
        if let Some((at, switch)) =
            statements
                .iter()
                .enumerate()
                .find_map(|(at, statement)| match statement {
                    Statement::SwitchStatement(switch) => Some((at, switch)),
                    _ => None,
                })
        {
            return Self::from_switch(script, dispatch, function, body, statements, at, switch);
        }

        // Fallback: array-dispatch via computed table call `(0, IY[pc])(m)`.
        Self::from_array(script, dispatch, function, body, statements, initializer)
    }

    /// Creates a Dispatch from a switch-based dispatch loop.
    fn from_switch(
        script: Script<'a>,
        dispatch: &DispatchLoop<'a>,
        function: &'a Function<'a>,
        body: &'a oxc::ast::ast::FunctionBody<'a>,
        statements: &'a [Statement<'a>],
        at: usize,
        switch: &'a oxc::ast::ast::SwitchStatement<'a>,
    ) -> Result<Self> {
        let opcode = &switch.discriminant;
        let Expression::Identifier(opcode_name) = opcode else {
            bail!("the dispatch switch is not on a local");
        };
        let prefix = &statements[..at];
        // Match `<opcode> = <fast path>; if (<opcode> < 0) { <decoding> }`.
        let is_opcode = |expression: &Expression<'a>| {
            matches!(expression, Expression::Identifier(name)
                if script.binding(name) == script.binding(opcode_name))
        };
        let decoding = match prefix.last() {
            Some(Statement::IfStatement(branch))
                if branch.alternate.is_none() && is_negative(&branch.test, is_opcode) =>
            {
                block_statements(&branch.consequent)
            }
            _ => prefix,
        };
        // Keep the loop local declarations, without their initializers.
        let declarations = body
            .statements
            .iter()
            .chain(prefix)
            .filter_map(|statement| match statement {
                Statement::VariableDeclaration(declaration) if !declaration.kind.is_using() => {
                    Some(&**declaration)
                }
                _ => None,
            })
            .collect();
        Ok(Self {
            decoder: Decoder {
                function,
                declarations,
                initializer: None,
                decoding,
                opcode,
            },
            arguments: dispatch.arguments.clone(),
        })
    }

    /// Creates a Dispatch from an array-dispatch loop: `(0, IY[pc])(m)`.
    /// The table index expression (pc) is the decoder opcode.
    fn from_array(
        script: Script<'a>,
        dispatch: &DispatchLoop<'a>,
        function: &'a Function<'a>,
        body: &'a oxc::ast::ast::FunctionBody<'a>,
        statements: &'a [Statement<'a>],
        initializer: Option<&'a ForStatementInit<'a>>,
    ) -> Result<Self> {
        let machine = dispatch
            .machine()
            .context("the array dispatch loop takes no machine")?;
        let descriptor = array_dispatch_call(script, function, machine)?
            .context("the dispatch loop has no array-dispatch call")?;
        resolve_table_array(script, descriptor.table)?;
        let at = statements
            .iter()
            .position(|statement| statement.span().contains_inclusive(descriptor.call.span()))
            .context("the array-dispatch call is not in the dispatch loop")?;
        let prefix = &statements[..at];

        // Keep the loop local declarations, without their initializers.
        let declarations = body
            .statements
            .iter()
            .chain(prefix)
            .filter_map(|statement| match statement {
                Statement::VariableDeclaration(declaration) if !declaration.kind.is_using() => {
                    Some(&**declaration)
                }
                _ => None,
            })
            .collect();

        Ok(Self {
            decoder: Decoder {
                function,
                declarations,
                initializer,
                decoding: prefix,
                opcode: descriptor.index,
            },
            arguments: dispatch.arguments.clone(),
        })
    }

    /// Decodes the opcode at `pc` using `key`. Returns the reason if decoding stops.
    pub(crate) fn decode<'ast>(
        &'ast self,
        session: &Session<'ast>,
        program: &[u8],
        pc: u32,
        key: u8,
    ) -> Result<Decoded, String> {
        let arguments = self
            .arguments
            .iter()
            .map(|argument| match argument {
                Argument::Machine => Value::Machine,
                Argument::Registers => Value::Registers,
                Argument::Program => Value::Program,
                Argument::Selector(selector) => Value::Number(f64::from(*selector)),
                Argument::Other => Value::Undefined,
            })
            .collect();
        interpret::decode(session, program, self.decoder.routine(), arguments, pc, key)
    }
}

/// The statements of a block, or `statement` alone.
fn block_statements<'b, 'a>(statement: &'b Statement<'a>) -> &'b [Statement<'a>] {
    match statement {
        Statement::BlockStatement(block) => &block.body,
        statement => slice::from_ref(statement),
    }
}

/// Matches `<opcode> < 0` or `0 > <opcode>`.
fn is_negative<'a>(test: &Expression<'a>, is_opcode: impl Fn(&Expression<'a>) -> bool) -> bool {
    let Expression::BinaryExpression(test) = test.without_parentheses() else {
        return false;
    };
    match test.operator {
        BinaryOperator::LessThan => is_opcode(&test.left) && test.right.is_number_0(),
        BinaryOperator::GreaterThan => test.left.is_number_0() && is_opcode(&test.right),
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::js::ast::ParsedScript;
    use crate::vm::registers::Members;
    use oxc::ast::AstKind;

    fn declared_dispatch<'a>(script: Script<'a>) -> &'a Function<'a> {
        script
            .program
            .body
            .iter()
            .find_map(|statement| match statement {
                Statement::FunctionDeclaration(function)
                    if function.id.as_ref().is_some_and(|id| id.name == "dispatch") =>
                {
                    Some(script.lend(&**function, AstKind::as_function))
                }
                _ => None,
            })
            .expect("expected dispatch declaration")
    }

    #[test]
    fn for_loop_provides_decoder_body() {
        let parsed = ParsedScript::parse(
            "t",
            "function dispatch(m) { for (setup; condition; update) { switch (x) { case 0: handlerA(m); break; } } }",
        )
        .unwrap();
        let script = parsed.script();
        let function = declared_dispatch(script);
        let dispatch = Dispatch::from_loop(
            script,
            &DispatchLoop {
                function,
                arguments: vec![Argument::Machine],
                members: Members::default(),
            },
        )
        .unwrap();
        assert!(matches!(dispatch.decoder.opcode, Expression::Identifier(_)));
        assert!(dispatch.decoder.decoding.is_empty());
    }

    // ── Array-dispatch decoder tests ────────────────────────────────────────
    // These tests define the contract for array-dispatch fallback in
    // Dispatch::from_loop. Pattern: for (...) { ... (0, IY[pc])(m) } where
    // the table index expression (pc) is the decoder opcode.

    #[test]
    fn array_dispatch_for_loop_provides_decoder_body() {
        let parsed = ParsedScript::parse(
            "t",
            "var IY = []; function dispatch(m, pc) { for (;;) { (0, IY[pc])(m); } }",
        )
        .unwrap();
        let script = parsed.script();
        let function = declared_dispatch(script);
        let dispatch = Dispatch::from_loop(
            script,
            &DispatchLoop {
                function,
                arguments: vec![Argument::Machine],
                members: Members::default(),
            },
        )
        .unwrap();
        // The opcode should be the table index expression (pc).
        assert!(matches!(dispatch.decoder.opcode, Expression::Identifier(_)));
        // The decoding statements should be empty (no prefix before the call).
        assert!(dispatch.decoder.decoding.is_empty());
    }

    #[test]
    fn array_dispatch_while_loop_provides_decoder_body() {
        let parsed = ParsedScript::parse(
            "t",
            "var IY = []; function dispatch(m, pc) { while (true) { (0, IY[pc])(m); } }",
        )
        .unwrap();
        let script = parsed.script();
        let function = declared_dispatch(script);
        let dispatch = Dispatch::from_loop(
            script,
            &DispatchLoop {
                function,
                arguments: vec![Argument::Machine],
                members: Members::default(),
            },
        )
        .unwrap();
        assert!(matches!(dispatch.decoder.opcode, Expression::Identifier(_)));
    }

    #[test]
    fn array_dispatch_with_decoding_prefix() {
        // Array dispatch with statements before the call (decoding prefix).
        let parsed = ParsedScript::parse(
            "t",
            "var IY = []; function dispatch(m, pc) { for (;;) { pc = decode(pc); (0, IY[pc])(m); } }",
        )
        .unwrap();
        let script = parsed.script();
        let function = declared_dispatch(script);
        let dispatch = Dispatch::from_loop(
            script,
            &DispatchLoop {
                function,
                arguments: vec![Argument::Machine],
                members: Members::default(),
            },
        )
        .unwrap();
        assert!(matches!(dispatch.decoder.opcode, Expression::Identifier(_)));
        // The decoding statements should include the prefix.
        assert_eq!(dispatch.decoder.decoding.len(), 1);
    }

    #[test]
    fn array_dispatch_without_sequence_expression() {
        // Direct IY[pc](m) supplies IY as this and is not detached dispatch.
        let parsed = ParsedScript::parse(
            "t",
            "var IY = []; function dispatch(m, pc) { for (;;) { IY[pc](m); } }",
        )
        .unwrap();
        let script = parsed.script();
        let function = declared_dispatch(script);
        let result = Dispatch::from_loop(
            script,
            &DispatchLoop {
                function,
                arguments: vec![Argument::Machine],
                members: Members::default(),
            },
        );
        assert!(
            result.is_err(),
            "direct computed member calls must be rejected"
        );
    }

    #[test]
    fn array_dispatch_opcode_is_table_index() {
        // Verify that the opcode expression is the table index, not something else.
        let parsed = ParsedScript::parse(
            "t",
            "var IY = []; function dispatch(m, key) { for (;;) { (0, IY[key])(m); } }",
        )
        .unwrap();
        let script = parsed.script();
        let function = declared_dispatch(script);
        let dispatch = Dispatch::from_loop(
            script,
            &DispatchLoop {
                function,
                arguments: vec![Argument::Machine],
                members: Members::default(),
            },
        )
        .unwrap();
        // The opcode should be the identifier "key".
        if let Expression::Identifier(name) = dispatch.decoder.opcode {
            assert_eq!(name.name, "key");
        } else {
            panic!("expected identifier opcode");
        }
    }

    #[test]
    fn array_dispatch_preserves_switch_behavior() {
        // Ensure switch-based dispatch still works.
        let parsed = ParsedScript::parse(
            "t",
            "function dispatch(m) { for (;;) { switch (x) { case 0: handlerA(m); break; } } }",
        )
        .unwrap();
        let script = parsed.script();
        let function = declared_dispatch(script);
        let dispatch = Dispatch::from_loop(
            script,
            &DispatchLoop {
                function,
                arguments: vec![Argument::Machine],
                members: Members::default(),
            },
        )
        .unwrap();
        assert!(matches!(dispatch.decoder.opcode, Expression::Identifier(_)));
    }

    #[test]
    fn array_dispatch_rejects_non_identifier_index() {
        // Non-identifier index (e.g., member expression) should fail.
        let parsed = ParsedScript::parse(
            "t",
            "var IY = []; function dispatch(m) { for (;;) { (0, IY[m.pc])(m); } }",
        )
        .unwrap();
        let script = parsed.script();
        let function = declared_dispatch(script);
        let result = Dispatch::from_loop(
            script,
            &DispatchLoop {
                function,
                arguments: vec![Argument::Machine],
                members: Members::default(),
            },
        );
        assert!(result.is_err(), "non-identifier index should fail");
    }

    #[test]
    fn array_dispatch_with_local_declarations() {
        // Array dispatch with local variable declarations.
        let parsed = ParsedScript::parse(
            "t",
            "var IY = []; function dispatch(m, pc) { var x, y; for (;;) { (0, IY[pc])(m); } }",
        )
        .unwrap();
        let script = parsed.script();
        let function = declared_dispatch(script);
        let dispatch = Dispatch::from_loop(
            script,
            &DispatchLoop {
                function,
                arguments: vec![Argument::Machine],
                members: Members::default(),
            },
        )
        .unwrap();
        // Local declarations should be preserved.
        assert_eq!(dispatch.decoder.declarations.len(), 1);
    }

    #[test]
    fn array_dispatch_no_loop_fails() {
        // Dispatch without a loop should fail.
        let parsed = ParsedScript::parse(
            "t",
            "var IY = []; function dispatch(m, pc) { (0, IY[pc])(m); }",
        )
        .unwrap();
        let script = parsed.script();
        let function = declared_dispatch(script);
        let result = Dispatch::from_loop(
            script,
            &DispatchLoop {
                function,
                arguments: vec![Argument::Machine],
                members: Members::default(),
            },
        );
        assert!(result.is_err(), "dispatch without loop should fail");
    }

    #[test]
    fn array_dispatch_multiple_statements_in_loop() {
        // Array dispatch with multiple statements in the loop body.
        let parsed = ParsedScript::parse(
            "t",
            "var IY = []; function dispatch(m, pc) { for (;;) { var temp = pc; pc = temp + 1; (0, IY[pc])(m); } }",
        )
        .unwrap();
        let script = parsed.script();
        let function = declared_dispatch(script);
        let dispatch = Dispatch::from_loop(
            script,
            &DispatchLoop {
                function,
                arguments: vec![Argument::Machine],
                members: Members::default(),
            },
        )
        .unwrap();
        assert!(matches!(dispatch.decoder.opcode, Expression::Identifier(_)));
        // The decoding statements should include the prefix statements.
        assert_eq!(dispatch.decoder.decoding.len(), 2);
    }

    #[test]
    fn array_dispatch_allows_temporary_negative_index() {
        let parsed = ParsedScript::parse(
            "t",
            "var IY = []; function dispatch(m, Ij) { for (;;) { Ij = -1; (0, IY[Ij])(m); } }",
        )
        .unwrap();
        let script = parsed.script();
        let function = declared_dispatch(script);
        let dispatch = Dispatch::from_loop(
            script,
            &DispatchLoop {
                function,
                arguments: vec![Argument::Machine],
                members: Members::default(),
            },
        )
        .expect("a temporary negative index is a decoding concern, not an extraction error");
        assert!(
            matches!(dispatch.decoder.opcode, Expression::Identifier(name) if name.name == "Ij")
        );
        assert_eq!(dispatch.decoder.decoding.len(), 1);
    }

    #[test]
    fn array_dispatch_rejects_nested_and_ambiguous_sites() {
        for body in [
            "for (;;) { function nested() { (0, IY[pc])(m); } }",
            "for (;;) { (0, IY[pc])(m); (0, IY[pc])(m); }",
        ] {
            let source = format!("var IY = []; function dispatch(m, pc) {{ {body} }}");
            let parsed = ParsedScript::parse("t", &source).unwrap();
            let script = parsed.script();
            let function = declared_dispatch(script);
            let result = Dispatch::from_loop(
                script,
                &DispatchLoop {
                    function,
                    arguments: vec![Argument::Machine],
                    members: Members::default(),
                },
            );
            assert!(result.is_err(), "invalid dispatch site must fail: {source}");
        }
    }

    #[test]
    fn array_dispatch_rejects_reassigned_or_spread_table() {
        for table in ["var IY = []; IY = [];", "var IY = [...handlers];"] {
            let source =
                format!("{table} function dispatch(m, pc) {{ for (;;) {{ (0, IY[pc])(m); }} }}");
            let parsed = ParsedScript::parse("t", &source).unwrap();
            let script = parsed.script();
            let function = declared_dispatch(script);
            let result = Dispatch::from_loop(
                script,
                &DispatchLoop {
                    function,
                    arguments: vec![Argument::Machine],
                    members: Members::default(),
                },
            );
            assert!(result.is_err(), "invalid table must fail: {source}");
        }
    }

    #[test]
    fn array_dispatch_accepts_local_identifier_sequence_prefix() {
        let parsed = ParsedScript::parse(
            "t",
            "var IY = []; function dispatch(m, pc) { for (;;) { var zero = 0; (zero, IY[pc])(m); } }",
        )
        .unwrap();
        let script = parsed.script();
        let function = declared_dispatch(script);
        let dispatch = Dispatch::from_loop(
            script,
            &DispatchLoop {
                function,
                arguments: vec![Argument::Machine],
                members: Members::default(),
            },
        )
        .expect("reading a local sequence prefix has no side effects");
        assert!(
            matches!(dispatch.decoder.opcode, Expression::Identifier(name) if name.name == "pc")
        );
    }

    #[test]
    fn array_dispatch_executes_for_initializer_before_prefix() {
        let parsed = ParsedScript::parse(
            "t",
            "var IY = []; function dispatch(m, pc) { for (pc = 23;;) { (0, IY[pc])(m); } }",
        )
        .unwrap();
        let script = parsed.script();
        let function = declared_dispatch(script);
        let dispatch = Dispatch::from_loop(
            script,
            &DispatchLoop {
                function,
                arguments: vec![Argument::Machine],
                members: Members::default(),
            },
        )
        .unwrap();
        assert!(
            dispatch.decoder.initializer.is_some(),
            "for-init must run before the loop prefix"
        );
        assert!(dispatch.decoder.decoding.is_empty());
    }
}
