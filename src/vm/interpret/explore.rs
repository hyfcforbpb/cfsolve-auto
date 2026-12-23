//! Explores feasible paths through an instruction handler.

use std::rc::Rc;
use std::{mem, ptr};

use super::copies::Copies;
use super::intrinsic;
use super::plan::Routine;
use super::run::{Decrypted, Run, Snapshot, Stop};
use crate::vm::dispatch::Decoded;
use crate::vm::output::Path;
use crate::vm::session::{HandlerFunction, Session};
use crate::vm::value::{Callable, Value};
use crate::vm::{HashMap, convert};

/// Maximum symbolic branches explored per handler.
pub(crate) const MAXIMUM_PATHS: usize = 64;

/// Total handler runs, including equivalent paths discarded after comparison.
const MAXIMUM_ATTEMPTS: usize = 4096;

/// One instruction's handler, ready to run.
pub(crate) struct Invocation<'session, 'ast> {
    pub session: &'session Session<'ast>,
    pub program: &'session [u8],
    /// The position after the opcode byte, where the operands start.
    pub pc: u32,
    /// The dispatch key the opcode byte leaves.
    pub key: u8,
    pub handler: HandlerFunction<'ast>,
    /// The machine followed by the constants the dispatch case passes.
    pub handler_arguments: &'session [Value<'ast>],
    /// The instance fields the constructor derives from the program.
    pub fields: &'session HashMap<String, Value<'ast>>,
    /// Strings decrypted from the program so far.
    pub decrypted: &'session Decrypted<'ast>,
    /// Registers whose values are known, such as a candidate string.
    pub known: &'session [(u8, Value<'ast>)],
}

#[derive(Default)]
pub(crate) struct Ways<'ast> {
    pub taken: Vec<Way<'ast>>,
    /// Exceptions from paths that rejected the instruction's operands.
    pub faults: Vec<String>,
}

pub(crate) struct Way<'ast> {
    pub path: Path,
    /// Final values of the instance fields this path read or wrote.
    pub fields: HashMap<String, Value<'ast>>,
}

/// Runs the handler for each feasible combination of symbolic branches, depth-first with true
/// before false. Returns `None` if there are more than [`MAXIMUM_PATHS`].
///
/// Paths that differ only after the top-level statement where the handler's first branch was
/// seen resume from a [`Snapshot`] taken before it rather than rerunning the whole handler.
/// Each path still sees exactly the state a rerun would.
#[must_use]
pub(crate) fn explore<'ast>(invocation: &Invocation<'_, 'ast>) -> Option<Ways<'ast>> {
    let session = invocation.session;
    let handler = invocation.handler;
    let (address, plan) = match handler {
        HandlerFunction::Function(function) => {
            let address = intrinsic::address(function);
            // `Run::script` runs these natively or caches them, rather than through a slot plan.
            let special = session.intrinsics.contains_key(&address)
                || session
                    .record_decoder
                    .is_some_and(|decoder| ptr::eq(decoder, function));
            let plan = if special {
                None
            } else {
                Routine::function(function)
                    .and_then(|routine| session.compiled.slots(session.script, routine))
            };
            (address, plan)
        }
        // Arrows use the scoped arrow compiler, including expression-bodied arrows.
        HandlerFunction::Arrow(arrow) => (ptr::from_ref(arrow).addr(), None),
    };
    // A run that thaws a shared session object leaves no results; explore again with the
    // object copied.
    'explore: loop {
        let branching = session
            .branching
            .borrow()
            .get(&address)
            .copied()
            .unwrap_or_default();
        // Snapshots usually repay their copying only for handlers whose instructions have
        // averaged at least 1.5 runs.
        let split = branching
            .statement
            .filter(|&statement| statement > 0 && 2 * branching.runs >= 3 * branching.instructions);
        let mut ways = Ways::default();
        let mut decisions = Vec::new();
        let mut snapshot: Option<Snapshot<'ast>> = None;
        for _ in 0..MAXIMUM_ATTEMPTS {
            let resumed = snapshot
                .as_ref()
                .filter(|snapshot| snapshot.resumes(&decisions));
            let (mut run, outcome, copied) = match (plan.as_deref(), resumed) {
                (Some(plan), Some(snapshot)) => {
                    let (mut run, mut locals, copied) =
                        Run::resume(invocation, snapshot, decisions);
                    // Snapshot locals are dropped rather than returned to the spare buffers.
                    let outcome = run.handler_statements(
                        plan,
                        snapshot.statement,
                        &mut locals,
                        &mut |_, _, _| {},
                    );
                    (run, outcome, copied)
                }
                (Some(plan), None) => {
                    let mut run = Run::handler(invocation, decisions);
                    let mut taken = None;
                    // The last top-level statement started before any decision was consumed.
                    let mut undecided = None;
                    let outcome = run.call_handler(
                        plan,
                        Value::Undefined,
                        invocation.handler_arguments.to_vec(),
                        &mut |run, statement, locals| {
                            if run.branches.decided == 0 {
                                undecided = Some(statement);
                            }
                            if split == Some(statement) {
                                taken = run.snapshot(statement, locals);
                            }
                        },
                    );
                    if branching.statement.is_none()
                        && !run.thawed
                        && run.branches.decided > 0
                        && let Some(statement) = undecided
                    {
                        let mut learned = session.branching.borrow_mut();
                        learned
                            .entry(address)
                            .or_default()
                            .statement
                            .get_or_insert(statement);
                    }
                    snapshot = taken;
                    (run, outcome, Vec::new())
                }
                (None, _) => {
                    let mut run = Run::handler(invocation, decisions);
                    let handler = match handler {
                        HandlerFunction::Function(function) => Callable::Script {
                            name: None,
                            function,
                            scope: None,
                        },
                        HandlerFunction::Arrow(arrow) => Callable::Arrow {
                            arrow,
                            this: Value::Undefined,
                            scope: None,
                        },
                    };
                    let outcome = run.invoke(
                        &handler,
                        Value::Undefined,
                        invocation.handler_arguments.to_vec(),
                    );
                    (run, outcome, Vec::new())
                }
            };
            decisions = mem::take(&mut run.branches.decisions);
            decisions.truncate(run.branches.decided);
            let thawed = run.thawed;
            let scopes = run.scopes();
            let fields = mem::take(&mut run.fields);
            let way = run.finish(outcome);
            // Clear captured scopes to break cycles between functions and the scopes holding
            // them.
            for scope in scopes.into_iter().chain(copied) {
                scope.borrow_mut().variables.clear();
            }
            if thawed {
                continue 'explore;
            }
            match way {
                Ok(path) => {
                    if !ways.taken.iter().any(|existing| {
                        existing.path.effects == path.effects
                            && existing.path.exit == path.exit
                            && same_fields(&existing.fields, &fields)
                    }) {
                        ways.taken.push(Way { path, fields });
                        if ways.taken.len() > MAXIMUM_PATHS {
                            return None;
                        }
                    }
                }
                Err(fault) => ways.faults.push(fault),
            }
            // Retry the last branch taken as `true` that has not yet been tried as `false`.
            while decisions.last() == Some(&false) {
                decisions.pop();
            }
            let Some(last) = decisions.last_mut() else {
                let mut learned = session.branching.borrow_mut();
                let learned = learned.entry(address).or_default();
                learned.instructions += 1;
                learned.runs += ways.taken.len() + ways.faults.len();
                return Some(ways);
            };
            *last = false;
        }
        break None;
    }
}

/// Whether two paths' final instance fields are equivalent for dedup. Unlike [`Value::expr`],
/// which collapses distinct opaque values (functions, symbols, sets, maps, …) into the same
/// `Term::Opaque`, this compares conservatively so paths that end with distinct opaque field
/// values are never merged.
fn same_fields<'ast>(
    left: &HashMap<String, Value<'ast>>,
    right: &HashMap<String, Value<'ast>>,
) -> bool {
    left.len() == right.len()
        && left.iter().all(|(name, value)| {
            right
                .get(name)
                .is_some_and(|other| same_value(value, other))
        })
}

/// Conservative value equality for path dedup: primitives compare by contents, symbolic values by
/// their term, and opaque values (arrays, objects, sets, maps, functions, symbols) by `Rc`
/// identity so distinct instances are never treated as equal.
fn same_value<'ast>(left: &Value<'ast>, right: &Value<'ast>) -> bool {
    match (left, right) {
        (Value::Undefined, Value::Undefined) | (Value::Null, Value::Null) => true,
        (Value::Bool(a), Value::Bool(b)) => a == b,
        // Compare bit patterns so distinct numbers (including 0.0 vs -0.0) are never merged.
        (Value::Number(a), Value::Number(b)) => a.to_bits() == b.to_bits(),
        (Value::String(a), Value::String(b)) => a == b,
        (Value::Symbolic(a), Value::Symbolic(b)) => a == b,
        (Value::Unavailable(a), Value::Unavailable(b)) => Rc::ptr_eq(a, b),
        (Value::Array(a), Value::Array(b)) => Rc::ptr_eq(a, b),
        (Value::Object(a), Value::Object(b)) => Rc::ptr_eq(a, b),
        (Value::Set(a), Value::Set(b)) => Rc::ptr_eq(a, b),
        (Value::Map(a), Value::Map(b)) => Rc::ptr_eq(a, b),
        (Value::Function(a), Value::Function(b)) => Rc::ptr_eq(a, b),
        (Value::Symbol(a), Value::Symbol(b)) => Rc::ptr_eq(a, b),
        // Namespaces are identified by their path, not their allocation.
        (Value::Namespace(a), Value::Namespace(b)) => a == b,
        (Value::Machine, Value::Machine)
        | (Value::Registers, Value::Registers)
        | (Value::Program, Value::Program)
        | (Value::Cells, Value::Cells) => true,
        (Value::RegisterSlots(a), Value::RegisterSlots(b)) => a == b,
        (Value::Cell(a), Value::Cell(b)) => a == b,
        _ => false,
    }
}

/// What exploration has learned about a handler's paths.
#[derive(Clone, Copy, Default)]
pub(crate) struct Branching {
    /// The top-level statement where its first decision was seen.
    statement: Option<usize>,
    /// Instructions explored.
    instructions: usize,
    /// Runs the explored instructions took.
    runs: usize,
}

/// Runs `decoder` after setting the program counter and dispatch key registers. Returns the decoded
/// opcode and updated key, or the reason execution stopped.
pub(crate) fn decode<'ast>(
    session: &Session<'ast>,
    program: &[u8],
    decoder: Routine<'ast>,
    arguments: Vec<Value<'ast>>,
    pc: u32,
    key: u8,
) -> Result<Decoded, String> {
    // A run that thaws a shared session object decodes again with the object copied.
    let (outcome, next, position) = loop {
        let mut run = Run::new(session, program, Vec::new(), Some(Copies::default()));
        run.sharing = true;
        if session.captured {
            for (register, value) in &session.initial {
                let value = run.isolate(value);
                run.registers.insert(*register, value);
            }
            if let Some(tags) = &session.captured_tags {
                for (register, tag) in tags {
                    let tag = run.isolate(tag);
                    run.tags.insert(*register, tag);
                }
            }
        }
        run.start_at(pc, key);
        let outcome = run.routine(decoder, None, Value::Undefined, arguments.clone());
        let next = run.register_value(session.layout.key);
        let position = run.register_value(session.layout.pc);
        for scope in run.scopes() {
            scope.borrow_mut().variables.clear();
        }
        if !run.thawed {
            break (outcome, next, position);
        }
    };
    let opcode = outcome.map_err(|stop| match *stop {
        Stop::Throw(value) => format!("throws {}", value.expr()),
        Stop::Unsupported(reason) => reason,
    })?;
    let byte = |value: &Value<'_>| value.number().and_then(convert::byte);
    let pc = if session.captured {
        position.number().and_then(convert::position)
    } else {
        Some(pc + 1)
    };
    match (byte(&opcode), byte(&next), pc) {
        (Some(opcode), Some(key), Some(pc)) => Ok(Decoded { pc, opcode, key }),
        _ => Err(format!(
            "decoding leaves opcode {} and key {}",
            opcode.expr(),
            next.expr()
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::js::ast::ParsedScript;
    use crate::vm::extract::{self, Argument, DispatchLoop};
    use crate::vm::output::Exit;
    use crate::vm::registers::Members;
    use crate::vm::session::Layout;
    use oxc::ast::AstKind;

    #[test]
    fn slot_and_scoped_handlers_receive_the_same_numeric_arguments() {
        let parsed = ParsedScript::parse(
            "t",
            "function handler(machine, a, b) { machine.answer = a * 10 + b; }",
        )
        .unwrap();
        let mut session = Session::empty(parsed.script());
        session.layout = Layout {
            pc: 240,
            key: 241,
            program: 242,
            cells: 243,
            special: 0,
        };
        let program = [];
        let fields = HashMap::default();
        let decrypted = Decrypted::default();
        let known = [];
        let arguments = [Value::Machine, Value::Number(2.0), Value::Number(3.0)];
        for disabled in [false, true] {
            session.compiled.disabled.set(disabled);
            let invocation = Invocation {
                session: &session,
                program: &program,
                pc: 1,
                key: 0,
                handler: HandlerFunction::Function(session.declared("handler")),
                handler_arguments: &arguments,
                fields: &fields,
                decrypted: &decrypted,
                known: &known,
            };
            let ways = explore(&invocation).expect("the handler has one feasible path");
            assert!(ways.faults.is_empty(), "{:?}", ways.faults);
            assert_eq!(ways.taken.len(), 1);
            let answer = ways.taken[0].fields.get("answer").unwrap();
            assert_eq!(
                answer.number(),
                Some(23.0),
                "slot plans disabled: {disabled}"
            );
        }
    }

    #[test]
    fn arrow_handlers_execute_with_block_and_expression_bodies() {
        let parsed = ParsedScript::parse(
            "t",
            "var block = (machine, a, b) => { machine.answer = a * 10 + b; }; \
             var expression = (machine, a, b) => machine.answer = a * 10 + b;",
        )
        .unwrap();
        let script = parsed.script();
        let arrows: Vec<_> = script
            .nodes
            .iter()
            .filter_map(|node| match node.kind() {
                AstKind::ArrowFunctionExpression(arrow) => Some(arrow),
                _ => None,
            })
            .collect();
        assert_eq!(arrows.len(), 2);
        let mut session = Session::empty(script);
        session.layout = Layout {
            pc: 240,
            key: 241,
            program: 242,
            cells: 243,
            special: 0,
        };
        let program = [];
        let fields = HashMap::default();
        let decrypted = Decrypted::default();
        let known = [];
        let arguments = [Value::Machine, Value::Number(2.0), Value::Number(3.0)];
        for arrow in arrows {
            for disabled in [false, true] {
                session.compiled.disabled.set(disabled);
                let invocation = Invocation {
                    session: &session,
                    program: &program,
                    pc: 1,
                    key: 0,
                    handler: HandlerFunction::Arrow(arrow),
                    handler_arguments: &arguments,
                    fields: &fields,
                    decrypted: &decrypted,
                    known: &known,
                };
                let ways = explore(&invocation).expect("the arrow handler has one feasible path");
                assert!(ways.faults.is_empty(), "{:?}", ways.faults);
                assert_eq!(ways.taken.len(), 1);
                assert_eq!(
                    ways.taken[0].fields.get("answer").unwrap().number(),
                    Some(23.0)
                );
            }
        }
    }

    fn dispatch_loop<'a>(script: crate::js::ast::Script<'a>) -> DispatchLoop<'a> {
        DispatchLoop {
            function: script
                .functions()
                .find(|function| function.id.as_ref().is_some_and(|id| id.name == "dispatch"))
                .expect("the dispatch function is declared"),
            arguments: vec![Argument::Machine],
            members: Members::default(),
        }
    }

    fn branching_invocation<'session, 'ast>(
        session: &'session Session<'ast>,
        handler: HandlerFunction<'ast>,
        fields: &'session HashMap<String, Value<'ast>>,
        decrypted: &'session Decrypted<'ast>,
    ) -> Invocation<'session, 'ast> {
        Invocation {
            session,
            program: &[],
            pc: 40,
            key: 9,
            handler,
            handler_arguments: &[Value::Machine],
            fields,
            decrypted,
            known: &[],
        }
    }

    fn branching_handler(script: crate::js::ast::Script<'_>) -> HandlerFunction<'_> {
        let functions = extract::functions(&script.program.body);
        extract::handlers(script, &functions, &dispatch_loop(script))
            .expect("branching handler extracts")[&101]
            .function
    }

    fn branching_session(script: crate::js::ast::Script<'_>) -> Session<'_> {
        let mut session = Session::empty(script);
        session.layout = Layout {
            pc: 240,
            key: 241,
            program: 242,
            cells: 243,
            special: 0,
        };
        session
    }

    #[test]
    fn equivalent_branch_outputs_do_not_exhaust_the_unique_path_limit() {
        let parsed = ParsedScript::parse(
            "test",
            "function handle(m) {
                if (m.r[1]) m.r.i += 0;
                if (m.r[2]) m.r.i += 0;
                if (m.r[3]) m.r.i += 0;
                if (m.r[4]) m.r.i += 0;
                if (m.r[5]) m.r.i += 0;
                if (m.r[6]) m.r.i += 0;
                if (m.r[7]) m.r.i += 0;
                m.r.i++;
            }
             function dispatch(m) { switch (m.r.d) { case 101: handle(m); break; } }",
        )
        .expect("test script must parse");
        let script = parsed.script();
        let handler = branching_handler(script);
        let fields = HashMap::from_iter([("r".into(), Value::Registers)]);
        let decrypted = Decrypted::default();
        let session = branching_session(script);
        let ways = explore(&branching_invocation(
            &session, handler, &fields, &decrypted,
        ))
        .expect("128 equivalent decision combinations stay bounded");
        assert_eq!(ways.taken.len(), 1, "{:?}", ways.faults);
        assert_eq!(ways.taken[0].path.exit, Exit::Next { pc: 41, key: 9 });
    }

    #[test]
    fn genuinely_distinct_paths_still_exhaust_the_unique_path_limit() {
        let parsed = ParsedScript::parse(
            "test",
            "function handle(m) {
                if (m.r[1]) m.r[31] = 1;
                if (m.r[2]) m.r[32] = 2;
                if (m.r[3]) m.r[33] = 3;
                if (m.r[4]) m.r[34] = 4;
                if (m.r[5]) m.r[35] = 5;
                if (m.r[6]) m.r[36] = 6;
                if (m.r[7]) m.r[37] = 7;
                m.r.i++;
            }
             function dispatch(m) { switch (m.r.d) { case 101: handle(m); break; } }",
        )
        .expect("test script must parse");
        let script = parsed.script();
        let handler = branching_handler(script);
        let fields = HashMap::from_iter([("r".into(), Value::Registers)]);
        let decrypted = Decrypted::default();
        let session = branching_session(script);
        assert!(
            explore(&branching_invocation(
                &session, handler, &fields, &decrypted
            ))
            .is_none()
        );
    }

    /// C1: `Value::expr` collapses distinct functions and symbols into the same `Term::Opaque`,
    /// so dedup must compare fields conservatively. Two paths with identical effects and exit but
    /// fields holding distinct `Function`/`Symbol` values must remain distinct.
    #[test]
    fn distinct_opaque_field_values_are_not_merged() {
        // Two distinct bound functions: expr() collapses both to `Opaque("function")`.
        let function_a = Value::function(Callable::Bind(Value::Undefined));
        let function_b = Value::function(Callable::Bind(Value::Undefined));
        // Sanity: expr() collapses both to the same opaque term, the C1 hazard.
        assert_eq!(function_a.expr(), function_b.expr());
        assert!(!same_value(&function_a, &function_b));
        // A function compared with itself (same Rc) is equal.
        assert!(same_value(&function_a, &function_a.clone()));

        let symbol_a = Value::Symbol(Rc::new(()));
        let symbol_b = Value::Symbol(Rc::new(()));
        assert_eq!(symbol_a.expr(), symbol_b.expr());
        assert!(!same_value(&symbol_a, &symbol_b));
        assert!(same_value(&symbol_a, &symbol_a.clone()));

        // Distinct opaque fields keep otherwise-identical field maps distinct.
        let fields_a = HashMap::from_iter([
            ("f".into(), function_a),
            ("s".into(), symbol_a),
            ("n".into(), Value::Number(1.0)),
        ]);
        let fields_b = HashMap::from_iter([
            ("f".into(), function_b),
            ("s".into(), symbol_b),
            ("n".into(), Value::Number(1.0)),
        ]);
        assert!(!same_fields(&fields_a, &fields_b));
        // Identical contents (same Rc identities) compare equal.
        assert!(same_fields(&fields_a, &fields_a.clone()));

        // Primitive differences are still caught, and 0.0 vs -0.0 are never merged.
        let zero = HashMap::from_iter([("n".into(), Value::Number(0.0))]);
        let neg_zero = HashMap::from_iter([("n".into(), Value::Number(-0.0))]);
        assert!(!same_fields(&zero, &neg_zero));
        // Different field names or counts are not equal.
        let renamed = HashMap::from_iter([("m".into(), Value::Number(0.0))]);
        assert!(!same_fields(&zero, &renamed));
    }
}
