use std::cell::RefCell;
use std::rc::Rc;

use oxc::ast::AstKind;
use oxc::ast::ast::{BindingPattern, Expression, Function, MemberExpression, Statement};
use sha2::{Digest, Sha256};

use super::{CapturedDefinition, CapturedLayout, CapturedSession};
use crate::js::ast::{ParsedScript, Script};
use crate::script::Source;
use crate::vm::dispatch::{Decoder, Dispatch};
use crate::vm::extract::{Accessors, Argument, DispatchLoop, RegisterIndex, RunFunction};
use crate::vm::machine::Definition;
use crate::vm::output::{Constant, Effect, Exit, Position, Term};
use crate::vm::registers::Members;
use crate::vm::session::{Handler, HandlerFunction};
use crate::vm::value::Value;
use crate::vm::{CapturedEntry, HashMap, Machine};

const PROGRAM: &[u8] = &[0];

const SOURCE: &str = r#"
    function factory() {
        class Machine { constructor() {} }
        function run() {}
        function read(registers, index) { return registers[index]; }
        function write(registers, index, value) { registers[index] = value; }
        function handler(machine) {
            machine.R[8] = machine.R[7] + machine.R[3][0].value + machine.R.J[7];
            machine.R[0] = NaN;
        }
        function dispatch(machine, registers, program) {
            var opcode;
            for (;;) {
                opcode = program[registers[machine.pcField]] ^ registers[machine.keyField];
                (0, table[opcode])(machine);
            }
        }
    }
"#;

fn hash(bytes: impl AsRef<[u8]>) -> [u8; 32] {
    Sha256::digest(bytes.as_ref()).into()
}

fn expected_error<T, E>(result: Result<T, E>, message: &str) -> E {
    match result {
        Ok(_) => panic!("{message}"),
        Err(error) => error,
    }
}

fn named<'a>(script: Script<'a>, name: &str) -> &'a Function<'a> {
    script
        .functions()
        .find(|function| function.id.as_ref().is_some_and(|id| id.name == name))
        .unwrap_or_else(|| panic!("missing test function {name}"))
}

fn captured(script: Script<'_>, entry: CapturedEntry) -> CapturedDefinition<'_> {
    let body = named(script, "factory").body.as_deref().unwrap();
    let class = script
        .nodes
        .iter()
        .find_map(|node| AstKind::as_class(node.kind()))
        .expect("captured class");
    let dispatch_function = named(script, "dispatch");
    let handler = named(script, "handler");
    let accessors = Accessors {
        read: named(script, "read"),
        write: named(script, "write"),
        members: Members::default(),
    };
    let dispatch_body = dispatch_function.body.as_deref().unwrap();
    let Statement::ForStatement(looping) = &dispatch_body.statements[1] else {
        panic!("captured dispatch loop")
    };
    let Statement::BlockStatement(loop_body) = &looping.body else {
        panic!("captured dispatch block")
    };
    let Statement::ExpressionStatement(statement) = &loop_body.body[1] else {
        panic!("captured dispatch call")
    };
    let Expression::CallExpression(call) = statement.expression.without_parentheses() else {
        panic!("captured outer table call")
    };
    let Expression::SequenceExpression(sequence) = call.callee.without_parentheses() else {
        panic!("captured detached dispatch")
    };
    let member = sequence.expressions[1].as_member_expression().unwrap();
    let MemberExpression::ComputedMemberExpression(computed) = member else {
        panic!("captured computed table")
    };
    let declarations = match &dispatch_body.statements[0] {
        Statement::VariableDeclaration(declaration) => vec![&**declaration],
        _ => panic!("captured dispatch declaration"),
    };
    let dispatch_loop = DispatchLoop {
        function: dispatch_function,
        arguments: vec![Argument::Machine, Argument::Registers, Argument::Program],
        members: Members::default(),
    };
    let dispatch = Dispatch {
        decoder: Decoder {
            function: dispatch_function,
            declarations,
            initializer: None,
            decoding: &loop_body.body[..1],
            opcode: &computed.expression,
        },
        arguments: dispatch_loop.arguments.clone(),
    };
    let functions = script
        .functions()
        .filter(|function| function.is_declaration())
        .map(|function| (function.id.as_ref().unwrap().symbol_id(), function))
        .collect();
    let definition = Definition {
        script,
        body,
        class,
        prelude: Vec::new(),
        functions,
        run: RunFunction {
            members: Members::default(),
            registers: "R".into(),
            cells: "cellsField".into(),
            program: RegisterIndex::Field("programField".into()),
            accessors: Some(accessors),
            dispatch: dispatch_loop,
        },
        entry: entry.position,
        arguments: Vec::new(),
        dispatch,
    };
    let session = CapturedSession {
        members: Members::default(),
        handlers: HashMap::from_iter([
            (
                0,
                Handler {
                    function: HandlerFunction::Function(handler),
                    arguments: vec![Value::Machine],
                },
            ),
            (
                1,
                Handler {
                    function: HandlerFunction::Function(handler),
                    arguments: vec![Value::Machine],
                },
            ),
        ]),
        accessors: Some(accessors),
        writer: Some(accessors.write),
        layout: CapturedLayout {
            pc_field: "pcField".into(),
            key_field: "keyField".into(),
            pc: 0,
            key: 1,
            program: 2,
            cells: 3,
            special_field: None,
            special: None,
            mask_field: None,
        },
        registers: vec![(7, Value::Number(41.0))],
        tags: HashMap::from_iter([(7, Value::Number(0.0))]),
        cells: HashMap::from_iter([(
            0,
            Value::Object(Rc::new(RefCell::new(vec![(
                "value".into(),
                Value::Number(1.0),
            )]))),
        )]),
        state: HashMap::from_iter([
            ("R".into(), Value::Registers),
            ("pcField".into(), Value::Number(0.0)),
            ("keyField".into(), Value::Number(1.0)),
            ("programField".into(), Value::Number(2.0)),
            ("cellsField".into(), Value::Number(3.0)),
        ]),
        unavailable_fields: Default::default(),
        unavailable_registers: Default::default(),
        register_fields: HashMap::default(),
        special_value: None,
        bindings: HashMap::default(),
        unavailable: HashMap::default(),
        fields: HashMap::default(),
        constructed_fields: HashMap::default(),
        record_decoder: None,
        program_key: None,
        symbol_fields: Vec::new(),
    };
    CapturedDefinition::from_parts(
        definition,
        hash(script.source),
        hash(PROGRAM),
        entry,
        session,
        None,
    )
}

fn valid_entry() -> CapturedEntry {
    CapturedEntry {
        position: Position::new(0, 0),
        opcode: 0,
    }
}

#[test]
fn captured_machine_executes_real_register_tag_and_cell_state() {
    let parsed = ParsedScript::parse("captured", SOURCE).unwrap();
    let captured = captured(parsed.script(), valid_entry());

    let machine = Machine::from_captured(&captured, PROGRAM).unwrap();
    let instruction = machine.instruction(PROGRAM, 0, 0).unwrap();

    assert_eq!(instruction.opcode, 0);
    assert_eq!(instruction.paths.len(), 1);
    let path = &instruction.paths[0];
    assert_eq!(path.exit, Exit::Return);
    assert!(path.effects.iter().any(|effect| matches!(
        effect,
        Effect::Set(8, Term::Const(Constant::Number(value))) if *value == 42.0
    )));
}

#[test]
fn captured_decoder_uses_entry_registers_in_switch_discriminants() {
    let source = SOURCE
        .replace(
            "opcode = program[registers[machine.pcField]] ^ registers[machine.keyField];",
            "opcode = decode(registers) ^ program[registers[machine.pcField]] ^ registers[machine.keyField];",
        )
        .replace(
            "        function dispatch(machine, registers, program) {",
            "        function decode(registers) {\n\
            switch (registers[7]) { case 41: return 0; default: return 1; }\n\
        }\n\
        function dispatch(machine, registers, program) {",
        );
    let parsed = ParsedScript::parse("captured", &source).unwrap();
    let captured = captured(parsed.script(), valid_entry());

    let machine = Machine::from_captured(&captured, PROGRAM).unwrap();
    let instruction = machine.instruction(PROGRAM, 0, 0).unwrap();

    assert_eq!(instruction.opcode, 0);
    assert_eq!(instruction.paths[0].exit, Exit::Return);
}

#[test]
fn captured_decoder_uses_entry_registers_in_the_next_key() {
    let source = SOURCE.replace(
        "opcode = program[registers[machine.pcField]] ^ registers[machine.keyField];",
        "opcode = (registers[machine.keyField] = registers[7] - 41, \
         program[registers[machine.pcField]] ^ registers[machine.keyField]);",
    );
    let parsed = ParsedScript::parse("captured", &source).unwrap();
    let captured = captured(parsed.script(), valid_entry());

    let machine = Machine::from_captured(&captured, PROGRAM).unwrap();
    let instruction = machine.instruction(PROGRAM, 0, 0).unwrap();

    assert_eq!(instruction.opcode, 0);
    assert_eq!(instruction.paths[0].exit, Exit::Return);
}

#[test]
fn captured_decoder_preserves_reentry_pc_for_the_handler() {
    let source = SOURCE
        .replace(
            "opcode = program[registers[machine.pcField]] ^ registers[machine.keyField];",
            "opcode = (registers[machine.pcField] = 5, program[0] ^ registers[machine.keyField]);",
        )
        .replace("machine.R[0] = NaN;", "machine.R[0] = machine.R[0];");
    let parsed = ParsedScript::parse("captured", &source).unwrap();
    let captured = captured(parsed.script(), valid_entry());
    let machine = Machine::from_captured(&captured, PROGRAM).unwrap();

    assert_eq!(machine.decoder_position(PROGRAM, 0, 0).unwrap(), Position::new(5, 0));
    let instruction = machine.instruction(PROGRAM, 0, 0).unwrap();
    assert_eq!(instruction.paths[0].exit, Exit::Next { pc: 5, key: 0 });
}

#[test]
fn captured_machine_rejects_a_different_program_before_decoding() {
    let parsed = ParsedScript::parse("captured", SOURCE).unwrap();
    let captured = captured(parsed.script(), valid_entry());

    let error = expected_error(
        Machine::from_captured(&captured, &[1]),
        "different program must fail",
    );

    assert!(error.to_string().contains("captured program"), "{error:#}");
}

#[test]
fn captured_machine_rejects_an_entry_opcode_mismatch() {
    let parsed = ParsedScript::parse("captured", SOURCE).unwrap();
    let mut entry = valid_entry();
    entry.opcode = 1;
    let captured = captured(parsed.script(), entry);

    let error = expected_error(
        Machine::from_captured(&captured, PROGRAM),
        "wrong opcode must fail",
    );

    assert!(
        error.to_string().contains("captured entry opcode"),
        "{error:#}"
    );
}

#[test]
fn captured_machine_rejects_a_source_mismatch() {
    let parsed = ParsedScript::parse("captured", SOURCE).unwrap();
    let mut captured = captured(parsed.script(), valid_entry());
    captured.source_sha256[0] ^= 1;

    let error = expected_error(
        Machine::from_captured(&captured, PROGRAM),
        "wrong source must fail",
    );

    assert!(error.to_string().contains("captured source"), "{error:#}");
}

#[test]
fn captured_machine_rejects_incomplete_layout_state() {
    let parsed = ParsedScript::parse("captured", SOURCE).unwrap();
    let mut captured = captured(parsed.script(), valid_entry());
    captured.session.state.remove("pcField");

    let error = expected_error(
        Machine::from_captured(&captured, PROGRAM),
        "missing layout state must fail",
    );

    assert!(error.to_string().contains("pcField"), "{error:#}");
}

#[test]
fn captured_machine_rejects_aliased_state_registers() {
    let parsed = ParsedScript::parse("captured", SOURCE).unwrap();
    let mut captured = captured(parsed.script(), valid_entry());
    captured.session.layout.key = captured.session.layout.pc;

    let error = expected_error(
        Machine::from_captured(&captured, PROGRAM),
        "aliased layout must fail",
    );

    assert!(error.to_string().contains("distinct"), "{error:#}");
}

#[test]
fn source_constructs_a_captured_machine_without_static_recovery() {
    let source = Source::try_new_captured(SOURCE).unwrap();
    assert!(
        source.machine().is_err(),
        "captured-only parsing must not manufacture a static machine"
    );
    let captured = captured(source.script(), valid_entry());

    let machine = source.machine_from_captured(&captured, PROGRAM).unwrap();
    let instruction = machine.instruction(PROGRAM, 0, 0).unwrap();

    assert!(instruction.paths[0].effects.iter().any(|effect| matches!(
        effect,
        Effect::Set(8, Term::Const(Constant::Number(value))) if *value == 42.0
    )));
}

#[test]
fn captured_machine_does_not_reuse_entry_state_under_another_key() {
    let parsed = ParsedScript::parse("captured", SOURCE).unwrap();
    let captured = captured(parsed.script(), valid_entry());
    let machine = Machine::from_captured(&captured, PROGRAM).unwrap();

    let error = expected_error(
        machine.instruction(PROGRAM, 0, 1),
        "another position must not reuse the entry snapshot",
    );

    assert!(error.to_string().contains("only valid"), "{error}");
}

#[test]
fn captured_machine_does_not_rescue_unavailable_bindings() {
    let source = SOURCE.replace(
        "machine.R[8] = machine.R[7] + machine.R[3][0].value + machine.R.J[7];",
        "helper();",
    )
    .replace(
        "        function dispatch(machine, registers, program) {",
        "        var helper = function() {};\n        function dispatch(machine, registers, program) {",
    );
    let parsed = ParsedScript::parse("captured", &source).unwrap();
    let mut captured = captured(parsed.script(), valid_entry());
    let helper = parsed
        .script()
        .nodes
        .iter()
        .find_map(|node| {
            let AstKind::VariableDeclarator(declaration) = node.kind() else {
                return None;
            };
            let BindingPattern::BindingIdentifier(name) = &declaration.id else {
                return None;
            };
            (name.name == "helper").then_some(name.symbol_id())
        })
        .expect("captured helper binding");
    captured.session.unavailable.insert(
        crate::js::ast::Binding::Symbol(helper),
        "interrupted test setup".into(),
    );

    let machine = Machine::from_captured(&captured, PROGRAM).unwrap();
    let instruction = machine.instruction(PROGRAM, 0, 0).unwrap();

    assert!(matches!(
        &instruction.paths[0].exit,
        Exit::Unfollowed { reason, .. } if reason.contains("setup stopped")
    ));
}

#[test]
fn captured_entry_json_preserves_the_pre_dispatch_input_key() {
    let json = r#"{"pc":90,"input_key":38,"opcode":43}"#;

    let entry: CapturedEntry = serde_json::from_str(json).unwrap();

    assert_eq!(entry.position, Position::new(90, 38));
    assert_eq!(entry.opcode, 43);
    assert_eq!(serde_json::to_string(&entry).unwrap(), json);
}

#[test]
fn captured_handler_reads_its_own_register_tag_and_cell_writes() {
    let source = SOURCE.replace(
        "machine.R[8] = machine.R[7] + machine.R[3][0].value + machine.R.J[7];",
        "machine.R[3][0].value = 2; \
         machine.R[7] = 40; \
         machine.R.J[8] = 0; \
         machine.R.H[8] = machine.R[7] + machine.R[3][0].value; \
         machine.R[9] = machine.R[8] + machine.R[3][0].value;",
    );
    let parsed = ParsedScript::parse("captured", &source).unwrap();
    let captured = captured(parsed.script(), valid_entry());

    let machine = Machine::from_captured(&captured, PROGRAM).unwrap();
    let instruction = machine.instruction(PROGRAM, 0, 0).unwrap();

    assert!(instruction.paths[0].effects.iter().any(|effect| matches!(
        effect,
        Effect::Set(9, Term::Const(Constant::Number(value))) if *value == 44.0
    )));
}

#[test]
fn captured_disassembly_reports_the_non_entry_boundary_in_failures() {
    let source = SOURCE.replace("machine.R[0] = NaN;", "machine.R[0] = 1;");
    let program = [0, 0];
    let parsed = ParsedScript::parse("captured", &source).unwrap();
    let mut captured = captured(parsed.script(), valid_entry());
    captured.program_sha256 = hash(program);
    let machine = Machine::from_captured(&captured, &program).unwrap();

    let listing = machine.disassemble(&program).unwrap();

    assert_eq!(listing.instructions.len(), 1);
    assert!(listing.instructions.contains_key(&0));
    assert!(listing.failures.iter().any(|failure| {
        failure.pc == 1 && failure.to_string().contains("only valid")
    }));
}
