use oxc::ast::AstKind;
use oxc::ast::ast::{Expression, Function, MemberExpression, Statement};
use sha2::{Digest, Sha256};

use super::{CapturedDefinition, CapturedLayout, CapturedSession};
use crate::challenge::program::PreparedSession;
use crate::js::ast::Script;
use crate::script::Source;
use crate::vm::dispatch::{Decoder, Dispatch};
use crate::vm::extract::{Accessors, Argument, DispatchLoop, RegisterIndex, RunFunction};
use crate::vm::machine::Definition;
use crate::vm::registers::Members;
use crate::vm::session::{Handler, HandlerFunction};
use crate::vm::value::Value;
use crate::vm::{CapturedEntry, HashMap, Position};

const PROGRAM: &[u8] = &[101];
const SOURCE: &str = r#"
    function factory() {
        class Machine { constructor() {} }
        function run() {}
        function read(registers, index) { return registers[index]; }
        function write(registers, index, value) { registers[index] = value; }
        function handler(machine) {
            machine.R[machine.pcField] = 5;
        }
        function dispatch(machine, registers, program) {
            var opcode;
            for (;;) {
                registers[machine.pcField] = 1;
                registers[machine.keyField] = 2;
                opcode = program[0] ^ 211;
                (0, table[opcode])(machine);
            }
        }
    }
"#;

fn hash(bytes: impl AsRef<[u8]>) -> [u8; 32] {
    Sha256::digest(bytes.as_ref()).into()
}

fn named<'a>(script: Script<'a>, name: &str) -> &'a Function<'a> {
    script
        .functions()
        .find(|function| function.id.as_ref().is_some_and(|id| id.name == name))
        .unwrap_or_else(|| panic!("missing test function {name}"))
}

fn entry() -> CapturedEntry {
    CapturedEntry {
        position: Position::new(0, 211),
        opcode: 182,
    }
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
    let Statement::ExpressionStatement(statement) = &loop_body.body[3] else {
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
            decoding: &loop_body.body[..3],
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
    let handler = || Handler {
        function: HandlerFunction::Function(handler),
        arguments: vec![Value::Machine],
    };
    let session = CapturedSession {
        members: Members::default(),
        handlers: HashMap::from_iter([(182, handler()), (183, handler())]),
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
        registers: Vec::new(),
        tags: HashMap::default(),
        cells: HashMap::default(),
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

#[test]
fn prepared_session_captured_validation_preserves_native_instruction_evidence() {
    let source = Source::try_new_captured(SOURCE).unwrap();
    let captured = captured(source.script(), entry());

    let validation = PreparedSession::validate_captured(&source, &captured, PROGRAM).unwrap();

    assert_eq!(validation.entry(), entry());
    assert_eq!(validation.decoder(), Position::new(1, 2));
    let instruction = validation.instruction();
    assert_eq!(instruction.pc, 0);
    assert_eq!(instruction.key, 211);
    assert_eq!(instruction.opcode, 182);
    let next: Vec<_> = instruction
        .paths
        .iter()
        .filter_map(|path| path.exit.continues_at())
        .collect();
    assert_eq!(next, [Position::new(5, 2)]);
}

#[test]
fn prepared_session_captured_validation_never_constructs_a_static_machine() {
    let source = Source::try_new_captured(SOURCE).unwrap();
    let captured = captured(source.script(), entry());
    assert!(source.machine().is_err());

    PreparedSession::validate_captured(&source, &captured, PROGRAM).unwrap();

    let error = source.machine().map(|_| ()).unwrap_err();
    assert!(error.to_string().contains("requires a captured definition"));
}

#[test]
fn prepared_session_captured_validation_is_not_first_payload_readiness() {
    let source = Source::try_new_captured(SOURCE).unwrap();
    let captured = captured(source.script(), entry());

    let validation = PreparedSession::validate_captured(&source, &captured, PROGRAM).unwrap();

    assert!(!validation.full_listing_ready());
    assert!(!validation.payload_ready());
    assert!(validation.reason().contains("complete prefix"));
    assert!(validation.reason().contains("per-step snapshots"));
}

#[test]
fn prepared_session_captured_validation_rejects_a_program_mismatch() {
    let source = Source::try_new_captured(SOURCE).unwrap();
    let captured = captured(source.script(), entry());

    let error = PreparedSession::validate_captured(&source, &captured, &[0]).unwrap_err();

    assert!(error.to_string().contains("captured program hash"));
}

#[test]
fn prepared_session_captured_validation_rejects_a_source_mismatch() {
    let source = Source::try_new_captured(SOURCE).unwrap();
    let mut captured = captured(source.script(), entry());
    captured.source_sha256[0] ^= 1;

    let error = PreparedSession::validate_captured(&source, &captured, PROGRAM).unwrap_err();

    assert!(error.to_string().contains("captured source hash"));
}

#[test]
fn prepared_session_captured_validation_rejects_an_entry_mismatch() {
    let source = Source::try_new_captured(SOURCE).unwrap();
    let captured = captured(
        source.script(),
        CapturedEntry {
            opcode: 183,
            ..entry()
        },
    );

    let error = PreparedSession::validate_captured(&source, &captured, PROGRAM).unwrap_err();

    assert!(error.to_string().contains("captured entry opcode"));
}
