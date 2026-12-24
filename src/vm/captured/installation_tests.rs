use oxc::ast::AstKind;
use oxc::ast::ast::{Expression, Function, MemberExpression, Statement};
use oxc::syntax::operator::{BinaryOperator, LogicalOperator};
use sha2::{Digest, Sha256};

use super::{CapturedDefinition, CapturedLayout, CapturedSession};
use crate::challenge::installed;
use crate::challenge::program::PreparedSession;
use crate::js::ast::Script;
use crate::script::Source;
use crate::vm::dispatch::{Decoder, Dispatch};
use crate::vm::extract::{Accessors, Argument, DispatchLoop, RegisterIndex, RunFunction};
use crate::vm::machine::Definition;
use crate::vm::registers::Members;
use crate::vm::session::{Handler, HandlerFunction};
use crate::vm::value::Value;
use crate::vm::{
    CapturedEntry, CapturedPrefix, Constant, Effect, Exit, HashMap, Instruction, Listing, Path,
    Position, Term,
};

const PROGRAM: &[u8] = &[101, 0, 0, 0, 0, 101];
type LayoutMutation = (&'static str, fn(&mut CapturedLayout));

const SOURCE: &str = r#"
    function factory() {
        class Machine { constructor() {} }
        function run() {}
        function read(registers, index) { return registers[index]; }
        function write(registers, index, value) { registers[index] = value; }
        function handler(machine) {
            machine.R[machine.pcField] = 5;
        }
        function terminal_handler(machine) {
            machine.R[machine.pcField] = NaN;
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

fn entry() -> CapturedEntry {
    CapturedEntry {
        position: Position::new(0, 211),
        opcode: 182,
    }
}

fn terminal_entry() -> CapturedEntry {
    CapturedEntry {
        position: Position::new(5, 2),
        opcode: 182,
    }
}

fn captured(script: Script<'_>, entry: CapturedEntry) -> CapturedDefinition<'_> {
    captured_with_handler(script, entry, "handler")
}

fn captured_with_handler<'a>(
    script: Script<'a>,
    entry: CapturedEntry,
    handler_name: &str,
) -> CapturedDefinition<'a> {
    let body = named(script, "factory").body.as_deref().unwrap();
    let class = script
        .nodes
        .iter()
        .find_map(|node| AstKind::as_class(node.kind()))
        .expect("captured class");
    let dispatch_function = named(script, "dispatch");
    let handler = named(script, handler_name);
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

fn captured_prefix<'a>(script: Script<'a>) -> CapturedPrefix<'a> {
    CapturedPrefix::from_steps(vec![
        captured(script, entry()),
        captured_with_handler(script, terminal_entry(), "terminal_handler"),
    ])
    .unwrap()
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

#[test]
fn captured_prefix_assembles_a_concrete_listing_and_truthful_readiness() {
    let source = Source::try_new_captured(SOURCE).unwrap();
    let prefix = captured_prefix(source.script());
    assert!(source.machine().is_err());
    assert!(!prefix.continuous());

    let listing = source
        .disassemble_captured_prefix(PROGRAM, &prefix)
        .unwrap();

    assert_eq!(listing.instructions.len(), 2);
    assert_eq!(listing.functions.first(), Some(&Position::new(0, 211)));
    assert!(listing.failures.is_empty());
    let first = &listing.instructions[&0];
    assert_eq!(first.paths.len(), 1);
    assert_eq!(first.paths[0].exit, Exit::Next { pc: 5, key: 2 });
    let last = &listing.instructions[&5];
    assert_eq!(last.paths.len(), 1);
    assert_eq!(last.paths[0].exit, Exit::Return);

    let validation = PreparedSession::validate_captured_prefix(&source, &prefix, PROGRAM).unwrap();
    assert!(validation.full_listing_ready());
    assert!(!validation.payload_ready());
    assert!(!validation.continuous());
    assert_eq!(validation.listing().unwrap().instructions.len(), 2);
    assert!(validation.reason().contains("continuous=false"));
    assert!(source.machine().is_err());
}

#[test]
fn captured_prefix_read_captured_prefix_uses_the_existing_listing_reader() {
    let source = Source::try_new_captured(SOURCE).unwrap();
    let prefix = captured_prefix(source.script());

    let installed = installed::read_captured_prefix(&source, PROGRAM, "target", &prefix).unwrap();

    assert_eq!(installed.diagnostics.instructions_total, 2);
    assert_eq!(installed.diagnostics.initialization_instructions, 2);
    assert!(installed.built.is_empty());
}

#[test]
fn captured_prefix_retains_only_the_path_to_the_next_capture() {
    let text = SOURCE.replace(
        "        function terminal_handler(machine) {",
        "        function branch_handler(machine) {\n\
             if (machine.R[7]) {\n\
                 machine.R[machine.pcField] = 6;\n\
             } else {\n\
                 machine.R[machine.pcField] = 5;\n\
             }\n\
         }\n\
         function terminal_handler(machine) {",
    );
    let source = Source::try_new_captured(&text).unwrap();
    let prefix = CapturedPrefix::from_steps(vec![
        captured_with_handler(source.script(), entry(), "branch_handler"),
        captured_with_handler(source.script(), terminal_entry(), "terminal_handler"),
    ])
    .unwrap();

    let listing = source
        .disassemble_captured_prefix(PROGRAM, &prefix)
        .unwrap();

    assert_eq!(listing.instructions[&0].paths.len(), 1);
    assert_eq!(
        listing.instructions[&0].paths[0].exit,
        Exit::Next { pc: 5, key: 2 }
    );
}

#[test]
fn captured_prefix_rejects_two_paths_to_the_next_capture() {
    let text = SOURCE.replace(
        "        function terminal_handler(machine) {",
        "        function branch_handler(machine) {\n\
             if (machine.R[7]) {\n\
                 machine.R[8] = 1;\n\
                 machine.R[machine.pcField] = 5;\n\
             } else {\n\
                 machine.R[8] = 2;\n\
                 machine.R[machine.pcField] = 5;\n\
             }\n\
         }\n\
         function terminal_handler(machine) {",
    );
    let source = Source::try_new_captured(&text).unwrap();
    let prefix = CapturedPrefix::from_steps(vec![
        captured_with_handler(source.script(), entry(), "branch_handler"),
        captured_with_handler(source.script(), terminal_entry(), "terminal_handler"),
    ])
    .unwrap();

    let error = expected_error(
        source.disassemble_captured_prefix(PROGRAM, &prefix),
        "two matching native paths must fail",
    );

    assert!(error.to_string().contains("captured_prefix_ambiguous_path"));
}

fn ambiguous_witness_source() -> String {
    SOURCE.replace(
        "        function terminal_handler(machine) {",
        "        function branch_handler(machine) {\n\
             if (machine.R[7]) {\n\
                 machine.R[8] = 1;\n\
                 machine.R[machine.pcField] = 5;\n\
             } else {\n\
                 machine.R[8] = 2;\n\
                 machine.R[machine.pcField] = 5;\n\
             }\n\
         }\n\
         function terminal_handler(machine) {",
    )
}

fn ambiguous_witness_prefix<'a>(
    source: &'a Source,
    conditions: Vec<(Term, bool)>,
) -> CapturedPrefix<'a> {
    let mut branch = captured_with_handler(source.script(), entry(), "branch_handler");
    branch.path_witness = Some(super::CapturedPathWitness { conditions });
    CapturedPrefix::from_steps(vec![
        branch,
        captured_with_handler(source.script(), terminal_entry(), "terminal_handler"),
    ])
    .unwrap()
}

#[test]
fn captured_prefix_witness_selects_the_observed_branch_at_any_entry() {
    let text = ambiguous_witness_source();
    let source = Source::try_new_captured(&text).unwrap();
    let prefix = ambiguous_witness_prefix(&source, vec![(Term::Reg(7), false)]);

    let listing = source
        .disassemble_captured_prefix(PROGRAM, &prefix)
        .unwrap();

    let path = &listing.instructions[&0].paths[0];
    assert_eq!(path.conditions, vec![(Term::Reg(7), false)]);
    assert!(path.effects.iter().any(|effect| matches!(
        effect,
        crate::vm::Effect::Set(8, Term::Const(Constant::Number(2.0)))
    )));
}

#[test]
fn captured_prefix_rejects_a_contradictory_witness() {
    let text = ambiguous_witness_source();
    let source = Source::try_new_captured(&text).unwrap();
    let prefix = ambiguous_witness_prefix(&source, vec![(Term::Reg(8), true)]);

    let error = expected_error(
        source.disassemble_captured_prefix(PROGRAM, &prefix),
        "a contradictory witness must fail",
    );

    assert!(
        error
            .to_string()
            .contains("captured_prefix_witness_mismatch")
    );
}

#[test]
fn captured_prefix_rejects_an_ambiguous_witness() {
    let source = Source::try_new_captured(SOURCE).unwrap();
    let mut captured = captured(source.script(), entry());
    captured.path_witness = Some(super::CapturedPathWitness {
        conditions: vec![(Term::Reg(7), true)],
    });
    let first = witness_test_path(vec![(Term::Reg(7), true)]);
    let mut second = first.clone();
    second.effects.push(crate::vm::Effect::Set(
        8,
        Term::Const(Constant::Number(1.0)),
    ));

    let error = super::select_witnessed_path(&captured, vec![first, second], 0).unwrap_err();

    assert!(
        error
            .to_string()
            .contains("captured_prefix_witness_ambiguous"),
        "{error:#}"
    );
}

fn witness_test_path(conditions: Vec<(Term, bool)>) -> Path {
    Path {
        conditions,
        effects: Vec::new(),
        exit: Exit::Next { pc: 125, key: 255 },
    }
}

fn witness_test_captured<'a>(script: Script<'a>) -> CapturedDefinition<'a> {
    captured(script, entry())
}

#[test]
fn captured_witness_matches_a_complete_condition_vector() {
    let source = Source::try_new_captured(SOURCE).unwrap();
    let mut captured = witness_test_captured(source.script());
    let conditions = vec![
        (
            Term::Logical(
                LogicalOperator::And,
                Box::new(Term::Binary(
                    BinaryOperator::StrictInequality,
                    Box::new(Term::Temp(1)),
                    Box::new(Term::Const(Constant::Undefined)),
                )),
                Box::new(Term::Const(Constant::Bool(true))),
            ),
            true,
        ),
        (Term::Temp(8), true),
    ];
    captured.path_witness = Some(super::CapturedPathWitness {
        conditions: conditions.clone(),
    });

    assert!(super::witnessed_path_match(
        &captured,
        &witness_test_path(conditions.clone())
    ));
    let mut wrong = conditions.clone();
    wrong[1].1 = false;
    assert!(!super::witnessed_path_match(
        &captured,
        &witness_test_path(wrong)
    ));
    assert!(!super::witnessed_path_match(
        &captured,
        &witness_test_path(conditions[..1].to_vec())
    ));
    let mut reordered = conditions;
    reordered.reverse();
    assert!(!super::witnessed_path_match(
        &captured,
        &witness_test_path(reordered)
    ));
}

#[test]
fn captured_witness_absence_does_not_match_a_path() {
    let source = Source::try_new_captured(SOURCE).unwrap();
    let captured = witness_test_captured(source.script());

    assert!(!super::witnessed_path_match(
        &captured,
        &witness_test_path(vec![(Term::Temp(8), true)])
    ));
}

#[test]
fn captured_prefix_rejects_an_empty_prefix() {
    let error = expected_error(
        CapturedPrefix::from_steps(Vec::new()),
        "an empty captured prefix must fail",
    );

    assert!(error.to_string().contains("captured_prefix_empty"));
}

#[test]
fn captured_prefix_rejects_a_missing_terminal_step() {
    let source = Source::try_new_captured(SOURCE).unwrap();
    let prefix = CapturedPrefix::from_steps(vec![captured(source.script(), entry())]).unwrap();

    let error = expected_error(
        source.disassemble_captured_prefix(PROGRAM, &prefix),
        "a continuing final step must fail",
    );

    assert!(error.to_string().contains("captured_prefix_incomplete"));
}

#[test]
fn captured_prefix_rejects_reordered_steps() {
    let source = Source::try_new_captured(SOURCE).unwrap();
    let prefix = CapturedPrefix::from_steps(vec![
        captured_with_handler(source.script(), terminal_entry(), "terminal_handler"),
        captured(source.script(), entry()),
    ])
    .unwrap();

    let error = expected_error(
        source.disassemble_captured_prefix(PROGRAM, &prefix),
        "reordered captured steps must fail",
    );

    assert!(
        error
            .to_string()
            .contains("captured_prefix_missing_continuation")
    );
}

#[test]
fn captured_prefix_rejects_a_mismatched_next_entry() {
    let source = Source::try_new_captured(SOURCE).unwrap();
    let mut terminal = terminal_entry();
    terminal.position.key = 3;
    let prefix = CapturedPrefix::from_steps(vec![
        captured(source.script(), entry()),
        captured_with_handler(source.script(), terminal, "terminal_handler"),
    ])
    .unwrap();

    let error = expected_error(
        source.disassemble_captured_prefix(PROGRAM, &prefix),
        "a mismatched continuation key must fail",
    );

    assert!(
        error
            .to_string()
            .contains("captured_prefix_missing_continuation")
    );
    assert!(error.to_string().contains("5:3"));
}

#[test]
fn captured_prefix_rejects_a_cross_step_program_mismatch() {
    let source = Source::try_new_captured(SOURCE).unwrap();
    let mut terminal = captured_with_handler(source.script(), terminal_entry(), "terminal_handler");
    terminal.program_sha256[0] ^= 1;

    let error = expected_error(
        CapturedPrefix::from_steps(vec![captured(source.script(), entry()), terminal]),
        "different captured programs must fail",
    );

    assert!(
        error
            .to_string()
            .contains("captured_prefix_program_mismatch")
    );
}

#[test]
fn captured_prefix_rejects_every_cross_step_layout_mismatch() {
    let source = Source::try_new_captured(SOURCE).unwrap();
    let mutations: [LayoutMutation; 9] = [
        ("pc field role", |layout| layout.pc_field.push_str("_other")),
        ("key field role", |layout| {
            layout.key_field.push_str("_other")
        }),
        ("pc register", |layout| layout.pc += 1),
        ("key register", |layout| layout.key += 1),
        ("program register", |layout| layout.program += 1),
        ("cells register", |layout| layout.cells += 1),
        ("special field role", |layout| {
            layout.special_field = Some("specialField".into());
        }),
        ("special register", |layout| layout.special = Some(4)),
        ("mask field role", |layout| {
            layout.mask_field = Some("maskField".into());
        }),
    ];

    for (name, mutate) in mutations {
        let mut terminal =
            captured_with_handler(source.script(), terminal_entry(), "terminal_handler");
        mutate(&mut terminal.session.layout);

        let error = expected_error(
            CapturedPrefix::from_steps(vec![captured(source.script(), entry()), terminal]),
            &format!("{name} mismatch must fail"),
        );

        assert_eq!(
            error.to_string(),
            "captured_prefix_layout_mismatch at seq 1",
            "{name}"
        );
    }
}

#[test]
fn captured_prefix_rejects_a_native_entry_opcode_mismatch() {
    let source = Source::try_new_captured(SOURCE).unwrap();
    let mut terminal = terminal_entry();
    terminal.opcode = 183;
    let prefix = CapturedPrefix::from_steps(vec![
        captured(source.script(), entry()),
        captured_with_handler(source.script(), terminal, "terminal_handler"),
    ])
    .unwrap();

    let error = expected_error(
        source.disassemble_captured_prefix(PROGRAM, &prefix),
        "a native opcode mismatch must fail",
    );

    assert!(format!("{error:#}").contains("captured entry opcode"));
}

#[test]
fn captured_prefix_rejects_an_instruction_failure_without_a_partial_listing() {
    let text = SOURCE.replace(
        "machine.R[machine.pcField] = 5;",
        "machine.R[machine.pcField] = 7;",
    );
    let source = Source::try_new_captured(&text).unwrap();
    let terminal = CapturedEntry {
        position: Position::new(7, 2),
        opcode: 182,
    };
    let prefix = CapturedPrefix::from_steps(vec![
        captured(source.script(), entry()),
        captured_with_handler(source.script(), terminal, "terminal_handler"),
    ])
    .unwrap();

    let error = expected_error(
        source.disassemble_captured_prefix(PROGRAM, &prefix),
        "a native instruction failure must fail the whole prefix",
    );

    assert!(format!("{error:#}").contains("captured_prefix_machine at seq 1"));
    assert!(format!("{error:#}").contains("past the end"));
}

#[test]
fn captured_prefix_installation_failure_never_rescues_a_static_machine() {
    let source = Source::try_new_captured(SOURCE).unwrap();
    let mut steps = vec![
        captured(source.script(), entry()),
        captured_with_handler(source.script(), terminal_entry(), "terminal_handler"),
    ];
    for step in &mut steps {
        step.source_sha256[0] ^= 1;
    }
    let prefix = CapturedPrefix::from_steps(steps).unwrap();
    assert!(source.machine().is_err());

    let error = expected_error(
        installed::read_captured_prefix(&source, PROGRAM, "target", &prefix),
        "captured installation failure must not use a static machine",
    );

    assert!(format!("{error:#}").contains("captured source hash"));
    let static_error = source.machine().map(|_| ()).unwrap_err();
    assert!(
        static_error
            .to_string()
            .contains("requires a captured definition")
    );
}

mod payload_tests;

// ── Reachability-aware closure validation tests ──────────────────────────

fn closure_listing(instructions: Vec<Instruction>) -> Listing {
    Listing {
        instructions: instructions
            .into_iter()
            .map(|instruction| (instruction.pc, instruction))
            .collect(),
        functions: vec![Position::new(0, 211), Position::new(100, 50)],
        ..Listing::default()
    }
}

fn closure_instruction(pc: u32, key: u8, effects: Vec<Effect>, exit: Exit) -> Instruction {
    Instruction {
        pc,
        key,
        opcode: 182,
        paths: vec![Path {
            conditions: Vec::new(),
            effects,
            exit,
        }],
    }
}

fn test_closure() -> Term {
    Term::Closure {
        pc: 100,
        key: 50,
        parameters: vec![1, 2],
        arity: 2,
    }
}

fn call_register(register: u8) -> Term {
    Term::Call {
        callee: Box::new(Term::Reg(register)),
        this: None,
        arguments: Vec::new(),
    }
}

#[test]
fn captured_prefix_accepts_data_only_closure_without_instruction() {
    let listing = closure_listing(vec![closure_instruction(
        0,
        211,
        vec![Effect::Set(16, test_closure())],
        Exit::Return,
    )]);

    super::validate_captured_closure_instructions(&listing).unwrap();

    assert_eq!(listing.functions[1], Position::new(100, 50));
    assert!(!listing.instructions.contains_key(&100));
    let Effect::Set(
        16,
        Term::Closure {
            pc,
            key,
            parameters,
            arity,
        },
    ) = &listing.instructions[&0].paths[0].effects[0]
    else {
        panic!("data-only closure evidence was not preserved");
    };
    assert_eq!((*pc, *key), (100, 50));
    assert_eq!(parameters, &[1, 2]);
    assert_eq!(*arity, 2);
}

#[test]
fn captured_prefix_rejects_invoked_closure_without_instruction() {
    let listing = closure_listing(vec![closure_instruction(
        0,
        211,
        vec![
            Effect::Set(16, test_closure()),
            Effect::Set(17, call_register(16)),
        ],
        Exit::Return,
    )]);

    let error = super::validate_captured_closure_instructions(&listing).unwrap_err();

    assert_eq!(
        error.to_string(),
        "captured_prefix_missing_closure: no captured instruction at 100:50"
    );
}

#[test]
fn captured_prefix_allows_total_listing_count_greater_than_main_steps() {
    let mut instructions = (0..13)
        .map(|pc| {
            let effects = if pc == 0 {
                vec![
                    Effect::Set(16, test_closure()),
                    Effect::Set(17, call_register(16)),
                    Effect::Set(
                        18,
                        Term::Closure {
                            pc: 200,
                            key: 60,
                            parameters: vec![3],
                            arity: 1,
                        },
                    ),
                ]
            } else {
                Vec::new()
            };
            let exit = if pc < 12 {
                Exit::Next { pc: pc + 1, key: 2 }
            } else {
                Exit::Return
            };
            closure_instruction(pc, if pc == 0 { 211 } else { 2 }, effects, exit)
        })
        .collect::<Vec<_>>();
    instructions.push(closure_instruction(100, 50, Vec::new(), Exit::Return));
    let mut listing = closure_listing(instructions);
    listing.functions.push(Position::new(200, 60));

    super::validate_captured_closure_instructions(&listing).unwrap();

    let main_steps = (0..13)
        .filter(|pc| listing.instructions.contains_key(pc))
        .count();
    assert_eq!(main_steps, 13);
    assert_eq!(listing.instructions.len(), 14);
    let initialization = installed::initialization(&listing);
    assert!(initialization.contains(&100));
    assert!(!initialization.contains(&200));
    assert_eq!(initialization.len(), 14);
}
