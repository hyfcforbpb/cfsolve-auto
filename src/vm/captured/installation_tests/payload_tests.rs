use std::rc::Rc;
use std::sync::Arc;

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use oxc::ast::AstKind;
use oxc::ast::ast::{Expression, Function, MemberExpression, Statement};
use sha2::{Digest, Sha256};
use url::Url;

use super::super::{CapturedDefinition, CapturedLayout, CapturedSession};
use crate::challenge::codec::{Envelope, KEY_LENGTH, SEED_LENGTH, WireFormat, engine};
use crate::challenge::installed;
use crate::challenge::payload;
use crate::challenge::program::{CapturedInitializeKey, PreparedSession, SessionEncoder};
use crate::http::BrowserClient;
use crate::js::ast::Script;
use crate::js::{JsValue, Options, json};
use crate::script::Source;
use crate::session::{Channel, Origin, Stage};
use crate::vm::dispatch::{Decoder, Dispatch};
use crate::vm::extract::{Accessors, Argument, DispatchLoop, RegisterIndex, RunFunction};
use crate::vm::machine::Definition;
use crate::vm::registers::Members;
use crate::vm::session::{Handler, HandlerFunction};
use crate::vm::value::Value;
use crate::vm::{CapturedEntry, CapturedPrefix, Cause, Failure, HashMap, Listing, Position, Term};

const PROGRAM: &[u8] = &[0, 0, 0, 0, 0, 1];
const ALPHABET: &str = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

fn hash(bytes: impl AsRef<[u8]>) -> [u8; 32] {
    Sha256::digest(bytes.as_ref()).into()
}

fn named<'a>(script: Script<'a>, name: &str) -> &'a Function<'a> {
    script
        .functions()
        .find(|function| function.id.as_ref().is_some_and(|id| id.name == name))
        .unwrap_or_else(|| panic!("missing test function {name}"))
}

fn captured(
    script: Script<'_>,
    entry: CapturedEntry,
    initialize_window: bool,
) -> CapturedDefinition<'_> {
    let body = named(script, "f").body.as_deref().unwrap();
    let class = script
        .nodes
        .iter()
        .find_map(|node| AstKind::as_class(node.kind()))
        .expect("captured class");
    let dispatch_function = named(script, "dispatch");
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
    let handler = |name| Handler {
        function: HandlerFunction::Function(named(script, name)),
        arguments: vec![Value::Machine],
    };
    let value = if initialize_window {
        Value::Symbolic(Rc::new(Term::Reg(7)))
    } else {
        Value::Unavailable(Rc::new("uninitialized captured register".into()))
    };
    let registers = vec![(7, value)];
    let tags = registers
        .iter()
        .map(|(register, _)| (*register, Value::Number(0.0)))
        .collect();
    let session = CapturedSession {
        members: Members::default(),
        handlers: HashMap::from_iter([
            (0, handler("install_factory")),
            (1, handler("install_target")),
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
        registers,
        tags,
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

fn captured_prefix(script: Script<'_>, initialize_window: bool) -> CapturedPrefix<'_> {
    CapturedPrefix::from_steps(vec![
        captured(
            script,
            CapturedEntry {
                position: Position::new(0, 0),
                opcode: 0,
            },
            false,
        ),
        captured(
            script,
            CapturedEntry {
                position: Position::new(5, 0),
                opcode: 1,
            },
            initialize_window,
        ),
    ])
    .unwrap()
}

fn session_source() -> String {
    let mut source = r#"window._cf_chl_opt = { cType: 'managed', token: 'abc123' };
window._cf_chl_opt.earlier = Date.now();
xhr.setRequestHeader('cf-chl', window._cf_chl_opt.token);
xhr.open('POST', '/cdn-cgi/challenge-platform/h/g/fo/build/abc123');
function f(O) {
    class M { constructor() {
        var regs = this.R;
        this.mask = 0; this.pcField = 0; this.keyField = 1;
        this.programField = 2; this.cellsField = 3; this.P = 2; this.C = 3;
        regs.D = this.pcField; regs.F = this.keyField;
    } }
    function install_factory(m) {
        m.factorySource = eval("function _0123456789abcdef01234567(seed) { return function(input) { var output = new Uint8Array(32); for (var i = 0; i < input.length; i++) output[i] = input[i] ^ 0x5a; return output; }; }");
        m.R[7] = m.window.window;
        m.R[m.pcField] = 5;
    }
    function install_target(m) {
        m.R[7].installedNumber = 42;
        m.R[7].keyTransform = m.R[7]._0123456789abcdef01234567("AAAAAAAAAAAAAAAA");
        m.R[m.pcField] = NaN;
    }
    var IY = [install_factory, install_target];
    function run(m, pc, key, cells) {
        var regs, index, program;
        regs = m.R; index = m.P;
        write(regs, m.C, cells);
        program = read(regs, index);
        dispatch(m, regs, program);
    }
    function dispatch(m, regs, program) {
        var opcode;
        for (;;) {
            opcode = program[regs[m.pcField]] ^ regs[m.keyField];
            (0, IY[opcode])(m);
        }
    }
    function read(regs, index) { return regs[index]; }
    function write(regs, index, value) { regs[index] = value; }
    O.vlJM8 = function(p) { return run(new M(p), 0, 0, []); };
}
f(window);
"#
    .to_owned();
    source.push_str(&format!("vlJM8('{}');\n", STANDARD.encode(PROGRAM)));
    source.push_str(
        r#"(function() {
    window._cf_chl_opt.later = Date.now();
    var alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/';
"#,
    );
    let modulus = format!("0x8{}", "0".repeat(255));
    source.push_str(&format!("    modulus = BigInt('{modulus}');\n"));
    source.push_str(
        r#"    var seed = new Uint8Array(128);
    crypto.getRandomValues(seed);
    seed[0] = 3;
    var encode = function(payload = keyTransform()) { return payload; };
    var vm = { factory: {} };
    vm.factory[1] = function() { return {}; };
    vm.factory[6] = function(o, k, v) { o[k] = v; };
    function put(o, k, v) { return vm.factory[6](o, k, v); }
    var payload = vm.factory[1]();
    put(payload, 'f0', window._cf_chl_opt.cType);
    put(payload, 'f1', window.installedNumber);
    put(payload, 'f2', window._cf_chl_opt.missing);
    put(payload, 'f3', window._cf_chl_opt.later - window._cf_chl_opt.earlier);
    put(payload, 'f4', 1);
    put(payload, 'f4', 2);
    put(payload, 'f5', null);
    put(payload, 'f6', true);
    put(payload, 'f7', 'text');
    put(payload, 'f8', [undefined, null]);
    put(payload, 'f9', JSON.stringify({b: 1, a: 2}));
    put(payload, 'f10', window._cf_chl_opt.token);
"#,
    );
    for index in 11..=20 {
        source.push_str(&format!("    put(payload, 'f{index}', {index});\n"));
    }
    source.push_str(
        r#"    xhr.send(encode(payload));
    seed[0] = 0;
})();"#,
    );
    source
}

fn initialize_key(source: &Source) -> CapturedInitializeKey {
    let call = format!("vlJM8('{}')", STANDARD.encode(PROGRAM));
    CapturedInitializeKey::bind(source, &call, PROGRAM).unwrap()
}

fn prepare<'a>(
    source: &'a Source,
    prefix: &'a CapturedPrefix<'a>,
) -> anyhow::Result<PreparedSession<'a>> {
    let url = Url::parse("https://challenges.cloudflare.com/").unwrap();
    PreparedSession::try_new_with_prefix(source, &url, PROGRAM, &initialize_key(source), prefix)
}

fn construction_error(text: String) -> anyhow::Error {
    let source = Source::try_new_captured(&text).unwrap();
    let prefix = captured_prefix(source.script(), true);
    prepare(&source, &prefix).map(|_| ()).unwrap_err()
}

#[test]
fn captured_install_constructs_prepared_session_with_unique_probe_evidence() {
    let source = Source::try_new_captured(&session_source()).unwrap();
    let prefix = captured_prefix(source.script(), true);
    assert!(source.machine().is_err());

    let prepared = prepare(&source, &prefix).unwrap();

    let program = prepared.program();
    assert_eq!(program.key_transform, "keyTransform");
    assert_eq!(program.encoder, "encode");
    assert_eq!(program.initialize_key, initialize_key(&source).text());
    assert_eq!(program.installed.built.len(), 1);
    let built = &program.installed.built["keyTransform"];
    assert_eq!(built.secret, [0x5a; KEY_LENGTH]);
    let evidence = &built.evidence;
    assert_eq!(evidence.zero, [0x5a; 32]);
    assert_eq!(evidence.repeated_zero, evidence.zero);
    assert_eq!(evidence.independent_zero, evidence.zero);
    assert_eq!(evidence.alternate_input, [0xa5; 32]);
    assert_eq!(evidence.independent_alternate, evidence.alternate);
    let ramp: [u8; 32] = std::array::from_fn(|index| index as u8 ^ 0x5a);
    let alternate = [0xa5 ^ 0x5a; 32];
    assert_eq!(evidence.ramp, ramp);
    assert_eq!(evidence.alternate, alternate);
    assert_eq!(program.codec.secret, [0x5a; KEY_LENGTH]);
    assert_eq!(program.installed.diagnostics.program_bytes, PROGRAM.len());
    assert_eq!(
        program.installed.diagnostics.program_fnv1a64,
        15_556_836_064_703_115_146
    );
    assert_eq!(program.payload_fields.len(), 21);
    assert!(program.bootstrap.contains("var alphabet"));
    assert!(source.machine().is_err());
}

#[test]
fn captured_install_rejects_missing_conflicting_and_unproven_target_builds() {
    let missing = construction_error(session_source().replace(
        "function(payload = keyTransform())",
        "function(payload = missingTransform())",
    ));
    assert!(
        format!("{missing:#}").contains("captured_installed_key_missing"),
        "{missing:#}"
    );

    let conflicting = construction_error(session_source().replace(
        "        m.R[m.pcField] = NaN;",
        "        m.R[7].keyTransform = 42;\n        m.R[m.pcField] = NaN;",
    ));
    assert!(
        format!("{conflicting:#}").contains("ambiguous key-transform factory"),
        "{conflicting:#}"
    );

    let wrong_sink = construction_error(session_source().replace(
        "m.R[7].keyTransform = m.R[7]._0123456789abcdef01234567(\"AAAAAAAAAAAAAAAA\")",
        "m.R[7].keyTransform = 42",
    ));
    assert!(
        format!("{wrong_sink:#}").contains("captured_installed_key_missing"),
        "{wrong_sink:#}"
    );

    let bad_probe = construction_error(
        session_source().replace("output[i] = input[i] ^ 0x5a", "output[i] = 0xff"),
    );
    assert!(
        format!("{bad_probe:#}").contains("ProbeMismatch"),
        "{bad_probe:#}"
    );
}

#[test]
fn captured_install_rejects_uninitialized_state_without_static_rescue() {
    let source = Source::try_new_captured(&session_source()).unwrap();
    let prefix = captured_prefix(source.script(), false);
    assert!(source.machine().is_err());

    let error = prepare(&source, &prefix).map(|_| ()).unwrap_err();

    assert!(
        format!("{error:#}").contains("captured_prefix_invalid_exit at seq 1"),
        "{error:#}"
    );
    assert!(source.machine().is_err());
}

#[test]
fn captured_install_rejects_nonempty_listing_failures() {
    let listing = Listing {
        failures: vec![Failure {
            pc: 0,
            key: 0,
            cause: Cause::PastEnd,
        }],
        ..Listing::default()
    };

    let error = installed::read_captured_listing(&listing, "keyTransform", PROGRAM).unwrap_err();

    assert!(error.to_string().contains("captured_prefix_failures"));
}

#[test]
fn captured_initialize_key_requires_unique_exact_source_and_program_binding() {
    let text = session_source();
    let source = Source::try_new_captured(&text).unwrap();
    let call = format!("vlJM8('{}')", STANDARD.encode(PROGRAM));

    let missing = CapturedInitializeKey::bind(&source, "vlJM8('missing')", PROGRAM).unwrap_err();
    assert!(
        missing
            .to_string()
            .contains("captured_initialize_key_unbound")
    );
    let wrong_program = CapturedInitializeKey::bind(&source, &call, &[0]).unwrap_err();
    assert!(
        wrong_program
            .to_string()
            .contains("captured_initialize_key_program_mismatch")
    );

    let duplicate_text = format!("{text}\n{call};");
    let duplicate = Source::try_new_captured(&duplicate_text).unwrap();
    let ambiguous = CapturedInitializeKey::bind(&duplicate, &call, PROGRAM).unwrap_err();
    assert!(
        ambiguous
            .to_string()
            .contains("captured_initialize_key_ambiguous")
    );

    let mut bad_span = initialize_key(&source);
    bad_span.span.start += 1;
    let prefix = captured_prefix(source.script(), true);
    let error = prepare_with_key(&source, &prefix, &bad_span)
        .map(|_| ())
        .unwrap_err();
    assert!(
        format!("{error:#}").contains("captured_initialize_key_span_mismatch"),
        "{error:#}"
    );
}

fn prepare_with_key<'a>(
    source: &'a Source,
    prefix: &'a CapturedPrefix<'a>,
    key: &CapturedInitializeKey,
) -> anyhow::Result<PreparedSession<'a>> {
    let url = Url::parse("https://challenges.cloudflare.com/").unwrap();
    PreparedSession::try_new_with_prefix(source, &url, PROGRAM, key, prefix)
}

#[test]
fn captured_first_payload_evaluates_exact_fields_and_fixed_seed_wire() {
    let source = Source::try_new_captured(&session_source()).unwrap();
    let prefix = captured_prefix(source.script(), true);
    let validation = PreparedSession::validate_captured_prefix(&source, &prefix, PROGRAM).unwrap();
    assert!(validation.full_listing_ready());
    assert!(!validation.payload_ready());
    let prepared = prepare(&source, &prefix).unwrap();
    let state = prepared.state().unwrap();
    let program = prepared.into_program();
    let mut options = program.request.options.clone();
    options.extend(program.installed.options.clone());
    options.extend(Options::from_iter([
        ("earlier".to_owned(), json!(1_001)),
        ("later".to_owned(), json!(1_016)),
    ]));
    let globals = payload::infer_globals(
        &program.payload_fields,
        &state,
        &options,
        &program.installed.window,
    );
    let plaintext = payload::build(&program.payload_fields, &options, &globals).unwrap();

    let names: Vec<&str> = plaintext.keys().map(String::as_str).collect();
    assert_eq!(
        names,
        [
            "f0", "f1", "f3", "f4", "f5", "f6", "f7", "f8", "f9", "f10", "f11", "f12", "f13",
            "f14", "f15", "f16", "f17", "f18", "f19", "f20",
        ]
    );
    assert_eq!(plaintext["f0"], json!("managed"));
    assert_eq!(plaintext["f1"], json!(42));
    assert_eq!(plaintext["f3"], json!(15));
    assert_eq!(plaintext["f4"], json!(2));
    assert_eq!(plaintext["f5"], JsValue::Null);
    assert_eq!(plaintext["f6"], json!(true));
    assert_eq!(plaintext["f7"], json!("text"));
    assert_eq!(plaintext["f8"], json!([null, null]));
    assert_eq!(plaintext["f9"], json!(r#"{"b":1,"a":2}"#));
    assert!(!plaintext.contains_key("f2"));
    let expected_json = concat!(
        r#"{"f0":"managed","f1":42,"f3":15,"f4":2,"f5":null,"f6":true,"f7":"text","#,
        r#""f8":[null,null],"f9":"{\"b\":1,\"a\":2}","f10":"abc123","f11":11,"f12":12,"#,
        r#""f13":13,"f14":14,"f15":15,"f16":16,"f17":17,"f18":18,"f19":19,"f20":20}"#
    );
    assert_eq!(crate::js::stringify_object(&plaintext), expected_json);

    let encoder = SessionEncoder::new_for_test(program.codec.clone(), [0x42; SEED_LENGTH]);
    let body = encoder.encode(&plaintext);
    let engine = engine(ALPHABET).unwrap();
    assert_eq!(engine.decode(body.text()).unwrap(), body.bytes(true));
    assert_eq!(body.bytes(false), body.text().as_bytes());
    let (decoded, format) = Envelope::decode_wire(body.bytes(true), &engine).unwrap();
    assert!(matches!(format, WireFormat::Raw));
    let mut seed = [0x42; SEED_LENGTH];
    seed[0] = program.codec.seed_marker;
    assert_eq!(
        decoded.wrapped_seed,
        crate::challenge::codec::wrap_seed(&seed, &program.codec.modulus)
    );
    assert_eq!(
        decoded.payload(&seed, &program.codec.secret).unwrap(),
        serde_json::from_str::<serde_json::Value>(expected_json).unwrap()
    );

    let client = Arc::new(BrowserClient::from_http(wreq::Client::new()));
    let page = Url::parse("https://example.com/page").unwrap();
    let selected = Channel::select_bytes(&client, &Origin::Page(&page), Stage::Orchestrator, &body);
    assert_eq!(selected, body.bytes(true));
    assert_ne!(selected, body.bytes(false));
}
