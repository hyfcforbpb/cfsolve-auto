use std::rc::Rc;
use std::sync::Arc;

use anyhow::Context as _;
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
    let mut source = r#"function initialize() {
    window._cf_chl_opt = { cType: 'managed', token: 'abc123' };
    window._cf_chl_opt.earlier = Date.now();
    xhr.setRequestHeader('cf-chl', window._cf_chl_opt.token);
    xhr.open('POST', '/cdn-cgi/challenge-platform/h/g/fo/build/abc123');
    vlJM8('PROGRAM_LITERAL');
}
initialize();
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
    source = source.replace("PROGRAM_LITERAL", &STANDARD.encode(PROGRAM));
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
    let bootstrap = "<script>window._cf_chl_opt = {cType:'managed',token:'abc123'};\
         xhr.setRequestHeader('cf-chl',window._cf_chl_opt.token);\
         xhr.open('POST','/cdn-cgi/challenge-platform/h/g/fo/build/abc123/abc123');</script>"
        .to_owned();
    PreparedSession::try_new_with_prefix_and_bootstrap(
        source,
        &url,
        PROGRAM,
        &initialize_key(source),
        prefix,
        &bootstrap,
    )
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
    let bootstrap = "<script>window._cf_chl_opt={cType:'managed',token:'abc123'};\
        xhr.setRequestHeader('cf-chl',window._cf_chl_opt.token);\
        xhr.open('POST','/cdn-cgi/challenge-platform/h/g/fo/build/abc123/abc123');</script>";
    PreparedSession::try_new_with_prefix_and_bootstrap(
        source, &url, PROGRAM, key, prefix, bootstrap,
    )
}

#[test]
fn captured_source_only_session_requires_explicit_request_bootstrap() {
    let source = Source::try_new_captured(&session_source()).unwrap();
    let prefix = captured_prefix(source.script(), true);
    let url = Url::parse("https://challenges.cloudflare.com/").unwrap();

    let error = PreparedSession::try_new_with_prefix(
        &source,
        &url,
        PROGRAM,
        &initialize_key(&source),
        &prefix,
    )
    .map(|_| ())
    .unwrap_err();

    assert_eq!(error.to_string(), "captured_request_bootstrap_missing");
}

#[test]
fn captured_bootstrap_rejects_malformed_or_unsafe_request_inputs() {
    let source = Source::try_new_captured(&session_source()).unwrap();
    let prefix = captured_prefix(source.script(), true);
    let url = Url::parse("https://challenges.cloudflare.com/").unwrap();
    let key = initialize_key(&source);
    let valid = "<script>window._cf_chl_opt={cType:'managed',token:'abc123'};\
        xhr.setRequestHeader('cf-chl',window._cf_chl_opt.token);\
        xhr.open('POST','/cdn-cgi/challenge-platform/h/g/fo/build/abc123/abc123');</script>";
    for (name, bootstrap) in [
        ("malformed", "<script>window._cf_chl_opt = {};</script>"),
        ("empty_options", "<script>window._cf_chl_opt={};xhr.setRequestHeader('cf-chl','abc123');xhr.open('POST','/cdn-cgi/challenge-platform/h/g/fo/build/abc123/abc123');</script>"),
        ("empty_token", "<script>window._cf_chl_opt={token:''};xhr.setRequestHeader('cf-chl','');xhr.open('POST','/cdn-cgi/challenge-platform/h/g/fo/build/ray/');</script>"),
        ("empty_ray", "<script>window._cf_chl_opt={token:'abc123'};xhr.setRequestHeader('cf-chl','abc123');xhr.open('POST','/cdn-cgi/challenge-platform/h/g/fo/build//abc123');</script>"),
        ("mismatch", "<script>window._cf_chl_opt={token:'abc123'};xhr.setRequestHeader('cf-chl','abc123');xhr.open('POST','/cdn-cgi/challenge-platform/h/g/fo/build/ray/other');</script>"),
        ("cross_origin", "<script>window._cf_chl_opt={token:'abc123'};xhr.setRequestHeader('cf-chl','abc123');xhr.open('POST','https://other.example/cdn-cgi/challenge-platform/h/g/fo/build/ray/abc123');</script>"),
        ("credentials", "<script>window._cf_chl_opt={token:'abc123'};xhr.setRequestHeader('cf-chl','abc123');xhr.open('POST','https://user:pass@challenges.cloudflare.com/cdn-cgi/challenge-platform/h/g/fo/build/ray/abc123');</script>"),
        ("query", "<script>window._cf_chl_opt={token:'abc123'};xhr.setRequestHeader('cf-chl','abc123');xhr.open('POST','/cdn-cgi/challenge-platform/h/g/fo/build/ray/abc123?x=1');</script>"),
        ("fragment", "<script>window._cf_chl_opt={token:'abc123'};xhr.setRequestHeader('cf-chl','abc123');xhr.open('POST','/cdn-cgi/challenge-platform/h/g/fo/build/ray/abc123#x');</script>"),
        ("decoy_fo", "<script>window._cf_chl_opt={token:'abc123'};xhr.setRequestHeader('cf-chl','abc123');xhr.open('POST','/cdn-cgi/challenge-platform/x/fo/y/fo/build/ray/abc123');</script>"),
        ("missing_h", "<script>window._cf_chl_opt={token:'abc123'};xhr.setRequestHeader('cf-chl','abc123');xhr.open('POST','/cdn-cgi/challenge-platform/g/fo/build/ray/abc123');</script>"),
        ("extra_fo", "<script>window._cf_chl_opt={token:'abc123'};xhr.setRequestHeader('cf-chl','abc123');xhr.open('POST','/cdn-cgi/challenge-platform/h/g/fo/build/fo/ray/abc123');</script>"),
        ("wrong_final", "<script>window._cf_chl_opt={token:'abc123'};xhr.setRequestHeader('cf-chl','abc123');xhr.open('POST','/cdn-cgi/challenge-platform/h/g/fo/build/ray/other');</script>"),
        ("http_page", valid),
    ] {
        let page = if name == "http_page" {
            Url::parse("http://challenges.cloudflare.com/").unwrap()
        } else {
            url.clone()
        };
        let error = PreparedSession::try_new_with_prefix_and_bootstrap(
            &source, &page, PROGRAM, &key, &prefix, bootstrap,
        )
        .map(|_| ())
        .unwrap_err();
        assert!(
            error.to_string().starts_with("captured_request_bootstrap_"),
            "{name}: {error:#}"
        );
    }
}

#[test]
fn captured_bootstrap_rejects_ray_mismatch_and_unavailable_or_ambiguous_source_rays() {
    let text = session_source();
    let source = Source::try_new_captured(&text).unwrap();
    let prefix = captured_prefix(source.script(), true);
    let url = Url::parse("https://challenges.cloudflare.com/").unwrap();
    let key = initialize_key(&source);
    let mismatched = "<script>window._cf_chl_opt={cType:'managed',token:'abc123'};\
        xhr.setRequestHeader('cf-chl',window._cf_chl_opt.token);\
        xhr.open('POST','/cdn-cgi/challenge-platform/h/g/fo/build/old-ray/abc123');</script>";
    let error = PreparedSession::try_new_with_prefix_and_bootstrap(
        &source, &url, PROGRAM, &key, &prefix, mismatched,
    )
    .map(|_| ())
    .unwrap_err();
    assert_eq!(
        error.to_string(),
        "captured_request_bootstrap_ray_mismatch"
    );

    for (name, replacement, expected) in [
        (
            "unavailable",
            "xhr.open('POST', '/cdn-cgi/challenge-platform/h/g/abc123');",
            "captured_request_ray_unavailable",
        ),
        (
            "ambiguous",
            "xhr.open('POST', '/cdn-cgi/challenge-platform/h/g/fo/build/abc123');\n\
             var other = `/fo/other-ray/`;",
            "captured_request_ray_ambiguous",
        ),
    ] {
        let source = Source::try_new_captured(&text.replace(
            "xhr.open('POST', '/cdn-cgi/challenge-platform/h/g/fo/build/abc123');",
            replacement,
        ))
        .unwrap();
        let prefix = captured_prefix(source.script(), true);
        let key = initialize_key(&source);
        let bootstrap = "<script>window._cf_chl_opt={cType:'managed',token:'abc123'};\
            xhr.setRequestHeader('cf-chl',window._cf_chl_opt.token);\
            xhr.open('POST','/cdn-cgi/challenge-platform/h/g/fo/build/abc123/abc123');</script>";
        let error = PreparedSession::try_new_with_prefix_and_bootstrap(
            &source, &url, PROGRAM, &key, &prefix, bootstrap,
        )
        .map(|_| ())
        .unwrap_err();
        assert_eq!(error.to_string(), expected, "{name}: {error:#}");
    }
}

#[test]
fn captured_initialize_key_binds_dispatch_first_program_last_call() {
    // The real initialize call passes the dispatch function first and the base64
    // program literal last. Binding must select the literal final argument.
    let program_literal = STANDARD.encode(PROGRAM);
    let text = format!("function dispatch() {{}}\nvlJM8(dispatch, '{program_literal}');\n");
    let source = Source::try_new_captured(&text).unwrap();
    let call = format!("vlJM8(dispatch, '{program_literal}')");

    let bound = CapturedInitializeKey::bind(&source, &call, PROGRAM).unwrap();
    assert_eq!(bound.text(), call);
    let span_text = &text[bound.span.start as usize..bound.span.end as usize];
    assert_eq!(span_text, call, "span must select the exact call text");
    let expected_sha: [u8; 32] = Sha256::digest(PROGRAM).into();
    assert_eq!(bound.program_sha256, expected_sha);
}

#[test]
fn captured_initialize_key_binds_exact_call_nested_inside_an_iife() {
    let program_literal = STANDARD.encode(PROGRAM);
    let call = format!("vlJM8('{program_literal}')");
    let text = format!("(function() {{ {call}; }})();\n");
    let source = Source::try_new_captured(&text).unwrap();

    let bound = CapturedInitializeKey::bind(&source, &call, PROGRAM).unwrap();

    assert_eq!(bound.text(), call);
    assert_eq!(&text[bound.span.start as usize..bound.span.end as usize], call);
}

#[test]
fn captured_initialize_key_rejects_wrong_last_without_selecting_decoy() {
    // A decoy whose FIRST argument decodes to the program must not bind when the
    // final argument names different bytes; the program lives in the last argument.
    let program_literal = STANDARD.encode(PROGRAM);
    let other_literal = STANDARD.encode([9, 9, 9]);
    let decoy = format!("vlJM8('{program_literal}', '{other_literal}')");
    let text = format!("{decoy};\n");
    let source = Source::try_new_captured(&text).unwrap();

    let error = CapturedInitializeKey::bind(&source, &decoy, PROGRAM).unwrap_err();
    assert!(
        error
            .to_string()
            .contains("captured_initialize_key_program_mismatch"),
        "wrong last argument must fail closed, got: {error:#}"
    );

    // A call whose final argument is not a string literal must fail closed too,
    // even when its first argument decodes to the program.
    let non_literal = format!("vlJM8('{program_literal}', dispatch)");
    let text2 = format!("function dispatch() {{}}\n{non_literal};\n");
    let source2 = Source::try_new_captured(&text2).unwrap();
    let error2 = CapturedInitializeKey::bind(&source2, &non_literal, PROGRAM).unwrap_err();
    assert!(
        error2
            .to_string()
            .contains("captured_initialize_key_program_provenance"),
        "non-literal last argument must fail closed, got: {error2:#}"
    );
}

fn assert_function_reference_binding(source_text: &str, call: &str) {
    let source = Source::try_new_captured(source_text).unwrap();
    let bound = CapturedInitializeKey::bind(&source, call, PROGRAM).unwrap();
    assert_eq!(bound.text(), call);
    assert_eq!(
        &source_text[bound.span.start as usize..bound.span.end as usize],
        call
    );
    assert_eq!(bound.program_sha256, hash(PROGRAM));
    assert_eq!(
        CapturedInitializeKey::bind(&source, call, PROGRAM)
            .unwrap()
            .span,
        bound.span
    );
}

#[test]
fn captured_initialize_key_binds_direct_program_function_reference() {
    let program_literal = STANDARD.encode(PROGRAM);
    let text =
        format!("function load() {{ return `{program_literal}`; }}\nvlJM8(dispatch, load);\n");
    assert_function_reference_binding(&text, "vlJM8(dispatch, load)");
}

#[test]
fn captured_initialize_key_binds_proven_identity_invocation_wrapper() {
    let program_literal = STANDARD.encode(PROGRAM);
    let text = format!(
        "var invoke = function(value) {{ return value(); }};\n\
         function load() {{ return `{program_literal}`; }}\n\
         vlJM8(dispatch, (0, invoke)(load));\n"
    );
    assert_function_reference_binding(&text, "vlJM8(dispatch, (0, invoke)(load))");
}

#[test]
fn captured_initialize_key_binds_declaration_then_single_assignment_wrapper() {
    let program_literal = STANDARD.encode(PROGRAM);
    let text = format!(
        "var invoke;\ninvoke = function(value) {{ return value(); }};\n\
         function load() {{ return `{program_literal}`; }}\n\
         vlJM8(dispatch, (0, invoke)(load));\n"
    );
    assert_function_reference_binding(&text, "vlJM8(dispatch, (0, invoke)(load))");
}

#[test]
fn captured_initialize_key_discovery_selects_runner_over_same_program_decoy() {
    let program_literal = STANDARD.encode(PROGRAM);
    let text = session_source().replace(
        &format!("vlJM8('{}');", STANDARD.encode(PROGRAM)),
        &format!(
            "function load() {{ return `{program_literal}`; }}\n\
             var invoke = function(value) {{ return value(); }};\n\
             vlJM8((0, invoke)(load), window);\n\
             other(load);"
        ),
    );
    let source = Source::try_new_captured(&text).unwrap();
    let bound = CapturedInitializeKey::discover(&source, PROGRAM).unwrap();
    assert_eq!(bound.text(), "vlJM8((0, invoke)(load), window)");
    let rebound = CapturedInitializeKey::bind(&source, bound.text(), PROGRAM).unwrap();
    assert_eq!(rebound.span, bound.span);
}

#[test]
fn captured_initialize_key_discovery_deduplicates_program_and_rejects_distinct_programs() {
    let program_literal = STANDARD.encode(PROGRAM);
    let text = session_source().replace(
        &format!("vlJM8('{}');", STANDARD.encode(PROGRAM)),
        &format!(
            "function load() {{ return `{program_literal}`; }}\n\
             vlJM8(load, window);\n\
             vlJM8(load, window);"
        ),
    );
    let source = Source::try_new_captured(&text).unwrap();
    let bound = CapturedInitializeKey::discover(&source, PROGRAM).unwrap();
    assert_eq!(bound.text(), "vlJM8(load, window)");
    let first_span = bound.span;
    assert_eq!(
        &text[first_span.start as usize..first_span.end as usize],
        "vlJM8(load, window)"
    );

    let other = STANDARD.encode([9, 9, 9]);
    let distinct = text.replacen(
        "vlJM8(load, window);",
        &format!("vlJM8(`{other}`, window);"),
        1,
    );
    let source = Source::try_new_captured(&distinct).unwrap();
    let error = CapturedInitializeKey::discover(&source, PROGRAM).unwrap_err();
    assert!(
        error
            .to_string()
            .contains("captured_initialize_key_ambiguous"),
        "{error:#}"
    );
}

#[test]
fn captured_initialize_key_rejects_ambiguous_dynamic_and_mutated_provenance() {
    let program_literal = STANDARD.encode(PROGRAM);
    let direct = "vlJM8(dispatch, load)";
    let duplicate =
        format!("function load() {{ return `{program_literal}`; }}\n{direct};\n{direct};\n");
    let source = Source::try_new_captured(&duplicate).unwrap();
    let error = CapturedInitializeKey::bind(&source, direct, PROGRAM).unwrap_err();
    assert!(
        error
            .to_string()
            .contains("captured_initialize_key_ambiguous"),
        "{error:#}"
    );
    let wrong =
        format!("function load() {{ return `{program_literal}`; }}\nvlJM8(dispatch, load);\n");
    let wrong = Source::try_new_captured(&wrong).unwrap();
    let error = CapturedInitializeKey::bind(&wrong, direct, &[9, 9, 9]).unwrap_err();
    assert!(
        error
            .to_string()
            .contains("captured_initialize_key_program_mismatch"),
        "{error:#}"
    );

    for (name, wrapper) in [
        ("dynamic", "var invoke = dynamic;"),
        (
            "extra_arguments",
            "var invoke = function(value, extra) { return value(extra); };",
        ),
        (
            "side_effect",
            "var invoke = function(value) { sideEffect(); return value(); };",
        ),
        (
            "mutated",
            "var invoke = function(value) { return value(); }; invoke = other;",
        ),
    ] {
        let call = "vlJM8(dispatch, (0, invoke)(load))";
        let text =
            format!("{wrapper}\nfunction load() {{ return `{program_literal}`; }}\n{call};\n");
        let source = Source::try_new_captured(&text).unwrap();
        let error = CapturedInitializeKey::bind(&source, call, PROGRAM).unwrap_err();
        assert!(
            error
                .to_string()
                .contains("captured_initialize_key_program_provenance"),
            "{name} wrapper must fail closed, got: {error:#}"
        );
    }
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

const REAL_PREFIX_ENV: &str = "CFSOLVE_REAL_CAPTURED_PREFIX";
const REAL_REPORT_ENV: &str = "CFSOLVE_REAL_CAPTURED_REPORT";
const REAL_BOOTSTRAP_ENV: &str = "CFSOLVE_REAL_BOOTSTRAP";
const REAL_BOOTSTRAP_SHA256_ENV: &str = "CFSOLVE_REAL_BOOTSTRAP_SHA256";
const REAL_BOOTSTRAP_BYTES_ENV: &str = "CFSOLVE_REAL_BOOTSTRAP_BYTES";
const REAL_PREFIX_SHA256: &str = "6b32bade2b3edb969093d8bcb2f60d4e054f18eb432265dec1be62717348eb83";
const REAL_STEPS: usize = 13;
const REAL_MARK_MS: i64 = 1_700_000_000_000;

fn real_hex(bytes: impl AsRef<[u8]>) -> String {
    hash(bytes)
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

fn real_artifact(descriptor: &serde_json::Value) -> anyhow::Result<Vec<u8>> {
    use anyhow::{Context, ensure};

    let path = descriptor["path"]
        .as_str()
        .context("real artifact has no path")?;
    ensure!(!path.is_empty(), "real artifact path is empty");
    ensure!(
        !path.starts_with("C:") && !path.starts_with("D:"),
        "real artifact drive is forbidden"
    );
    let bytes = std::fs::read(path).with_context(|| format!("reading real artifact {path}"))?;
    ensure!(
        descriptor["bytes"].as_u64() == Some(bytes.len() as u64),
        "real artifact length mismatch"
    );
    ensure!(
        descriptor["sha256"].as_str() == Some(real_hex(&bytes).as_str()),
        "real artifact hash mismatch"
    );
    Ok(bytes)
}

fn real_initialize_key(source: &Source, program: &[u8]) -> anyhow::Result<CapturedInitializeKey> {
    let script = source.script();
    let bound = CapturedInitializeKey::discover(source, program)?;
    anyhow::ensure!(
        bound.text() == &script.source[bound.span.start as usize..bound.span.end as usize],
        "real initialize span does not select its exact text"
    );
    Ok(bound)
}

fn real_value_type(value: &JsValue) -> &'static str {
    match value {
        JsValue::Undefined => "undefined",
        JsValue::Null => "null",
        JsValue::Bool(_) => "boolean",
        JsValue::Number(_) => "number",
        JsValue::String(_) => "string",
        JsValue::Array(_) => "array",
        JsValue::Object(_) => "object",
    }
}

/// Executes the actual capture only when explicitly selected and given its sanitized manifest.
/// The report contains hashes, spans, counts, and booleans, never source, secrets, or payloads.
/// Codec roundtrips and `select_bytes` use this same implementation; they are not an independent
/// oracle, a loopback request, or proof that a real payload was accepted.
#[test]
#[ignore = "real captured artifacts; set CFSOLVE_REAL_CAPTURED_PREFIX and select --ignored"]
fn real_captured_prefix_checks_same_implementation_payload_and_fixed_seed_wire() {
    let prefix_path = std::env::var_os(REAL_PREFIX_ENV)
        .expect("CFSOLVE_REAL_CAPTURED_PREFIX is required for the real capture test");
    let prefix_bytes = std::fs::read(&prefix_path).expect("read real captured prefix");
    assert_eq!(real_hex(&prefix_bytes), REAL_PREFIX_SHA256);
    let sequence: serde_json::Value = serde_json::from_slice(&prefix_bytes).unwrap();
    let steps = sequence["steps"].as_array().unwrap();
    assert_eq!(sequence["schema"], "captured-prefix-v1");
    assert_eq!(sequence["mode"], "captured-prefix");
    assert_eq!(sequence["continuous"], false);
    assert_eq!(sequence["requestedSteps"], REAL_STEPS);
    assert_eq!(sequence["capturedSteps"], REAL_STEPS);
    assert_eq!(sequence["complete"], true);
    assert_eq!(steps.len(), REAL_STEPS);
    assert!(sequence["errors"].as_array().unwrap().is_empty());

    let program = real_artifact(&sequence["program"]).unwrap();
    let program_sha256 = real_hex(&program);
    let first_semantic: serde_json::Value =
        serde_json::from_slice(&real_artifact(&steps[0]["semantic"]).unwrap()).unwrap();
    let raw = String::from_utf8(real_artifact(&first_semantic["sources"]["raw"]).unwrap()).unwrap();
    let decoded =
        String::from_utf8(real_artifact(&first_semantic["sources"]["decoded"]).unwrap()).unwrap();
    assert_eq!(real_hex(decoded.as_bytes()), sequence["sourceSha256"]);
    let functions: serde_json::Value = serde_json::from_slice(
        &real_artifact(&first_semantic["sources"]["functionSpans"]).unwrap(),
    )
    .unwrap();
    let source = Source::try_new_captured(&decoded).unwrap();
    assert!(source.machine().is_err());

    let mut captured_steps = Vec::with_capacity(REAL_STEPS);
    for (seq, step) in steps.iter().enumerate() {
        assert_eq!(step["seq"], seq);
        let semantic: serde_json::Value =
            serde_json::from_slice(&real_artifact(&step["semantic"]).unwrap()).unwrap();
        assert_eq!(semantic["schema"], "captured-session-semantics-v2");
        assert_eq!(semantic["evidence"], step["capture"]);
        assert_eq!(semantic["program"], sequence["program"]);
        assert_eq!(semantic["sources"], first_semantic["sources"]);
        let capture: serde_json::Value =
            serde_json::from_slice(&real_artifact(&step["capture"]).unwrap()).unwrap();
        let mapped: serde_json::Value =
            serde_json::from_slice(&real_artifact(&step["mapped"]).unwrap()).unwrap();
        let captured =
            CapturedDefinition::from_json(&source, &raw, &capture, &mapped, &functions).unwrap();
        let entry = captured.entry();
        assert_eq!(
            entry.position.pc,
            step["entry"]["pc"].as_u64().unwrap() as u32
        );
        assert_eq!(
            entry.position.key,
            step["entry"]["inputKey"].as_u64().unwrap() as u8
        );
        assert_eq!(entry.opcode, step["opcode"].as_u64().unwrap() as u8);
        captured_steps.push(captured);
    }
    let prefix = CapturedPrefix::from_steps(captured_steps).unwrap();
    assert!(!prefix.continuous());
    let validation = PreparedSession::validate_captured_prefix(&source, &prefix, &program).unwrap();
    assert!(validation.full_listing_ready());
    assert!(!validation.continuous());
    let listing = validation.listing().unwrap();
    assert!(listing.failures.is_empty());
    let main_steps = prefix
        .steps()
        .iter()
        .filter(|step| listing.instructions.contains_key(&step.entry().position.pc))
        .count();
    assert_eq!(main_steps, REAL_STEPS);
    let auxiliary_instructions = listing.instructions.len() - main_steps;
    let auxiliary_closures = listing.functions.len() - 1;
    assert!(
        listing
            .instructions
            .values()
            .all(|instruction| instruction.paths.len() == 1)
    );

    let initialize_key = real_initialize_key(&source, &program).unwrap();
    let page = Url::parse("https://challenge.buytea.xyz/resources/js-protected").unwrap();
    let prepared = if let Some(path) = std::env::var_os(REAL_BOOTSTRAP_ENV) {
        let bytes = std::fs::read(path).expect("read real bootstrap HTML");
        let expected_bytes: usize = std::env::var(REAL_BOOTSTRAP_BYTES_ENV)
            .expect("CFSOLVE_REAL_BOOTSTRAP_BYTES is required with bootstrap")
            .parse()
            .expect("bootstrap byte count");
        assert_eq!(bytes.len(), expected_bytes);
        let expected_sha = std::env::var(REAL_BOOTSTRAP_SHA256_ENV)
            .expect("CFSOLVE_REAL_BOOTSTRAP_SHA256 is required with bootstrap");
        assert_eq!(real_hex(&bytes), expected_sha);
        let html = String::from_utf8(bytes).expect("real bootstrap HTML is not UTF-8");
        PreparedSession::try_new_with_prefix_and_bootstrap(
            &source,
            &page,
            &program,
            &initialize_key,
            &prefix,
            &html,
        )
        .context("real PreparedSession::try_new_with_prefix_and_bootstrap")
        .unwrap()
    } else {
        let error = PreparedSession::try_new_with_prefix(
            &source,
            &page,
            &program,
            &initialize_key,
            &prefix,
        )
        .map(|_| ())
        .unwrap_err();
        assert_eq!(error.to_string(), "captured_request_bootstrap_missing");
        panic!("captured_request_bootstrap_missing");
    };
    let target = prepared.program().key_transform.clone();
    let installation = installed::read_captured_prefix(&source, &program, &target, &prefix)
        .context("real installed::read_captured_prefix")
        .unwrap();
    assert_eq!(installation.built.len(), 1);
    assert!(installation.target_rejection.is_none());
    let built = &installation.built[&target];
    assert_eq!(
        built.secret,
        prepared.program().installed.built[&target].secret
    );
    assert_eq!(built.evidence.repeated_zero, built.evidence.zero);
    assert_eq!(built.evidence.independent_zero, built.evidence.zero);
    assert_eq!(
        built.evidence.independent_alternate,
        built.evidence.alternate
    );
    assert_eq!(installation.diagnostics.failures_total, 0);
    assert!(installation.diagnostics.instructions_total >= REAL_STEPS);
    assert_eq!(installation.diagnostics.program_bytes, program.len());

    let state = prepared.state().unwrap();
    let program = prepared.into_program();
    let mut options = program.request.options.clone();
    options.extend(program.installed.options.clone());
    let framing = crate::challenge::orchestrator::frame_options(&source, &options);
    options.extend(framing);
    if let Some(log) = &state.post_log {
        log.start(&mut options);
    }
    let intervals = crate::challenge::state::Intervals {
        initialise: 1,
        handoff: 2,
        collect: 3,
        send: 4,
    };
    options.extend(state.timestamps(
        &payload::differences(&program.payload_fields),
        None,
        REAL_MARK_MS,
        &intervals,
    ));
    let globals = payload::infer_globals(
        &program.payload_fields,
        &state,
        &options,
        &program.installed.window,
    );
    let mut plaintext = payload::build(&program.payload_fields, &options, &globals).unwrap();
    payload::append_send_time_at(
        &mut plaintext,
        &state,
        &options,
        REAL_MARK_MS + intervals.send,
    );
    assert!(!plaintext.is_empty());
    let plaintext_json = crate::js::stringify_object(&plaintext);
    let expected_json: serde_json::Value = serde_json::from_str(&plaintext_json).unwrap();

    let encoder = SessionEncoder::new_for_test(program.codec.clone(), [0x42; SEED_LENGTH]);
    let body = encoder.encode(&plaintext);
    let repeated = encoder.encode(&plaintext);
    assert_eq!(body.text(), repeated.text());
    assert_eq!(body.bytes(true), repeated.bytes(true));
    let engine = engine(&program.codec.alphabet_text).unwrap();
    assert_eq!(engine.decode(body.text()).unwrap(), body.bytes(true));
    let (decoded_raw, format) = Envelope::decode_wire(body.bytes(true), &engine).unwrap();
    assert!(matches!(format, WireFormat::Raw));
    let mut seed = [0x42; SEED_LENGTH];
    seed[0] = program.codec.seed_marker;
    assert_eq!(
        decoded_raw.wrapped_seed,
        crate::challenge::codec::wrap_seed(&seed, &program.codec.modulus)
    );
    assert_eq!(
        decoded_raw.payload(&seed, &program.codec.secret).unwrap(),
        expected_json
    );
    let decoded_text = Envelope::decode(body.text(), &engine).unwrap();
    assert_eq!(
        decoded_text.payload(&seed, &program.codec.secret).unwrap(),
        expected_json
    );

    let client = Arc::new(BrowserClient::from_http(wreq::Client::new()));
    let selected = Channel::select_bytes(&client, &Origin::Page(&page), Stage::Orchestrator, &body);
    assert_eq!(selected, body.bytes(true));
    assert_ne!(selected, body.bytes(false));
    assert!(source.machine().is_err());

    if let Some(report_path) = std::env::var_os(REAL_REPORT_ENV) {
        let report_path = std::path::PathBuf::from(report_path);
        assert!(
            !report_path.starts_with("C:") && !report_path.starts_with("D:"),
            "real report drive is forbidden"
        );
        if let Some(parent) = report_path.parent() {
            std::fs::create_dir_all(parent).unwrap();
        }
        let payload_fields: Vec<serde_json::Value> = plaintext
            .iter()
            .enumerate()
            .map(|(index, (name, value))| {
                serde_json::json!({
                    "index": index,
                    "nameSha256": real_hex(name.as_bytes()),
                    "type": real_value_type(value),
                    "valueSha256": real_hex(serde_json::to_vec(value).unwrap()),
                })
            })
            .collect();
        let report = serde_json::json!({
            "schema": "captured-prefix-payload-proof-v1",
            "status": "PASS",
            "mode": "captured-prefix",
            "continuous": false,
            "online": false,
            "independentOracle": false,
            "loopback": false,
            "realPayloadAccepted": false,
            "prefixSha256": REAL_PREFIX_SHA256,
            "sourceSha256": sequence["sourceSha256"],
            "program": {
                "bytes": sequence["program"]["bytes"],
                "sha256": program_sha256,
            },
            "steps": REAL_STEPS,
            "listing": {
                "instructions": listing.instructions.len(),
                "mainSteps": main_steps,
                "auxiliaryInstructions": auxiliary_instructions,
                "auxiliaryClosures": auxiliary_closures,
                "failures": listing.failures.len(),
                "singlePathInstructions": listing.instructions.values().filter(|instruction| instruction.paths.len() == 1).count(),
            },
            "initialCall": {
                "span": { "start": initialize_key.span.start, "end": initialize_key.span.end },
                "textBytes": initialize_key.text().len(),
                "textSha256": real_hex(initialize_key.text().as_bytes()),
                "programSha256": program_sha256,
            },
            "installation": {
                "builtTargets": installation.built.len(),
                "uniqueTarget": true,
                "zeroProbeRepeated": true,
                "zeroProbeIndependent": true,
                "alternateProbeIndependent": true,
                "failures": installation.diagnostics.failures_total,
            },
            "payload": {
                "templateFields": program.payload_fields.len(),
                "evaluatedFields": plaintext.len(),
                "jsonBytes": plaintext_json.len(),
                "jsonSha256": real_hex(plaintext_json.as_bytes()),
                "fields": payload_fields,
            },
            "codec": {
                "fixedSeed": true,
                "deterministic": true,
                "textBytes": body.text().len(),
                "textSha256": real_hex(body.text().as_bytes()),
                "rawBytes": body.bytes(true).len(),
                "rawSha256": real_hex(body.bytes(true)),
                "textRawEquivalent": true,
                "rawEnvelopeDecoded": true,
                "plaintextRoundtrip": true,
                "orchestratorRawSelected": true,
            },
        });
        // Do not serialize the initial call, codec secret, or payload.
        std::fs::write(
            &report_path,
            format!("{}\n", serde_json::to_string_pretty(&report).unwrap()),
        )
        .unwrap();
    }
}

/// Binds the actual three-path seq10 capture and proves the observed condition vector selects
/// its 13-effect path. The data-only closure at 31002:92 is preserved in `listing.functions`
/// without requiring a captured instruction, since it is never invoked during initialization.
#[test]
#[ignore = "real captured artifacts; set CFSOLVE_REAL_CAPTURED_PREFIX and select --ignored"]
fn real_captured_witness_selects_thirteen_effects_before_missing_closure() {
    let prefix_path = std::env::var_os(REAL_PREFIX_ENV)
        .expect("CFSOLVE_REAL_CAPTURED_PREFIX is required for the real capture test");
    let prefix_bytes = std::fs::read(&prefix_path).expect("read real captured prefix");
    assert_eq!(real_hex(&prefix_bytes), REAL_PREFIX_SHA256);
    let sequence: serde_json::Value = serde_json::from_slice(&prefix_bytes).unwrap();
    let steps = sequence["steps"].as_array().unwrap();
    let program = real_artifact(&sequence["program"]).unwrap();
    let first_semantic: serde_json::Value =
        serde_json::from_slice(&real_artifact(&steps[0]["semantic"]).unwrap()).unwrap();
    let raw = String::from_utf8(real_artifact(&first_semantic["sources"]["raw"]).unwrap()).unwrap();
    let decoded =
        String::from_utf8(real_artifact(&first_semantic["sources"]["decoded"]).unwrap()).unwrap();
    let functions: serde_json::Value = serde_json::from_slice(
        &real_artifact(&first_semantic["sources"]["functionSpans"]).unwrap(),
    )
    .unwrap();
    let source = Source::try_new_captured(&decoded).unwrap();
    let mut captured_steps = Vec::with_capacity(REAL_STEPS);
    for step in steps {
        let capture: serde_json::Value =
            serde_json::from_slice(&real_artifact(&step["capture"]).unwrap()).unwrap();
        let mapped: serde_json::Value =
            serde_json::from_slice(&real_artifact(&step["mapped"]).unwrap()).unwrap();
        captured_steps.push(
            CapturedDefinition::from_json(&source, &raw, &capture, &mapped, &functions).unwrap(),
        );
    }
    let prefix = CapturedPrefix::from_steps(captured_steps).unwrap();
    let entry = prefix.steps()[10].entry();
    let instruction = source
        .machine_from_captured(&prefix.steps()[10], &program)
        .unwrap()
        .instruction(&program, entry.position.pc, entry.position.key)
        .unwrap();
    let matching: Vec<_> = instruction
        .paths
        .iter()
        .filter(|path| path.exit.continues_at() == Some(Position::new(125, 255)))
        .collect();
    assert_eq!(matching.len(), 3);
    let witnessed: Vec<_> = matching
        .iter()
        .filter(|path| super::super::witnessed_path_match(&prefix.steps()[10], path))
        .collect();
    assert_eq!(witnessed.len(), 1);
    assert_eq!(witnessed[0].effects.len(), 13);

    // The data-only closure at 31002:92 is never invoked during initialization, so the
    // Listing assembles successfully with it preserved in `listing.functions` but without
    // a corresponding instruction in `listing.instructions`.
    let listing = source
        .disassemble_captured_prefix(&program, &prefix)
        .unwrap();
    assert!(listing.failures.is_empty());
    assert_eq!(listing.instructions.len(), 13);
    assert_eq!(listing.functions.len(), 2);
    assert_eq!(listing.functions[0], Position::new(0, 211));
    assert_eq!(listing.functions[1], Position::new(31002, 92));
    // The data-only closure has no captured instruction.
    assert!(!listing.instructions.contains_key(&31002));
}
