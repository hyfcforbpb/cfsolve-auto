//! Extracts a session's encoding constants and payload template without relying on randomized
//! names. The encoding algorithms are implemented in `crate::challenge::codec`.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::ops::RangeInclusive;

use anyhow::{Context, Result};
use base64::engine::general_purpose::STANDARD;
use num_bigint::BigUint;
use oxc::ast::AstKind;
use oxc::ast::ast::{
    Argument, ArrowFunctionExpression, AssignmentExpression, AssignmentTarget, BindingPattern,
    BlockStatement, CallExpression, Expression, Function, FunctionBody, FunctionType,
    IdentifierReference, IfStatement, ObjectExpression, Program, Statement, VariableDeclarator,
};
use oxc::ast_visit::{Visit, walk};
use oxc::semantic::{ScopeFlags, SymbolId};
use serde::Serialize;
use url::Url;

use crate::challenge::codec::{Codec, KEY_LENGTH, SEED_LENGTH};
use crate::challenge::expression;
use crate::challenge::installed::{self, Installed};
use crate::challenge::merge::Mapping;
use crate::challenge::payload::Field;
use crate::challenge::source::{self, InitialRequest};
use crate::challenge::state::ScriptState;
use crate::js::ast::{self, Binding, Script};
use crate::js::{JsValue, Options, Payload};
use crate::script::Source;
use crate::{candidates, vm};

mod setter;

/// The session's base64 alphabet: 64 distinct characters, optionally followed by the padding
/// character.
const ALPHABET_LENGTH: RangeInclusive<usize> = 64..=65;

/// One session's encoding parameters and payload template. The string fields keep the original
/// JavaScript for `encoder.json`; encoding uses validated encoding parameters.
#[derive(Clone)]
pub struct ExtractedProgram {
    pub request: InitialRequest,
    /// Iframe URL used to resolve the POST URL.
    pub iframe_url: Url,
    /// The function whose result is handed to `send`.
    pub encoder: String,
    /// The one function the encoder calls that the VM defines at runtime.
    pub key_transform: String,
    /// The runner call that initialises the VM key material with a literal program.
    pub initialize_key: String,
    pub installed: Installed,
    /// The encoder's IIFE with its browser-facing statements removed.
    pub bootstrap: String,
    pub(crate) codec: Codec,
    /// The payload template's fields, in the order the session writes them.
    pub payload_fields: Vec<Field>,
}

impl ExtractedProgram {
    /// Creates a session encoder with a fresh random seed.
    pub fn session_encoder(&self) -> Result<SessionEncoder> {
        let mut seed = [0; SEED_LENGTH];
        getrandom::fill(&mut seed).context("drawing the session key seed")?;
        Ok(SessionEncoder {
            codec: self.codec.clone(),
            seed,
        })
    }

    #[must_use]
    pub fn encoder_json(&self) -> EncoderJson<'_> {
        let payload_fields = self.payload_fields.iter().map(|field| ExportedField {
            name: &field.name,
            expression: &field.text,
            bootstrap_value: field.bootstrap_value.as_ref(),
        });
        EncoderJson {
            url: self.request.url.as_str(),
            iframe_url: self.iframe_url.as_str(),
            cf_chl: &self.request.cf_chl,
            options: &self.request.options,
            encoder: &self.encoder,
            key_transform: &self.key_transform,
            key_secret: self.codec.secret.iter().copied().map(char::from).collect(),
            initialize_key: &self.initialize_key,
            bootstrap: &self.bootstrap,
            alphabet: &self.codec.alphabet_text,
            modulus: self.codec.modulus.to_str_radix(16),
            payload_fields: payload_fields.collect(),
        }
    }
}

/// `encoder.json`: the encoding constants under stable keys, with payload expressions as source
/// text.
#[derive(Serialize)]
pub struct EncoderJson<'program> {
    pub url: &'program str,
    pub iframe_url: &'program str,
    pub cf_chl: &'program str,
    pub options: &'program Options,
    pub encoder: &'program str,
    pub key_transform: &'program str,
    pub key_secret: String,
    pub initialize_key: &'program str,
    pub bootstrap: &'program str,
    pub alphabet: &'program str,
    pub modulus: String,
    pub payload_fields: Vec<ExportedField<'program>>,
}

/// A payload template field in `encoder.json`, with its expression as source text.
#[derive(Serialize)]
pub struct ExportedField<'program> {
    pub name: &'program str,
    pub expression: &'program str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub bootstrap_value: Option<&'program JsValue>,
}

/// An extracted program and its parsed source. Parameter merging and iframe state are recovered
/// from the source on demand.
pub struct PreparedSession<'source> {
    script: Script<'source>,
    program: ExtractedProgram,
}

impl<'source> PreparedSession<'source> {
    /// Extracts the program from `source` fetched at `iframe_url`. Missing or ambiguous
    /// components are errors.
    pub fn try_new(source: &'source Source, iframe_url: &Url) -> Result<Self> {
        use base64::Engine;

        let script = source.script();
        let request = InitialRequest::from_script(script, iframe_url)?;
        let runner = vm::runner_name(script).with_context(|| {
            format!(
                "the script installs no program runner [{}]",
                vm::runner_shape_summary(script)
            )
        })?;
        let mut components = Components {
            script,
            options: &request.options,
            runner,
            encoders: BTreeSet::new(),
            programs: BTreeMap::new(),
            templates: Vec::new(),
            functions: HashMap::new(),
            pending_functions: Vec::new(),
            visited_functions: BTreeSet::new(),
            setter: Default::default(),
            setter_diagnostics: Default::default(),
        };
        components.collect(script.program);
        let encoder = candidates::exactly_one(components.encoders, "XHR body encoder")?;
        let (initial_program, initialize_key) =
            candidates::exactly_one(components.programs, "literal initial VM program")?;
        let template_shapes = components.setter_diagnostics.shape_text();
        let payload_fields =
            candidates::exactly_one(components.templates, "first payload template")
                .with_context(|| template_shapes)??;

        // The encoder assignment may be a standalone statement or part of a sequence or chain.
        // Search within IIFE statements without entering their nested functions.
        let mut root = EncoderRoot {
            script,
            encoder,
            found: None,
        };
        root.visit_program(script.program);
        let root = root
            .found
            .context("could not locate encoder's enclosing IIFE")??;

        let initial_program = STANDARD
            .decode(initial_program.trim())
            .context("decoding the initial VM program")?;
        // The program installs the key transform as `window[name] = factory(secret)`.
        let installed = installed::read(source, &initial_program, &root.key_transform)?;
        let secret = installed.built.get(&root.key_transform).with_context(|| {
            format!(
                "the initial VM program does not build the key transform {} [{}]",
                root.key_transform,
                installed.diagnostics.shape_text(),
            )
        })?;
        // The transform reads the secret with `charCodeAt`, one byte each.
        let bytes: Option<Vec<u8>> = secret
            .chars()
            .map(|character| u8::try_from(character).ok())
            .collect();
        let secret: [u8; KEY_LENGTH] = bytes
            .and_then(|bytes| bytes.try_into().ok())
            .with_context(|| format!("the key transform's secret is not {KEY_LENGTH} bytes"))?;
        let program = ExtractedProgram {
            request,
            iframe_url: iframe_url.clone(),
            encoder: script.name(encoder).to_owned(),
            key_transform: root.key_transform,
            initialize_key,
            installed,
            bootstrap: root.bootstrap,
            codec: Codec::try_new(&root.alphabet, root.modulus, secret, root.seed_marker)?,
            payload_fields,
        };
        Ok(Self { script, program })
    }

    #[must_use]
    pub fn program(&self) -> &ExtractedProgram {
        &self.program
    }

    #[must_use]
    pub fn into_program(self) -> ExtractedProgram {
        self.program
    }

    /// How this session merges the embedding page's `extraParams`.
    pub fn mapping(&self) -> Result<Mapping> {
        Mapping::from_script(self.script)
    }

    pub fn state(&self) -> Result<ScriptState> {
        ScriptState::from_script(self.script, &self.program.request.options)
    }
}

/// State contributed by the encoder's enclosing IIFE.
struct Root {
    key_transform: String,
    alphabet: String,
    modulus: BigUint,
    seed_marker: u8,
    bootstrap: String,
}

impl Root {
    fn read<'a>(
        script: Script<'a>,
        root: &FunctionBody<'a>,
        definition: &Expression<'a>,
    ) -> Result<Self> {
        Ok(Self {
            key_transform: key_transform(script, definition)?,
            alphabet: base64_alphabet(ast::string_literals(|literals| {
                literals.visit_function_body(root);
            }))?,
            modulus: rsa_modulus(script, root)?,
            seed_marker: seed_marker(script, root)?,
            bootstrap: bootstrap(script, root),
        })
    }
}

/// Finds the outermost immediately invoked function that defines the encoder. Calls `read`
/// while the borrowed syntax node is valid.
struct EncoderRoot<'a> {
    script: Script<'a>,
    encoder: Binding<'a>,
    found: Option<Result<Root>>,
}

impl<'a> Visit<'a> for EncoderRoot<'a> {
    fn visit_call_expression(&mut self, call: &CallExpression<'a>) {
        if self.found.is_some() {
            return;
        }
        if let Expression::FunctionExpression(function) = call.callee.without_parentheses()
            && let Some(body) = &function.body
            && let Some(definition) = body
                .statements
                .iter()
                .find_map(|statement| defines(self.script, statement, self.encoder))
        {
            self.found = Some(Root::read(self.script, body, definition));
            return;
        }
        walk::walk_call_expression(self, call);
    }
}

/// Finds the encoder callee created by the VM at runtime. It is the only callee in `definition`
/// that no binding of the script declares and that the script never assigns as a global; any
/// remaining deobfuscation helpers have bindings.
fn key_transform(script: Script<'_>, definition: &Expression<'_>) -> Result<String> {
    let mut calls = Calls {
        script,
        globals: BTreeSet::new(),
    };
    calls.visit_expression(definition);
    let unresolved = script.scoping.root_unresolved_references();
    let assigned = |name: &str| {
        unresolved.get(name).is_some_and(|references| {
            references
                .iter()
                .any(|&reference| script.scoping.get_reference(reference).is_write())
        })
    };
    let unbound = calls
        .globals
        .into_iter()
        .filter(|name| *name != "Number" && !assigned(name))
        .map(str::to_owned);
    candidates::exactly_one(unbound, "VM-defined key transform")
}

/// Finds the custom base64 alphabet in `candidates`: a string with 64 distinct ASCII characters and
/// optional trailing padding.
pub(crate) fn base64_alphabet(candidates: impl IntoIterator<Item = String>) -> Result<String> {
    let alphabets = candidates.into_iter().filter(|candidate| {
        if !candidate.is_ascii() || !ALPHABET_LENGTH.contains(&candidate.len()) {
            return false;
        }
        let distinct: BTreeSet<&u8> = candidate.as_bytes()[..64].iter().collect();
        distinct.len() == 64
    });
    let mut alphabet = candidates::exactly_one(alphabets, "custom base64 alphabet")?;
    alphabet.truncate(64);
    Ok(alphabet)
}

/// Finds the `BigInt("0x...")` modulus wide enough to encrypt the seed.
fn rsa_modulus(script: Script<'_>, root: &FunctionBody<'_>) -> Result<BigUint> {
    let moduli = expression::assignments(root)
        .filter_map(|assignment| ast::static_str(big_int(script, &assignment.right)?))
        .filter_map(|literal| BigUint::parse_bytes(literal.strip_prefix("0x")?.as_bytes(), 16))
        .filter(|modulus| modulus.bits().div_ceil(8) == SEED_LENGTH as u64);
    candidates::exactly_one(moduli, "RSA modulus")
}

/// Finds the byte the encoder writes over the first byte of its seed right after randomizing
/// it: `seed[0] = 3`, or `seed[0] = Number(two)` after `two = BigInt(2)` in older builds. A later
/// `seed[0] = 0` clears the byte after wrapping and is not the marker.
fn seed_marker(script: Script<'_>, root: &FunctionBody<'_>) -> Result<u8> {
    let markers = root.statements.windows(2).filter_map(|pair| {
        let Statement::ExpressionStatement(randomize) = &pair[0] else {
            return None;
        };
        let (_, [Argument::Identifier(seed)]) =
            ast::method_call(&randomize.expression, "getRandomValues")?
        else {
            return None;
        };
        let assignment = expression::assignment(&pair[1])?;
        let AssignmentTarget::ComputedMemberExpression(member) = &assignment.left else {
            return None;
        };
        let Expression::Identifier(target) = &member.object else {
            return None;
        };
        (script.binding(target) == script.binding(seed)
            && ast::index_literal(&member.expression) == Some(0))
        .then_some(&assignment.right)
    });
    let marker = candidates::exactly_one(markers, "seed marker write")?;
    let value = match ast::direct_call(marker) {
        Some((callee, [Argument::Identifier(variable)]))
            if callee.name == "Number" && script.symbol(callee).is_none() =>
        {
            let variable = script.binding(variable);
            let values = expression::assignments(root).filter_map(|assignment| {
                let AssignmentTarget::AssignmentTargetIdentifier(target) = &assignment.left else {
                    return None;
                };
                if script.binding(target) != variable {
                    return None;
                }
                ast::number(big_int(script, &assignment.right)?)
            });
            candidates::exactly_one(values, "seed marker value")?
        }
        _ => ast::number(marker).context("the seed marker is not a number")?,
    };
    ast::array_index(value)
        .and_then(|value| u8::try_from(value).ok())
        .context("the seed marker is not a byte")
}

/// The argument of a call to the global `BigInt`.
fn big_int<'b, 'a>(
    script: Script<'_>,
    expression: &'b Expression<'a>,
) -> Option<&'b Expression<'a>> {
    let (name, [argument]) = ast::direct_call(expression)? else {
        return None;
    };
    let global = name.name == "BigInt" && script.symbol(name).is_none();
    argument.as_expression().filter(|_| global)
}

/// Returns source for the IIFE without browser activity. Keeps VM tables, declarations, key
/// generation, and the encoder. Removes startup calls, timers, UI code, and event collection.
fn bootstrap(script: Script<'_>, root: &FunctionBody<'_>) -> String {
    let inert: Vec<&str> = root
        .statements
        .iter()
        .filter(|statement| is_inert(statement))
        .map(|statement| script.text(statement))
        .collect();
    inert.join("\n")
}

/// Whether a top-level statement can run without starting browser work.
fn is_inert(statement: &Statement<'_>) -> bool {
    match statement {
        // A conditional that only installs functions does not run their bodies.
        Statement::IfStatement(conditional) => match &conditional.consequent {
            Statement::BlockStatement(block) => block.body.iter().all(|statement| {
                expression::assignment(statement).is_some_and(|assigned| {
                    matches!(assigned.right, Expression::FunctionExpression(_))
                })
            }),
            _ => false,
        },
        // A property assignment from a call publishes browser work that must be skipped.
        // Indexed writes such as `seed[0] = Number(two)` update encoder state and are allowed.
        Statement::ExpressionStatement(statement) => {
            !matches!(&statement.expression, Expression::AssignmentExpression(assignment)
                if matches!(
                    assignment.left,
                    AssignmentTarget::StaticMemberExpression(_)
                        | AssignmentTarget::PrivateFieldExpression(_)
                ) && matches!(assignment.right, Expression::CallExpression(_)))
        }
        _ => true,
    }
}

/// Reads the fields of a payload `template`, parsing each from its source in `script`.
fn payload_fields(
    script: Script<'_>,
    template: &ObjectExpression<'_>,
    options: &Options,
) -> Result<Vec<Field>> {
    let fields = ast::key_values(template).filter_map(|property| {
        Some(Field::parse(
            ast::static_key_str(&property.key, property.computed)?.to_owned(),
            script.text(&property.value).to_owned(),
            expression::static_value(script, &property.value, options),
        ))
    });
    fields.collect()
}

/// Finds the function assigned to `encoder` within a statement.
fn defines<'a>(
    script: Script<'a>,
    statement: &Statement<'a>,
    encoder: Binding<'a>,
) -> Option<&'a Expression<'a>> {
    let mut definition = Definition {
        script,
        encoder,
        found: None,
    };
    definition.visit_statement(statement);
    definition.found
}

struct Definition<'a> {
    script: Script<'a>,
    encoder: Binding<'a>,
    found: Option<&'a Expression<'a>>,
}

impl<'a> Visit<'a> for Definition<'a> {
    // A declared function's own body belongs to it, not to the IIFE around it.
    fn visit_function(&mut self, _: &Function<'a>, _: ScopeFlags) {}
    fn visit_arrow_function_expression(&mut self, _: &ArrowFunctionExpression<'a>) {}

    fn visit_assignment_expression(&mut self, assignment: &AssignmentExpression<'a>) {
        if let AssignmentTarget::AssignmentTargetIdentifier(target) = &assignment.left
            && self.script.binding(target) == self.encoder
            && let Some(function) = yielded_function(
                &self
                    .script
                    .lend(assignment, AstKind::as_assignment_expression)
                    .right,
            )
        {
            self.found = Some(function);
        }
        walk::walk_assignment_expression(self, assignment);
    }

    fn visit_variable_declarator(&mut self, declarator: &VariableDeclarator<'a>) {
        if let BindingPattern::BindingIdentifier(target) = &declarator.id
            && Binding::Symbol(target.symbol_id()) == self.encoder
            && let Some(init) = &self
                .script
                .lend(declarator, AstKind::as_variable_declarator)
                .init
            && let Some(function) = yielded_function(init)
        {
            self.found = Some(function);
        }
        walk::walk_variable_declarator(self, declarator);
    }
}

/// Finds the function produced by `value`, including through sequence expressions. Some sessions
/// reset the seed just before returning the encoder function.
fn yielded_function<'b, 'a>(value: &'b Expression<'a>) -> Option<&'b Expression<'a>> {
    let mut value = value.without_parentheses();
    while let Expression::SequenceExpression(sequence) = value {
        value = sequence.expressions.last()?.without_parentheses();
    }
    matches!(
        value,
        Expression::FunctionExpression(_) | Expression::ArrowFunctionExpression(_)
    )
    .then_some(value)
}

/// The globals called directly, as `name(...)`.
struct Calls<'a> {
    script: Script<'a>,
    globals: BTreeSet<&'a str>,
}

impl<'a> Visit<'a> for Calls<'a> {
    fn visit_call_expression(&mut self, call: &CallExpression<'a>) {
        if let Expression::Identifier(name) = &call.callee
            && self.script.symbol(name).is_none()
        {
            self.globals.insert(name.name.as_str());
        }
        walk::walk_call_expression(self, call);
    }
}

/// Collects components for [`PreparedSession::try_new`].
struct Components<'session, 'a> {
    script: Script<'a>,
    options: &'session Options,
    /// The name the program runner is installed under.
    runner: String,
    /// Functions whose result is handed straight to `send`.
    encoders: BTreeSet<Binding<'a>>,
    /// Literal programs passed to the runner, each with the source of its first call.
    /// Orchestrators may repeat a program for different startup paths.
    programs: BTreeMap<String, String>,
    templates: Vec<Result<Vec<Field>>>,
    functions: HashMap<SymbolId, setter::Callable<'a>>,
    pending_functions: Vec<SymbolId>,
    visited_functions: BTreeSet<SymbolId>,
    setter: setter::SetterTemplates<'a>,
    setter_diagnostics: setter::SetterDiagnostics,
}

impl<'a> Components<'_, 'a> {
    fn collect(&mut self, program: &'a Program<'a>) {
        for node in self.script.nodes.iter() {
            if let AstKind::Function(function) = node.kind()
                && function.r#type == FunctionType::FunctionDeclaration
                && let Some(id) = &function.id
            {
                let symbol = id.symbol_id();
                let ptr = self.script.lend(function, AstKind::as_function);
                self.functions.insert(symbol, setter::Callable::Function(ptr));
            }
        }
        self.visit_program(program);
        while let Some(symbol) = self.pending_functions.pop() {
            if let Some(&function) = self.functions.get(&symbol)
                && let Some(body) = function.body()
            {
                self.visit_function_body(body);
            }
        }
        let literal = self.templates.len();
        let (setter_templates, mut diagnostics) =
            std::mem::take(&mut self.setter).finish(&self.encoders);
        diagnostics.literal = literal;
        diagnostics.candidates = literal + setter_templates.len();
        self.templates.extend(setter_templates);
        self.setter_diagnostics = diagnostics;
    }
}

impl<'a> Visit<'a> for Components<'_, 'a> {
    fn visit_function(&mut self, function: &Function<'a>, flags: ScopeFlags) {
        if function.r#type == FunctionType::FunctionDeclaration
            && let Some(id) = &function.id
        {
            let symbol = id.symbol_id();
            let ptr = self.script.lend(function, AstKind::as_function);
            self.functions.insert(symbol, setter::Callable::Function(ptr));
            return;
        }
        walk::walk_function(self, function, flags);
    }

    fn visit_identifier_reference(&mut self, ident: &IdentifierReference<'a>) {
        if let Some(symbol) = self.script.symbol(ident)
            && self.visited_functions.insert(symbol)
        {
            self.pending_functions.push(symbol);
        }
    }

    fn visit_block_statement(&mut self, block: &BlockStatement<'a>) {
        let options = self.options;
        let statements = &self.script.lend(block, AstKind::as_block_statement).body;
        source::visit_reachable_statements(self, statements, options);
    }

    fn visit_function_body(&mut self, body: &FunctionBody<'a>) {
        let options = self.options;
        let statements = &self.script.lend(body, AstKind::as_function_body).statements;
        source::visit_reachable_statements(self, statements, options);
    }

    fn visit_call_expression(&mut self, call: &CallExpression<'a>) {
        self.setter
            .record_call(self.script, &self.functions, call, self.options);
        if vm::calls_runner(call, &self.runner)
            && let Some(program) = call
                .arguments
                .first()
                .and_then(|argument| ast::static_str(argument.as_expression()?))
        {
            let text = self.script.text(call).to_owned();
            self.programs.entry(program.to_owned()).or_insert(text);
        }
        if let Some(member) = call.callee.without_parentheses().as_member_expression()
            && ast::member_str(member) == Some("send")
            && let Some(argument) = call.arguments.first().and_then(Argument::as_expression)
        {
            if let Some((encoder, arguments)) = ast::direct_call(argument) {
                self.encoders.insert(self.script.binding(encoder));
                if let Some(value) = arguments.first().and_then(Argument::as_expression) {
                    self.setter.consume(self.script, value);
                }
            }
            self.setter.consume_encoded(self.script, argument);
        }
        walk::walk_call_expression(self, call);
    }

    fn visit_variable_declarator(&mut self, declaration: &VariableDeclarator<'a>) {
        if let BindingPattern::BindingIdentifier(name) = &declaration.id
            && let Some(init) = &declaration.init
        {
            let callable = match init.without_parentheses() {
                Expression::FunctionExpression(function) => Some(setter::Callable::Function(
                    self.script.lend(function.as_ref(), AstKind::as_function),
                )),
                Expression::ArrowFunctionExpression(function) => Some(setter::Callable::Arrow(
                    self.script
                        .lend(function.as_ref(), AstKind::as_arrow_function_expression),
                )),
                _ => None,
            };
            if let Some(callable) = callable {
                self.functions.insert(name.symbol_id(), callable);
            }
        }
        self.setter
            .record_variable(self.script, &self.functions, declaration);
        walk::walk_variable_declarator(self, declaration);
    }

    fn visit_assignment_expression(&mut self, assignment: &AssignmentExpression<'a>) {
        self.setter
            .record_assignment(self.script, &self.functions, assignment);
        walk::walk_assignment_expression(self, assignment);
    }

    fn visit_if_statement(&mut self, conditional: &IfStatement<'a>) {
        let options = self.options;
        source::visit_taken_branches(self, conditional, options);
    }

    fn visit_object_expression(&mut self, object: &ObjectExpression<'a>) {
        if source::is_payload_template(object, self.options) {
            self.templates
                .push(payload_fields(self.script, object, self.options));
        }
        walk::walk_object_expression(self, object);
    }
}

/// One encrypted envelope in its equivalent legacy base64 and raw binary representations.
pub struct EncodedBody {
    text: String,
    raw: Vec<u8>,
}

impl EncodedBody {
    /// The legacy base64 request body.
    #[must_use]
    pub fn text(&self) -> &str {
        &self.text
    }

    /// Base64 text bytes for a text request, or the exact envelope bytes for a binary request.
    #[must_use]
    pub fn bytes(&self, binary: bool) -> &[u8] {
        if binary {
            &self.raw
        } else {
            self.text.as_bytes()
        }
    }

    /// Creates an `EncodedBody` from explicit text and raw parts for testing.
    #[cfg(test)]
    pub(crate) fn from_parts(text: String, raw: Vec<u8>) -> Self {
        Self { text, raw }
    }
}

/// Encoder state shared by all session POSTs. The browser generates one seed; each payload's
/// padding length selects a symmetric key from that seed.
pub struct SessionEncoder {
    codec: Codec,
    seed: [u8; SEED_LENGTH],
}

impl SessionEncoder {
    #[must_use]
    pub fn encode(&self, payload: &Payload) -> EncodedBody {
        let (text, raw) = self.codec.formats(payload, self.seed);
        EncodedBody { text, raw }
    }
}

#[cfg(test)]
mod tests {
    use base64::Engine;

    use super::*;
    use crate::challenge::codec::{Envelope, WireFormat, engine};
    use crate::js::ast::ParsedScript;

    const ALPHABET: &str = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

    fn session_encoder() -> SessionEncoder {
        let modulus = BigUint::from(1u8) << (SEED_LENGTH * 8 - 1);
        let codec = Codec::try_new(ALPHABET, modulus, [7; KEY_LENGTH], 2).unwrap();
        SessionEncoder {
            codec,
            seed: [11; SEED_LENGTH],
        }
    }

    #[test]
    fn encoded_body_exposes_one_envelope_as_legacy_text_and_raw_bytes() {
        let encoder = session_encoder();
        let payload = Payload::from_iter([("answer".to_owned(), JsValue::from("native"))]);
        let body = encoder.encode(&payload);
        let legacy = encoder.codec.encode(&payload, encoder.seed);
        assert_eq!(body.text(), legacy);
        assert_eq!(body.bytes(false), legacy.as_bytes());

        let raw = body.bytes(true);
        let engine = engine(ALPHABET).unwrap();
        assert_ne!(raw, legacy.as_bytes());
        assert_eq!(engine.encode(raw), legacy);
        let (text_decoded, text_format) =
            Envelope::decode_wire(body.bytes(false), &engine).unwrap();
        let (raw_decoded, raw_format) = Envelope::decode_wire(raw, &engine).unwrap();
        assert!(matches!(text_format, WireFormat::Base64));
        assert!(matches!(raw_format, WireFormat::Raw));
        assert_eq!(
            text_decoded.encode_wire(text_format, &engine),
            body.bytes(false)
        );
        assert_eq!(raw_decoded.encode_wire(raw_format, &engine), raw);
        assert_eq!(
            text_decoded.encode_wire(WireFormat::Raw, &engine),
            raw_decoded.encode_wire(WireFormat::Raw, &engine)
        );

        let mut seed = encoder.seed;
        seed[0] = encoder.codec.seed_marker;
        assert_eq!(raw_decoded.wrapped_seed, text_decoded.wrapped_seed);
        assert_eq!(
            raw_decoded.wrapped_seed,
            crate::challenge::codec::wrap_seed(&seed, &encoder.codec.modulus)
        );
        assert_eq!(
            raw_decoded.payload(&seed, &encoder.codec.secret).unwrap(),
            serde_json::json!({"answer": "native"})
        );
    }

    /// Whether the first statement of `source` defines the global `P3`.
    fn defines_p3(source: &str) -> bool {
        let parsed = ParsedScript::parse("t.js", source).unwrap();
        let script = parsed.script();
        defines(script, &script.program.body[0], Binding::Global("P3")).is_some()
    }

    #[test]
    fn finds_the_encoder_however_its_assignment_is_spelled() {
        for source in [
            "P3 = function(Z) { return Z; };",
            // A live session combined these expressions into a sequence.
            "Zv = (Ge[0] = 0, P3 = function(Z) { return Z; });",
            "Zv = P3 = function(Z) { return Z; };",
            "P3 = (Ge[0] = 0, function(Z) { return Z; });",
            "P3 = (Ge[0] = 0, (Ge[1] = 1, (Z => Z)));",
        ] {
            assert!(defines_p3(source), "missed the encoder in: {source}");
        }
        assert!(
            !defines_p3("function f() { P3 = function() {}; }"),
            "a declared function's own body is not the IIFE's, so an assignment inside one must \
             not claim the enclosing statement"
        );
        assert!(!defines_p3("P3 = 1;"));
        assert!(!defines_p3("P3 = (function() {}, 1);"));
    }

    #[test]
    fn reads_the_seed_marker_in_both_spellings() {
        let marker = |write: &str| {
            let source = format!(
                "function root() {{ two = BigInt(2); s = new Uint8Array(128); \
                 crypto.getRandomValues(s); s[0] = {write}; w = f(s); s[0] = 0; }}"
            );
            let parsed = ParsedScript::parse("t.js", &source).unwrap();
            let script = parsed.script();
            let Statement::FunctionDeclaration(root) = &script.program.body[0] else {
                unreachable!("the source is one function declaration");
            };
            seed_marker(script, root.body.as_ref().unwrap()).ok()
        };
        assert_eq!(marker("3"), Some(3));
        assert_eq!(marker("Number(two)"), Some(2));
        assert_eq!(marker("256"), None);
    }

    #[test]
    fn components_skips_unreachable_function_declarations_while_visiting_hoisted_ones() {
        let source = r#"(function() {
            reachable();
            function reachable() {
                run("reachable-program");
            }
            if (window._cf_chl_opt.pi) {
                return;
            }
            unreachable();
            function unreachable() {
                run("unreachable-program");
            }
        })();"#;
        let parsed = ParsedScript::parse("t.js", source).unwrap();
        let script = parsed.script();
        let options = Options::from_iter([("pi".to_owned(), JsValue::Bool(true))]);
        let mut components = Components {
            script,
            options: &options,
            runner: "run".to_owned(),
            encoders: BTreeSet::new(),
            programs: BTreeMap::new(),
            templates: Vec::new(),
            functions: HashMap::new(),
            pending_functions: Vec::new(),
            visited_functions: BTreeSet::new(),
            setter: Default::default(),
            setter_diagnostics: Default::default(),
        };
        components.collect(script.program);
        assert!(components.programs.contains_key("reachable-program"));
        assert!(!components.programs.contains_key("unreachable-program"));
    }

    fn qualified_setter_builder(label: &str, object: &str) -> String {
        let put = format!("put_{label}");
        let send = format!("send_{label}");
        let schedule = format!("schedule_{label}");
        let build = format!("build_{label}");
        let mut writes = String::new();
        for index in 1..=22 {
            let value = match index {
                1 => "opts.challenge_type",
                2 => "opts.version",
                10 => "opts.timestamp",
                17 => "''",
                18 => "factory[2]()",
                19 => "undefined",
                22 => "(opts.nested || {}).language",
                _ => "0",
            };
            if index % 2 == 0 {
                writes.push_str(&format!("factory[6]({object}, 'k{index:02}', {value});"));
            } else {
                writes.push_str(&format!("{put}({object}, 'k{index:02}', {value});"));
            }
        }
        format!(
            "function {put}(o, k, v) {{ return factory[6](o, k, v); }} \
             function encode(value) {{ return value; }} \
             function {send}(url, payload) {{ \
               {put}(payload, 'k23', Date.now() - opts.started); \
               {put}(payload, 'k24', opts.opaque); \
               xhr.send(encode(payload)); }} \
             function {schedule}(url, payload) {{ {send}(url, payload); }} \
             function {build}() {{ const {object} = factory[1](); {writes} {schedule}(url, {object}); }} \
             {build}();"
        )
    }

    fn setter_fixture() -> String {
        qualified_setter_builder("first", "p")
    }

    fn setter_components(source: &str) -> Vec<Result<Vec<Field>>> {
        let parsed = ParsedScript::parse("t.js", source).unwrap();
        let options = Options::from_iter([(
            "challenge_type".to_owned(),
            JsValue::String("interactive".into()),
        )]);
        let mut components = Components {
            script: parsed.script(),
            options: &options,
            runner: "run".into(),
            encoders: BTreeSet::new(),
            programs: BTreeMap::new(),
            templates: Vec::new(),
            functions: HashMap::new(),
            pending_functions: Vec::new(),
            visited_functions: BTreeSet::new(),
            setter: Default::default(),
            setter_diagnostics: Default::default(),
        };
        components.collect(parsed.script().program);
        components.templates
    }

    #[test]
    fn recovers_ordered_fields_from_factory_and_setter_payload() {
        let mut templates = setter_components(&setter_fixture());
        assert_eq!(templates.len(), 1);
        let fields = templates.pop().unwrap().unwrap();
        let names: Vec<&str> = fields.iter().map(|field| field.name.as_str()).collect();
        let expected: Vec<String> = (1..=24).map(|index| format!("k{index:02}")).collect();
        assert_eq!(names, expected.iter().map(String::as_str).collect::<Vec<_>>());
    }

    #[test]
    fn recovers_payload_with_folded_factory_slot_expressions() {
        let source = setter_fixture()
            .replace("factory[1]", "factory[3 - 2]")
            .replace("factory[6]", "factory[2 * 3]");
        let mut templates = setter_components(&source);
        assert_eq!(templates.len(), 1);
        let fields = templates.pop().unwrap().unwrap();
        assert_eq!(fields.len(), 24);
    }

    #[test]
    fn recovers_payload_through_function_expression_helpers() {
        let source = setter_fixture()
            .replace(
                "function put_first(o, k, v) { return factory[6](o, k, v); }",
                "const put_first = function(o, k, v) { return factory[6](o, k, v); };",
            )
            .replace(
                "function encode(value)",
                "const make_object = function() { return factory[1](); }; \
                 function encode(value)",
            )
            .replace("const p = factory[1]();", "const p = make_object();");
        let mut templates = setter_components(&source);
        assert_eq!(templates.len(), 1);
        assert_eq!(templates.pop().unwrap().unwrap().len(), 24);
    }

    #[test]
    fn recovers_payload_with_member_owned_factory() {
        let source = setter_fixture().replace("factory[", "vm.factory[");
        let mut templates = setter_components(&source);
        assert_eq!(templates.len(), 1);
        assert_eq!(templates.pop().unwrap().unwrap().len(), 24);
    }

    #[test]
    fn preserves_identity_through_nontransparent_sender_wrapper() {
        let source = setter_fixture().replace(
            "function schedule_first(url, payload) { send_first(url, payload); }",
            "function schedule_first(url, payload) { \
             const marker = 0; send_first(url, payload); }",
        );
        let mut templates = setter_components(&source);
        assert_eq!(templates.len(), 1);
        assert_eq!(templates.pop().unwrap().unwrap().len(), 24);
    }

    #[test]
    fn preserves_identity_through_arrow_sender_wrapper() {
        let source = setter_fixture().replace(
            "function schedule_first(url, payload) { send_first(url, payload); }",
            "const schedule_first = (url, payload) => { send_first(url, payload); };",
        );
        let mut templates = setter_components(&source);
        assert_eq!(templates.len(), 1);
        assert_eq!(templates.pop().unwrap().unwrap().len(), 24);
    }

    #[test]
    fn preserves_identity_through_builtin_set_timeout_forwarding() {
        // The built-in setTimeout forwards its trailing arguments to the callback, so the payload
        // object reaches send_first without any schedule wrapper. The delay argument is skipped.
        let source = setter_fixture()
            .replace(
                "function schedule_first(url, payload) { send_first(url, payload); }",
                "",
            )
            .replace("schedule_first(url, p);", "setTimeout(send_first, 100, url, p);");
        let mut templates = setter_components(&source);
        assert_eq!(templates.len(), 1);
        assert_eq!(templates.pop().unwrap().unwrap().len(), 24);
    }

    #[test]
    fn preserves_identity_through_set_timeout_with_arrow_callback() {
        // An inline arrow callback also receives setTimeout's forwarded arguments.
        let source = setter_fixture()
            .replace(
                "function schedule_first(url, payload) { send_first(url, payload); }",
                "",
            )
            .replace(
                "schedule_first(url, p);",
                "setTimeout((url, payload) => { send_first(url, payload); }, 100, url, p);",
            );
        let mut templates = setter_components(&source);
        assert_eq!(templates.len(), 1);
        assert_eq!(templates.pop().unwrap().unwrap().len(), 24);
    }

    #[test]
    fn preserves_identity_when_timeout_callback_declares_unused_parameters() {
        let source = setter_fixture()
            .replace(
                "function send_first(url, payload)",
                "function send_first(url, payload, unused)",
            )
            .replace(
                "function schedule_first(url, payload) { send_first(url, payload); }",
                "",
            )
            .replace("schedule_first(url, p);", "setTimeout(send_first, 100, url, p);");
        let mut templates = setter_components(&source);
        assert_eq!(templates.len(), 1);
        assert_eq!(templates.pop().unwrap().unwrap().len(), 24);
    }

    #[test]
    fn recovers_payload_through_encoded_local_send() {
        let source = setter_fixture().replace(
            "xhr.send(encode(payload));",
            "const encoded = namespace._encode(payload); \
             const body = wrap(encoded, true); xhr.send(body);",
        );
        let mut templates = setter_components(&source);
        assert_eq!(templates.len(), 1);
        assert_eq!(templates.pop().unwrap().unwrap().len(), 24);
    }

    #[test]
    fn preserves_encoded_payload_candidates_across_overwrites() {
        let source = setter_fixture()
            .replace("factory[", "vm.factory[")
            .replace(
                "function send_first(url, payload)",
                "function send_first(url, payload, unused)",
            )
            .replace(
                "function schedule_first(url, payload) { send_first(url, payload); }",
                "",
            )
            .replace("schedule_first(url, p);", "setTimeout(send_first, 100, url, p);")
            .replace(
                "xhr.send(encode(payload));",
                "let encoded = namespace._encode(payload); \
                 encoded = namespace._encode(other); \
                 const body = wrap(encoded, true); xhr.send(body);",
            );
        let mut templates = setter_components(&source);
        assert_eq!(templates.len(), 1);
        assert_eq!(templates.pop().unwrap().unwrap().len(), 24);
    }

    #[test]
    fn does_not_guess_missing_callback_payload() {
        // A missing forwarded argument must not be guessed into an alias.
        let source = setter_fixture()
            .replace(
                "function schedule_first(url, payload) { send_first(url, payload); }",
                "",
            )
            .replace("schedule_first(url, p);", "setTimeout(send_first, 100, p);");
        assert!(setter_components(&source).is_empty());
    }

    #[test]
    fn preserves_identity_through_deep_sender_chain() {
        let mut chain = String::new();
        for index in 0..80 {
            let next = if index == 79 {
                "send_first".to_owned()
            } else {
                format!("forward_{}", index + 1)
            };
            chain.push_str(&format!(
                "function forward_{index}(url, payload) {{ {next}(url, payload); }}"
            ));
        }
        let source = setter_fixture()
            .replace(
                "function schedule_first(url, payload) { send_first(url, payload); }",
                &chain,
            )
            .replace("schedule_first(url, p);", "forward_0(url, p);");
        let mut templates = setter_components(&source);
        assert_eq!(templates.len(), 1);
        assert_eq!(templates.pop().unwrap().unwrap().len(), 24);
    }

    #[test]
    fn rejects_counter_and_dynamic_projection_objects() {
        let source = "function encode(value) { return value; } \
             const counters = factory[1](); \
             factory[6](counters, 'c1', 0); factory[6](counters, 'c2', 0); \
             factory[6](counters, 'c3', 0); factory[6](counters, 'c4', 0); \
             factory[6](counters, 'c5', 0); factory[6](counters, 'c6', 0); \
             factory[6](counters, 'c7', 0); factory[6](counters, 'c8', 0); \
             factory[6](counters, keys[i], 0); xhr.send(encode(counters));";
        assert!(setter_components(source).is_empty());
    }

    #[test]
    fn repeated_qualified_setter_payloads_remain_ambiguous() {
        let source = format!(
            "{}{}",
            qualified_setter_builder("first", "p"),
            qualified_setter_builder("second", "q")
        );
        let templates = setter_components(&source);
        assert!(candidates::exactly_one(templates, "first payload template").is_err());
    }

    // ── install_shapes error message tests ───────────────────────────────

    #[test]
    fn missing_key_error_contains_install_shapes_with_fixed_fields() {
        // Verify the error message format when the key transform is not found.
        // The error must contain install_shapes= with only fixed integer fields.
        let diag = crate::challenge::installed::InstallationDiagnostics {
            instructions_total: 200,
            initialization_instructions: 80,
            target_paths: 0,
            target_initialization: 0,
            target_window_writes: 0,
            target_direct_calls: 0,
            target_known_string_calls: 0,
            target_unresolved_values: 0,
            unresolved_keys: 12,
        };
        let shape = diag.shape_text();
        let error_msg = format!(
            "the initial VM program does not build the key transform {} [{}]",
            "someTransform", shape,
        );
        // Must contain the shape text.
        assert!(error_msg.contains("install_shapes="));
        assert!(error_msg.contains("instructions_total:200"));
        assert!(error_msg.contains("initialization_instructions:80"));
        assert!(error_msg.contains("target_paths:0"));
        assert!(error_msg.contains("unresolved_keys:12"));
        // Must NOT contain dynamic canary strings beyond the target name.
        assert!(!error_msg.contains("secret123"));
        assert!(!error_msg.contains("myTransform"));
    }

    #[test]
    fn install_shapes_does_not_leak_target_name_in_shape_text() {
        // The shape_text itself must not contain the target name.
        let diag = crate::challenge::installed::InstallationDiagnostics {
            instructions_total: 50,
            target_paths: 3,
            target_window_writes: 1,
            ..Default::default()
        };
        let shape = diag.shape_text();
        // The shape text is purely numeric fields — no dynamic canary strings.
        assert!(!shape.contains("mySecretTransform"));
        assert!(!shape.contains("secret123"));
        assert!(!shape.contains("target_name"));
        // Only digits, colons, commas, equals, and fixed field names.
        for ch in shape.chars() {
            assert!(
                ch.is_ascii_alphanumeric() || ch == ':' || ch == ',' || ch == '=' || ch == '_',
                "unexpected character in shape text: {ch}"
            );
        }
    }
}
