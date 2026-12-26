//! Extracts a session's encoding constants and payload template without relying on randomized
//! names. The encoding algorithms are implemented in `crate::challenge::codec`.

mod backward;
mod flow_order;

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::ops::RangeInclusive;

use anyhow::{Context, Result, ensure};
use base64::Engine;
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
use oxc::span::Span;
use serde::Serialize;
use sha2::{Digest, Sha256};
use url::Url;

use crate::challenge::codec::{Codec, KEY_LENGTH, SEED_LENGTH};
use crate::challenge::expression;
use crate::challenge::installed::{self, Installed};
use crate::challenge::merge::Mapping;
use crate::challenge::payload::Field;
use crate::challenge::source::{self, InitialRequest, inline_javascript};
use crate::challenge::state::ScriptState;
use crate::js::ast::{self, Binding, Script};
use crate::js::{JsValue, Options, Payload};
use crate::script::Source;
use crate::{candidates, vm};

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

/// A captured `initialize_key` call bound to exact source text, a call span, and program bytes.
#[derive(Clone, Debug)]
pub struct CapturedInitializeKey {
    /// Exact call text, without the statement's trailing semicolon.
    pub text: String,
    /// The unique matching call expression's byte span in the same parsed source.
    pub span: Span,
    /// SHA-256 of the initial VM program recovered from literal or function provenance.
    pub program_sha256: [u8; 32],
}

impl CapturedInitializeKey {
    /// Binds one unique matching call with literal or function-reference provenance for exactly
    /// `program`: a runner's first argument, or another exact call's final argument.
    pub fn bind(source: &Source, initialize_key: &str, program: &[u8]) -> Result<Self> {
        let script = source.script();
        let mut calls = InitializeCalls {
            script,
            text: initialize_key,
            runner: None,
            argument: InitializeArgument::Auto,
            found: Vec::new(),
        };
        calls.visit_program(script.program);
        ensure!(
            !calls.found.is_empty(),
            "captured_initialize_key_unbound: no call has the exact supplied text"
        );
        ensure!(
            calls.found.len() == 1,
            "captured_initialize_key_ambiguous: {} calls have the exact supplied text",
            calls.found.len()
        );
        let (span, decoded) = calls.found.pop().expect("one call was checked");
        let decoded = decoded.context(
            "captured_initialize_key_program_provenance: the final argument is neither a base64 literal nor a statically proven program function",
        )?;
        ensure!(
            decoded == program,
            "captured_initialize_key_program_mismatch: provenance bytes differ from the supplied program"
        );
        Ok(Self {
            text: initialize_key.to_owned(),
            span,
            program_sha256: Sha256::digest(program).into(),
        })
    }

    /// Finds runner calls whose first argument statically proves program bytes. Repeated calls
    /// for one program keep the first source-order call, matching static program extraction.
    pub fn discover(source: &Source, program: &[u8]) -> Result<Self> {
        let script = source.script();
        let runner = vm::runner_name(script).context(
            "captured_initialize_key_runner: no unique installed program runner",
        )?;
        let mut calls = InitializeCalls {
            script,
            text: "",
            runner: Some(&runner),
            argument: InitializeArgument::First,
            found: Vec::new(),
        };
        calls.visit_program(script.program);
        let mut programs = BTreeMap::new();
        for (span, decoded) in calls.found {
            let Some(decoded) = decoded else {
                continue;
            };
            programs.entry(decoded).or_insert(span);
        }
        ensure!(
            programs.len() <= 1,
            "captured_initialize_key_ambiguous: runner calls have distinct programs"
        );
        let (decoded, span) = programs.pop_first().context(
            "captured_initialize_key_unbound: no runner call has statically proven program provenance",
        )?;
        ensure!(
            decoded == program,
            "captured_initialize_key_program_mismatch: runner program differs from the supplied program"
        );
        let text = script.source[span.start as usize..span.end as usize].to_owned();
        Ok(Self {
            text,
            span,
            program_sha256: Sha256::digest(program).into(),
        })
    }

    #[must_use]
    pub fn text(&self) -> &str {
        &self.text
    }

    fn validate(&self, source: &Source, program: &[u8]) -> Result<String> {
        let bound = Self::bind(source, &self.text, program)?;
        ensure!(
            bound.span == self.span,
            "captured_initialize_key_span_mismatch: the binding names a different call"
        );
        ensure!(
            bound.program_sha256 == self.program_sha256,
            "captured_initialize_key_program_mismatch: the binding names different bytes"
        );
        Ok(self.text.clone())
    }
}

struct InitializeCalls<'text, 'ast> {
    script: Script<'ast>,
    text: &'text str,
    runner: Option<&'text str>,
    argument: InitializeArgument,
    found: Vec<(Span, Option<Vec<u8>>)>,
}

#[derive(Clone, Copy)]
enum InitializeArgument {
    First,
    Auto,
}

impl<'ast> Visit<'ast> for InitializeCalls<'_, 'ast> {
    fn visit_call_expression(&mut self, call: &CallExpression<'ast>) {
        let is_runner = match self.runner {
            Some(runner) => vm::calls_runner(call, runner),
            None if self.script.text(call) == self.text => vm::runner_name(self.script)
                .is_some_and(|runner| vm::calls_runner(call, &runner)),
            None => false,
        };
        let selected = self.runner.is_some_and(|_| is_runner)
            || self.runner.is_none() && self.script.text(call) == self.text;
        if selected {
            let argument = match self.argument {
                InitializeArgument::First => call.arguments.first(),
                InitializeArgument::Auto if is_runner => call.arguments.first(),
                InitializeArgument::Auto => call.arguments.last(),
            };
            let decoded = argument
                .and_then(Argument::as_expression)
                .and_then(|argument| program_provenance(self.script, argument));
            self.found.push((call.span, decoded));
        }
        walk::walk_call_expression(self, call);
    }
}

/// Decodes a literal or resolves a function reference whose invocation returns exactly those
/// bytes. Only an immutable, single-return invocation helper may forward the reference.
fn program_provenance(script: Script<'_>, argument: &Expression<'_>) -> Option<Vec<u8>> {
    let argument = argument.without_parentheses();
    if let Some(literal) = ast::static_str(argument) {
        return STANDARD.decode(literal.trim()).ok();
    }
    let function = match argument {
        Expression::Identifier(reference) => declared_function(script, reference)?,
        Expression::CallExpression(call) => {
            let callee = ast::direct_callee(call)?;
            let [Argument::Identifier(argument)] = call.arguments.as_slice() else {
                return None;
            };
            let helper = declared_function(script, callee)?;
            invocation_helper(script, helper)?;
            declared_function(script, argument)?
        }
        _ => return None,
    };
    returned_program(function)
}

/// Resolves an immutable binding to a declared function or a function-expression initializer.
fn declared_function<'a>(
    script: Script<'a>,
    reference: &IdentifierReference<'a>,
) -> Option<&'a Function<'a>> {
    let symbol = script.symbol(reference)?;
    let declaration = script.scoping.symbol_declaration(symbol);
    match script.nodes.kind(declaration) {
        AstKind::Function(function)
            if function.is_declaration() && !script.scoping.symbol_is_mutated(symbol) =>
        {
            Some(function)
        }
        AstKind::VariableDeclarator(_) => match vm::immutable_value(script, symbol)? {
            Expression::FunctionExpression(function) => Some(function),
            _ => None,
        },
        _ => None,
    }
}

/// Proves `function(value) { return value(); }` and returns its parameter binding.
fn invocation_helper(script: Script<'_>, function: &Function<'_>) -> Option<SymbolId> {
    if function.r#async
        || function.generator
        || function.params.rest.is_some()
        || function.params.items.len() != 1
    {
        return None;
    }
    let parameter = &function.params.items[0];
    if parameter.initializer.is_some() {
        return None;
    }
    let BindingPattern::BindingIdentifier(parameter) = &parameter.pattern else {
        return None;
    };
    let body = function.body.as_ref()?;
    if !body.directives.is_empty() || body.statements.len() != 1 {
        return None;
    }
    let Statement::ReturnStatement(returned) = &body.statements[0] else {
        return None;
    };
    let Expression::CallExpression(call) = returned.argument.as_ref()?.without_parentheses() else {
        return None;
    };
    if !call.arguments.is_empty()
        || !matches!(call.callee.without_parentheses(), Expression::Identifier(reference)
            if script.symbol(reference) == Some(parameter.symbol_id()))
    {
        return None;
    }
    Some(parameter.symbol_id())
}

/// Reads a function whose entire body is one return of a static base64 string.
fn returned_program(function: &Function<'_>) -> Option<Vec<u8>> {
    if function.r#async
        || function.generator
        || !function.params.items.is_empty()
        || function.params.rest.is_some()
    {
        return None;
    }
    let body = function.body.as_ref()?;
    if !body.directives.is_empty() || body.statements.len() != 1 {
        return None;
    }
    let Statement::ReturnStatement(returned) = &body.statements[0] else {
        return None;
    };
    let literal = ast::static_str(returned.argument.as_ref()?.without_parentheses())?;
    STANDARD.decode(literal.trim()).ok()
}

/// Why one captured entry cannot yet be promoted to a full first-payload session.
pub const CAPTURED_VALIDATION_REASON: &str = "full Listing, installed-key proof, and payload evaluation require a complete prefix or explicit per-step snapshots; one captured entry is validation-only";

/// Evidence and remaining limits for a complete independent-snapshot prefix.
pub const CAPTURED_PREFIX_VALIDATION_REASON: &str = "concrete Listing assembled from independent per-step captures with continuous=false; installed-key proof and payload evaluation remain unproven";

/// Native evidence validated at one captured entry, explicitly bounded before installation.
#[derive(Clone, Debug)]
pub struct CapturedValidation {
    entry: vm::CapturedEntry,
    decoder: vm::Position,
    instruction: vm::Instruction,
    listing: Option<vm::Listing>,
    reason: &'static str,
}

impl CapturedValidation {
    #[must_use]
    pub fn entry(&self) -> vm::CapturedEntry {
        self.entry
    }

    /// The post-decode position and key at which the native handler starts.
    #[must_use]
    pub fn decoder(&self) -> vm::Position {
        self.decoder
    }

    #[must_use]
    pub fn instruction(&self) -> &vm::Instruction {
        &self.instruction
    }

    #[must_use]
    pub fn full_listing_ready(&self) -> bool {
        self.listing.as_ref().is_some_and(|listing| {
            listing.failures.is_empty()
                && !listing.instructions.is_empty()
                && listing.functions.first() == Some(&self.entry.position)
                && listing
                    .instructions
                    .values()
                    .all(|instruction| instruction.paths.len() == 1)
        })
    }

    #[must_use]
    pub const fn payload_ready(&self) -> bool {
        false
    }

    /// Independent snapshots do not establish continuous execution between captured positions.
    #[must_use]
    pub const fn continuous(&self) -> bool {
        false
    }

    /// The concrete selected-path Listing, present only after complete-prefix validation.
    #[must_use]
    pub fn listing(&self) -> Option<&vm::Listing> {
        self.listing.as_ref()
    }

    #[must_use]
    pub fn reason(&self) -> &'static str {
        self.reason
    }
}

impl<'source> PreparedSession<'source> {
    /// Validates one source/program-bound captured entry and returns its native instruction.
    ///
    /// This deliberately does not construct a [`PreparedSession`]: one atomic snapshot has no
    /// evidence for a full listing, installed-key proof, or first-payload evaluation. No static
    /// machine recovery or static-entry fallback is attempted.
    pub fn validate_captured(
        source: &'source Source,
        captured: &'source vm::CapturedDefinition<'source>,
        program: &[u8],
    ) -> Result<CapturedValidation> {
        let entry = captured.entry();
        let machine = source.machine_from_captured(captured, program)?;
        let decoder = machine.decoder_position(program, entry.position.pc, entry.position.key)?;
        let instruction = machine.instruction(program, entry.position.pc, entry.position.key)?;
        Ok(CapturedValidation {
            entry,
            decoder,
            instruction,
            listing: None,
            reason: CAPTURED_VALIDATION_REASON,
        })
    }

    /// Validates every atomic step and returns the concrete selected-path Listing.
    ///
    /// This proves Listing readiness only. Installation and first-payload evaluation remain later
    /// gates, and the independent snapshots are not described as continuous replay.
    pub fn validate_captured_prefix(
        source: &'source Source,
        prefix: &'source vm::CapturedPrefix<'source>,
        program: &[u8],
    ) -> Result<CapturedValidation> {
        let listing = source.disassemble_captured_prefix(program, prefix)?;
        let first = prefix
            .steps()
            .first()
            .context("captured_prefix_empty: at least one captured step is required")?;
        let entry = first.entry();
        let machine = source.machine_from_captured(first, program)?;
        let decoder = machine.decoder_position(program, entry.position.pc, entry.position.key)?;
        let instruction = listing
            .instructions
            .get(&entry.position.pc)
            .cloned()
            .context("captured_prefix_entry_mismatch: first instruction is missing")?;
        Ok(CapturedValidation {
            entry,
            decoder,
            instruction,
            listing: Some(listing),
            reason: CAPTURED_PREFIX_VALIDATION_REASON,
        })
    }

    /// Extracts the program from `source` fetched at `iframe_url`. Missing or ambiguous
    /// components are errors.
    pub fn try_new(source: &'source Source, iframe_url: &Url) -> Result<Self> {
        Self::try_new_internal(source, iframe_url, Installation::Static(None))
    }

    /// Extracts the program using an atomic captured initialization root. Capture validation or
    /// installation failures are returned directly; this never retries the static entry.
    pub fn try_new_with_entry(
        source: &'source Source,
        iframe_url: &Url,
        entry: vm::CapturedEntry,
    ) -> Result<Self> {
        Self::try_new_internal(source, iframe_url, Installation::Static(Some(entry)))
    }

    /// Extracts a session using only a complete captured prefix and an explicit initial call.
    pub fn try_new_with_prefix(
        source: &'source Source,
        iframe_url: &Url,
        initial_program: &[u8],
        initialize_key: &CapturedInitializeKey,
        prefix: &'source vm::CapturedPrefix<'source>,
    ) -> Result<Self> {
        let _ = (source, iframe_url, initial_program, initialize_key, prefix);
        anyhow::bail!("captured_request_bootstrap_missing")
    }

    /// Extracts a captured session only with the real bootstrap HTML that supplied its request.
    /// Source-only captures deliberately cannot invent token, ray, path, or options.
    pub fn try_new_with_prefix_and_bootstrap(
        source: &'source Source,
        iframe_url: &Url,
        initial_program: &[u8],
        initialize_key: &CapturedInitializeKey,
        prefix: &'source vm::CapturedPrefix<'source>,
        bootstrap_html: &str,
    ) -> Result<Self> {
        initialize_key.validate(source, initial_program)?;
        let javascript = inline_javascript(bootstrap_html)
            .map_err(|error| anyhow::anyhow!("captured_request_bootstrap_invalid: {error}"))?;
        let bootstrap = Source::try_new(&javascript)
            .map_err(|error| anyhow::anyhow!("captured_request_bootstrap_invalid: {error}"))?;
        let request = InitialRequest::from_script(bootstrap.script(), iframe_url)
            .map_err(|error| anyhow::anyhow!("captured_request_bootstrap_invalid: {error}"))?;
        let source_ray = captured_ray(source)?;
        validate_captured_request(&request, iframe_url)?;
        ensure!(
            request.ray().expect("validated request ray") == source_ray,
            "captured_request_bootstrap_ray_mismatch"
        );
        Self::try_new_internal(
            source,
            iframe_url,
            Installation::Captured {
                program: initial_program,
                initialize_key,
                prefix,
                request,
            },
        )
    }

    fn try_new_internal(
        source: &'source Source,
        iframe_url: &Url,
        installation: Installation<'_, 'source>,
    ) -> Result<Self> {
        let script = source.script();
        let request = match &installation {
            Installation::Static(_) => InitialRequest::from_script(script, iframe_url)?,
            Installation::Captured { request, .. } => request.clone(),
        };
        let runner = match &installation {
            Installation::Static(_) => Some(vm::runner_name(script).with_context(|| {
                format!(
                    "the script installs no program runner [{}]",
                    vm::runner_shape_summary(script)
                )
            })?),
            Installation::Captured { .. } => None,
        };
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
        };
        components.collect(script.program);
        let mut backward = backward::BackwardTemplates::new(script, &request.options);
        let (backward_templates, backward_diag) = backward.finish();
        components.templates.extend(backward_templates);
        let encoder = candidates::exactly_one(components.encoders, "XHR body encoder")?;
        let discovered = match &installation {
            Installation::Static(_) => Some(candidates::exactly_one(
                components.programs,
                "literal initial VM program",
            )?),
            Installation::Captured { .. } => None,
        };
        let payload_fields =
            candidates::exactly_one(components.templates, "first payload template")
                .with_context(|| backward_diag.shape_summary())?
                .with_context(|| backward_diag.shape_summary())?;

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

        let captured = matches!(installation, Installation::Captured { .. });
        let (initialize_key, installed) = match installation {
            Installation::Static(entry) => {
                let (initial_program, initialize_key) =
                    discovered.expect("static extraction discovered a program");
                let initial_program = STANDARD
                    .decode(initial_program.trim())
                    .context("decoding the initial VM program")?;
                // The program installs the key transform as `window[name] = factory(secret)`.
                let installed = match entry {
                    Some(entry) => installed::read_from_entry(
                        source,
                        &initial_program,
                        &root.key_transform,
                        entry,
                    )?,
                    None => installed::read(source, &initial_program, &root.key_transform)?,
                };
                (initialize_key, installed)
            }
            Installation::Captured {
                program,
                initialize_key,
                prefix,
                request: _,
            } => {
                let initialize_key = initialize_key.validate(source, program)?;
                let listing = source.disassemble_captured_prefix(program, prefix)?;
                let installed =
                    installed::read_captured_listing(&listing, &root.key_transform, program)?;
                (initialize_key, installed)
            }
        };
        ensure!(
            !captured || installed.built.contains_key(&root.key_transform),
            "captured_installed_key_missing: the captured Listing has no probe-built target transform"
        );
        ensure!(
            !captured || installed.built.len() == 1,
            "captured_installed_key_ambiguous: the captured Listing has {} proven transforms",
            installed.built.len()
        );
        let built = installed.built.get(&root.key_transform).with_context(|| {
            format!(
                "the initial VM program does not build the key transform {} [{}]",
                root.key_transform,
                installed.diagnostics.shape_text(),
            )
        })?;
        // The transform's secret was proven by execution probes; use the raw bytes directly.
        let secret: [u8; KEY_LENGTH] = built.secret;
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

fn captured_ray(source: &Source) -> Result<String> {
    let literals = ast::string_literals(|literals| literals.visit_program(source.script().program));
    let rays = ray_literals(literals.iter().map(String::as_str));
    match rays.len() {
        0 => anyhow::bail!("captured_request_ray_unavailable"),
        1 => Ok(rays.into_iter().next().expect("one ray was checked")),
        _ => anyhow::bail!("captured_request_ray_ambiguous"),
    }
}

fn ray_literals<'a>(literals: impl IntoIterator<Item = &'a str>) -> BTreeSet<String> {
    let mut rays = BTreeSet::new();
    for literal in literals {
        for (start, _) in literal.match_indices("/fo/") {
            let suffix = &literal[start + 4..];
            let mut segments = suffix.split('/');
            let Some(mut ray) = segments.next().filter(|ray| !ray.is_empty()) else {
                continue;
            };
            match (segments.next(), segments.next(), segments.next()) {
                (Some(""), None, None) => {}
                (Some(token), None, None) if !token.is_empty() => {
                    ray = token;
                }
                (Some(token), Some(""), None) if !token.is_empty() => {
                    ray = token;
                }
                (Some(_), Some(token), None) if !token.is_empty() => {
                    ray = token;
                }
                _ => continue,
            }
            rays.insert(ray.to_owned());
        }
    }
    rays
}

fn validate_captured_request(request: &InitialRequest, iframe_url: &Url) -> Result<()> {
    let url = &request.url;
    ensure!(
        iframe_url.scheme() == "https" && url.scheme() == "https",
        "captured_request_bootstrap_insecure"
    );
    ensure!(
        url.origin() == iframe_url.origin(),
        "captured_request_bootstrap_origin"
    );
    ensure!(
        url.username().is_empty() && url.password().is_none(),
        "captured_request_bootstrap_credentials"
    );
    ensure!(url.query().is_none(), "captured_request_bootstrap_query");
    ensure!(url.fragment().is_none(), "captured_request_bootstrap_fragment");
    ensure!(
        !request.cf_chl.is_empty() && !request.options.is_empty(),
        "captured_request_bootstrap_fields"
    );
    let path = url.path();
    let mut segments = path.split('/').skip(1);
    let canonical = matches!(
        (segments.next(), segments.next(), segments.next()),
        (Some("cdn-cgi"), Some("challenge-platform"), Some("h"))
    ) && matches!(
        (segments.next(), segments.next()),
        (Some(variant), Some("fo")) if !variant.is_empty()
    );
    let suffix = canonical.then(|| {
        (
            segments.next(),
            segments.next(),
            segments.next(),
            segments.next(),
        )
    });
    let Some((Some(build), Some(ray), Some(token), None)) = suffix else {
        anyhow::bail!("captured_request_bootstrap_path");
    };
    ensure!(!build.is_empty(), "captured_request_bootstrap_path");
    ensure!(!ray.is_empty(), "captured_request_bootstrap_ray");
    ensure!(
        token == request.cf_chl,
        "captured_request_bootstrap_token_mismatch"
    );
    ensure!(request.ray().is_ok(), "captured_request_bootstrap_ray");
    Ok(())
}

enum Installation<'program, 'source> {
    Static(Option<vm::CapturedEntry>),
    Captured {
        program: &'program [u8],
        initialize_key: &'program CapturedInitializeKey,
        prefix: &'source vm::CapturedPrefix<'source>,
        request: InitialRequest,
    },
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
    runner: Option<String>,
    /// Functions whose result is handed straight to `send`.
    encoders: BTreeSet<Binding<'a>>,
    /// Literal programs passed to the runner, each with the source of its first call.
    /// Orchestrators may repeat a program for different startup paths.
    programs: BTreeMap<String, String>,
    templates: Vec<Result<Vec<Field>>>,
    functions: HashMap<SymbolId, &'a Function<'a>>,
    pending_functions: Vec<SymbolId>,
    visited_functions: BTreeSet<SymbolId>,
}

impl<'a> Components<'_, 'a> {
    fn collect(&mut self, program: &'a Program<'a>) {
        self.visit_program(program);
        while let Some(symbol) = self.pending_functions.pop() {
            if let Some(&function) = self.functions.get(&symbol)
                && let Some(body) = &function.body
            {
                self.visit_function_body(body);
            }
        }
    }
}

impl<'a> Visit<'a> for Components<'_, 'a> {
    fn visit_function(&mut self, function: &Function<'a>, flags: ScopeFlags) {
        if function.r#type == FunctionType::FunctionDeclaration
            && let Some(id) = &function.id
        {
            let symbol = id.symbol_id();
            let ptr = self.script.lend(function, AstKind::as_function);
            self.functions.insert(symbol, ptr);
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
        if self
            .runner
            .as_deref()
            .is_some_and(|runner| vm::calls_runner(call, runner))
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
            && let Some((encoder, _)) = ast::direct_call(argument)
        {
            self.encoders.insert(self.script.binding(encoder));
        }
        walk::walk_call_expression(self, call);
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

    #[cfg(test)]
    pub(crate) fn new_for_test(codec: Codec, seed: [u8; SEED_LENGTH]) -> Self {
        Self { codec, seed }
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
            runner: Some("run".to_owned()),
            encoders: BTreeSet::new(),
            programs: BTreeMap::new(),
            templates: Vec::new(),
            functions: HashMap::new(),
            pending_functions: Vec::new(),
            visited_functions: BTreeSet::new(),
        };
        components.collect(script.program);
        assert!(components.programs.contains_key("reachable-program"));
        assert!(!components.programs.contains_key("unreachable-program"));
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
            ..crate::challenge::installed::InstallationDiagnostics::default()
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

    fn captured_entry_session_source() -> String {
        let mut source = r#"window._cf_chl_opt = { cType: 'managed', token: 'abc123' };
xhr.setRequestHeader('cf-chl', window._cf_chl_opt.token);
xhr.open('POST', '/cdn-cgi/challenge-platform/h/g/fo/build/abc123');
function f(O) {
    class M { constructor() {
        var regs = this.R;
        this.mask = 0; this.pcField = 0; this.keyField = 1;
        this.programField = 2; this.cellsField = 3; this.P = 2; this.C = 3;
        regs.D = this.pcField; regs.F = this.keyField;
    } }
    var IY = [
        (m) => { m.R[m.pcField] = NaN; },
        (m) => {
            m.factorySource = eval("function _0123456789abcdef01234567(seed) { return function(input) { var output = new Uint8Array(32); for (var i = 0; i < input.length; i++) output[i] = input[i] ^ 0x5a; return output; }; }");
            m.R[7] = m.window.window;
        },
        (m) => {
            m.R[7].keyTransform = m.R[7]._0123456789abcdef01234567("AAAAAAAAAAAAAAAA");
            m.R[m.pcField] = NaN;
        }
    ];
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
vlJM8("AAEC");
(function() {
    var alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/';
"#
        .to_owned();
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
"#,
        );
        for index in 0..21 {
            let value = if index == 0 {
                "window._cf_chl_opt.cType".to_owned()
            } else {
                index.to_string()
            };
            source.push_str(&format!("    put(payload, 'f{index}', {value});\n"));
        }
        source.push_str(
            r#"    xhr.send(encode(payload));
    seed[0] = 0;
})();"#,
        );
        source
    }

    #[test]
    fn prepared_session_captured_entry_selects_captured_installation_root() {
        let source = Source::try_new(&captured_entry_session_source()).unwrap();
        let url = Url::parse("https://challenges.cloudflare.com/").unwrap();
        let static_error = PreparedSession::try_new(&source, &url)
            .map(|_| ())
            .unwrap_err();
        assert!(
            static_error
                .to_string()
                .contains("does not build the key transform"),
            "{static_error:#}"
        );

        let entry = crate::vm::CapturedEntry {
            position: crate::vm::Position::new(1, 0),
            opcode: 1,
        };
        let prepared = PreparedSession::try_new_with_entry(&source, &url, entry).unwrap();

        assert_eq!(prepared.program.codec.secret, [0x5a; KEY_LENGTH]);
        assert_eq!(prepared.program.installed.diagnostics.entry_pc, 1);
        assert_eq!(prepared.program.installed.diagnostics.entry_key, 0);
        assert_eq!(prepared.program.installed.diagnostics.entry_opcode, 1);
    }

    #[test]
    fn prepared_session_captured_entry_rejects_wrong_key_without_static_fallback() {
        let source = Source::try_new(&captured_entry_session_source()).unwrap();
        let url = Url::parse("https://challenges.cloudflare.com/").unwrap();
        let entry = crate::vm::CapturedEntry {
            position: crate::vm::Position::new(1, 1),
            opcode: 1,
        };

        let error = PreparedSession::try_new_with_entry(&source, &url, entry)
            .map(|_| ())
            .unwrap_err();

        assert!(
            error.to_string().contains("captured entry opcode"),
            "{error:#}"
        );
    }
}
