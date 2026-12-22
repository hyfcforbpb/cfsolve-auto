//! Maintenance-only native replay of a saved VM program.
//!
//! Raw decoded scripts and snapshots are command-line inputs, never fixtures.

use std::{env, fs, process::ExitCode};

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use cfsolve::challenge::program::PreparedSession;
use cfsolve::js::JsValue;
use cfsolve::script::Source;
use cfsolve::vm::{Cause, Exit, Instruction, Machine, Path, Position};
use serde::{Deserialize, Deserializer, Serialize};
use sha2::{Digest, Sha256};

const MAX_INSTRUCTIONS: usize = 16;
const MAX_PAYLOAD_FIELDS: usize = 64;

#[derive(Debug, Deserialize)]
struct Snapshot {
    artifact: Artifact,
    program_table_base64: String,
    gbb_entry: Entry,
    first_opcode: u8,
}

#[derive(Debug, Deserialize)]
struct Artifact {
    sha256: String,
    program_decoded_bytes: usize,
    #[serde(deserialize_with = "deserialize_fnv1a64")]
    program_fnv1a64: u64,
}

#[derive(Deserialize)]
#[serde(untagged)]
enum Fnv1a64 {
    Hex(String),
    Integer(u64),
}

fn deserialize_fnv1a64<'de, D>(deserializer: D) -> Result<u64, D::Error>
where
    D: Deserializer<'de>,
{
    match Fnv1a64::deserialize(deserializer)? {
        Fnv1a64::Hex(text) => u64::from_str_radix(text.strip_prefix("0x").unwrap_or(&text), 16)
            .map_err(serde::de::Error::custom),
        Fnv1a64::Integer(value) => Ok(value),
    }
}

#[derive(Debug, Deserialize)]
struct Entry {
    pab_initial: u8,
    #[allow(dead_code)]
    qab: Option<u8>,
}

fn entry_key_matches(entry: &Entry, position: Position) -> bool {
    position.key == entry.pab_initial
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Prefix {
    schema: String,
    source_sha256: String,
    #[serde(deserialize_with = "deserialize_fnv1a64")]
    program_fnv1a64: u64,
    program_decoded_bytes: usize,
    entry: PrefixEntry,
    steps: Vec<PrefixStep>,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
struct PrefixEntry {
    pc: u32,
    key: u8,
}

impl From<PrefixEntry> for Position {
    fn from(entry: PrefixEntry) -> Self {
        Position::new(entry.pc, entry.key)
    }
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct PrefixStep {
    seq: usize,
    #[serde(default)]
    r#loop: Option<String>,
    pc: u32,
    dispatch_key: u8,
    opcode: u8,
    next_pc: u32,
    next_key: u8,
    #[serde(default)]
    handler: Option<String>,
}

impl PrefixStep {
    fn next(&self) -> Position {
        Position::new(self.next_pc, self.next_key)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Stage {
    Usage,
    ReadScript,
    ReadSnapshot,
    SourceHash,
    ProgramDecode,
    ProgramLength,
    ProgramFingerprint,
    SourceParse,
    Machine,
    EntryKey,
    ReadPrefix,
    PrefixIdentity,
    Instruction,
}

impl Stage {
    fn label(self) -> &'static str {
        match self {
            Self::Usage => "usage",
            Self::ReadScript => "read_script",
            Self::ReadSnapshot => "read_snapshot",
            Self::SourceHash => "source_hash",
            Self::ProgramDecode => "program_decode",
            Self::ProgramLength => "program_length",
            Self::ProgramFingerprint => "program_fingerprint",
            Self::SourceParse => "source_parse",
            Self::Machine => "machine",
            Self::EntryKey => "entry_key",
            Self::ReadPrefix => "read_prefix",
            Self::PrefixIdentity => "prefix_identity",
            Self::Instruction => "instruction",
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
struct PathSummary {
    index: usize,
    conditions: usize,
    effects: usize,
    exit: &'static str,
    pc: Option<u32>,
    key: Option<u8>,
}

impl PathSummary {
    #[cfg(test)]
    fn numeric(
        index: usize,
        conditions: usize,
        effects: usize,
        exit: &'static str,
        continuation: Option<(u32, u8)>,
    ) -> Self {
        let (pc, key) = continuation.map_or((None, None), |(pc, key)| (Some(pc), Some(key)));
        Self {
            index,
            conditions,
            effects,
            exit,
            pc,
            key,
        }
    }
}

#[derive(Clone, Debug, Serialize)]
struct InstructionSummary {
    index: usize,
    pc: u32,
    key: u8,
    opcode: u8,
    opcode_matches_chrome: bool,
    path_count: usize,
    paths: Vec<PathSummary>,
}

#[derive(Debug)]
struct ReplaySummary {
    source_sha256: String,
    program_bytes: usize,
    program_fnv1a64: String,
    entry_pc: u32,
    entry_key: u8,
    entry_key_matches_snapshot: bool,
    expected_first_opcode: u8,
    requested_instructions: usize,
    decoded_instructions: usize,
    instructions: Vec<InstructionSummary>,
    prefix: Option<PrefixOutcome>,
    // Serialized maintenance evidence consumed by the differential payload oracle.
    payload: Option<PayloadSummary>,
}

#[derive(Clone, Debug, Serialize)]
struct PayloadSummary {
    status: &'static str,
    field_count: usize,
    fields: Vec<PayloadField>,
}

impl PayloadSummary {
    fn failed() -> Self {
        Self {
            status: "failed",
            field_count: 0,
            fields: vec![],
        }
    }
}

#[derive(Clone, Debug, Serialize)]
struct PayloadField {
    index: usize,
    #[serde(rename = "type")]
    field_type: &'static str,
    source: &'static str,
}

#[derive(Debug)]
struct PrefixOutcome {
    total: usize,
    matched: usize,
    instructions: Vec<InstructionSummary>,
    fallback: Option<FallbackSummary>,
}

impl PrefixOutcome {
    fn compatible_instructions(&self) -> Vec<InstructionSummary> {
        if self.instructions.is_empty() {
            self.fallback
                .as_ref()
                .map_or_else(Vec::new, |fallback| fallback.instructions.clone())
        } else {
            self.instructions.clone()
        }
    }
}

#[derive(Clone, Debug, Serialize)]
struct FallbackSummary {
    reason: &'static str,
    step_seq: usize,
    instructions: Vec<InstructionSummary>,
    failure: Option<FailureSummary>,
}

#[derive(Clone, Debug, Serialize)]
struct FailureSummary {
    stage: &'static str,
    machine_error_kind: Option<&'static str>,
    pc: Option<u32>,
    key: Option<u8>,
    cause: Option<&'static str>,
    opcode: Option<u8>,
}

fn main() -> ExitCode {
    match replay() {
        Ok(summary) => {
            println!("{}", serde_json::to_string(&summary.json()).unwrap());
            ExitCode::SUCCESS
        }
        Err((stage, failure)) => {
            eprintln!("native replay stopped at {}", stage.label());
            println!("{}", serde_json::to_string(&failure).unwrap());
            ExitCode::FAILURE
        }
    }
}

fn replay() -> std::result::Result<ReplaySummary, (Stage, FailureSummary)> {
    let options = arguments().map_err(simple_failure)?;
    let script = fs::read(&options.script).map_err(|_| simple_failure(Stage::ReadScript))?;
    let snapshot_text =
        fs::read_to_string(&options.snapshot).map_err(|_| simple_failure(Stage::ReadSnapshot))?;
    let snapshot: Snapshot =
        serde_json::from_str(&snapshot_text).map_err(|_| simple_failure(Stage::ReadSnapshot))?;
    let program = validate_artifacts(&script, &snapshot).map_err(simple_failure)?;
    let prefix = options
        .prefix
        .as_ref()
        .map(|path| {
            let text = fs::read_to_string(path).map_err(|_| simple_failure(Stage::ReadPrefix))?;
            let prefix: Prefix =
                serde_json::from_str(&text).map_err(|_| simple_failure(Stage::ReadPrefix))?;
            if prefix.schema != "specialized-replay-prefix-v1" || !valid_prefix_chain(&prefix) {
                return Err(simple_failure(Stage::ReadPrefix));
            }
            Ok(prefix)
        })
        .transpose()?;
    let script_text = String::from_utf8(script).map_err(|_| simple_failure(Stage::SourceParse))?;
    let source = Source::try_new(&script_text).map_err(|_| simple_failure(Stage::SourceParse))?;
    let machine = source.machine().map_err(machine_failure)?;
    let entry = machine.entry();
    if !entry_key_matches(&snapshot.gbb_entry, entry) {
        return Err(simple_failure(Stage::EntryKey));
    }
    if let Some(prefix) = &prefix
        && !prefix_identity_matches(prefix, &snapshot, entry)
    {
        return Err(simple_failure(Stage::PrefixIdentity));
    }

    let mut native = NativeMachine(machine);
    let prefix_outcome = prefix
        .as_ref()
        .map(|prefix| replay_prefix(&mut native, &program, prefix, entry, options.limit));
    let instructions = if prefix.is_some() {
        prefix_outcome
            .as_ref()
            .map_or_else(Vec::new, PrefixOutcome::compatible_instructions)
    } else {
        walk_vm(
            &mut native,
            &program,
            entry,
            options.limit,
            snapshot.first_opcode,
        )
        .map_err(|failure| instruction_failure(failure.0, failure.1, failure.2))?
    };
    let decoded_instructions = prefix_outcome
        .as_ref()
        .map_or(instructions.len(), |outcome| {
            outcome.matched
                + outcome
                    .fallback
                    .as_ref()
                    .map_or(0, |fallback| fallback.instructions.len())
        });

    // Extract payload field shapes from the backward recovery, if available.
    // This is maintenance-only: we serialize only index/type/source, never
    // raw field values or expression text.
    let payload = extract_payload_summary(&source);

    Ok(ReplaySummary {
        source_sha256: snapshot.artifact.sha256,
        program_bytes: program.len(),
        program_fnv1a64: format!("{:016x}", fnv1a64(&program)),
        entry_pc: entry.pc,
        entry_key: entry.key,
        entry_key_matches_snapshot: true,
        expected_first_opcode: snapshot.first_opcode,
        requested_instructions: options.limit,
        decoded_instructions,
        instructions,
        prefix: prefix_outcome,
        payload,
    })
}

/// Extract bounded payload field shapes from the source's backward recovery.
/// Extraction errors become explicit fixed-status evidence, never raw errors.
fn extract_payload_summary(source: &Source) -> Option<PayloadSummary> {
    // We need a PreparedSession to access the payload fields. The iframe_url
    // is not used for payload extraction, so we pass a dummy URL.
    let iframe_url = match url::Url::parse("https://challenge.buytea.xyz/resources/js-protected") {
        Ok(url) => url,
        Err(_) => return Some(PayloadSummary::failed()),
    };
    let session = match PreparedSession::try_new(source, &iframe_url) {
        Ok(session) => session,
        Err(_) => return Some(PayloadSummary::failed()),
    };
    let fields = &session.program().payload_fields;
    if fields.len() > MAX_PAYLOAD_FIELDS {
        return Some(PayloadSummary::failed());
    }
    let payload_fields: Vec<PayloadField> = fields
        .iter()
        .enumerate()
        .map(|(index, field)| {
            let field_type = infer_field_type(field);
            let source = infer_field_source(field);
            PayloadField {
                index,
                field_type,
                source,
            }
        })
        .collect();
    Some(summarize_payload_fields(payload_fields))
}

fn summarize_payload_fields(fields: Vec<PayloadField>) -> PayloadSummary {
    if fields.len() > MAX_PAYLOAD_FIELDS {
        return PayloadSummary::failed();
    }
    let field_count = fields.len();
    PayloadSummary {
        status: if field_count == 0 { "missing" } else { "ok" },
        field_count,
        fields,
    }
}

/// Infer the field type from its bootstrap value or expression text.
fn infer_field_type(field: &cfsolve::challenge::Field) -> &'static str {
    // If we have a bootstrap value, use its type.
    if let Some(value) = &field.bootstrap_value {
        return match value {
            JsValue::String(_) => "string",
            JsValue::Number(_) => "number",
            JsValue::Bool(_) => "boolean",
            JsValue::Null => "null",
            JsValue::Undefined => "undefined",
            JsValue::Object(_) => "object",
            JsValue::Array(_) => "array",
        };
    }
    // Otherwise infer from the expression text.
    let text = field.text.trim();
    if text.starts_with('"') || text.starts_with('\'') || text.starts_with('`') {
        "string"
    } else if text.parse::<f64>().is_ok() {
        "number"
    } else if text == "true" || text == "false" {
        "boolean"
    } else if text == "null" {
        "null"
    } else if text == "undefined" {
        "undefined"
    } else if text.starts_with('[') {
        "array"
    } else if text.starts_with('{') {
        "object"
    } else if text.contains("function") || text.contains("=>") {
        "function"
    } else {
        "unknown"
    }
}

/// Infer the field source from its expression text.
fn infer_field_source(field: &cfsolve::challenge::Field) -> &'static str {
    let text = field.text.trim();
    if text.contains("challenge_type") || text.contains("chlPage") {
        "challenge_type"
    } else if text.contains("timestamp") || text.contains("Date.now") || text.contains("started") {
        "timestamp"
    } else if text.contains("opaque") {
        "opaque"
    } else if text.contains("vm.factory") || text.contains("vm.") {
        "vm_call"
    } else if text.starts_with('"')
        || text.starts_with('\'')
        || text.parse::<f64>().is_ok()
        || text == "true"
        || text == "false"
        || text == "null"
        || text == "undefined"
    {
        "constant"
    } else {
        "unknown"
    }
}

struct Options {
    script: String,
    snapshot: String,
    prefix: Option<String>,
    limit: usize,
}

fn arguments() -> std::result::Result<Options, Stage> {
    let arguments: Vec<String> = env::args().skip(1).collect();
    if arguments.len() < 2 {
        return Err(usage());
    }
    let script = arguments[0].clone();
    let snapshot = arguments[1].clone();
    let mut prefix = None;
    let mut limit = None;
    let mut index = 2;
    while index < arguments.len() {
        if arguments[index] == "--prefix" {
            if prefix.is_some() || index + 1 >= arguments.len() {
                return Err(usage());
            }
            prefix = Some(arguments[index + 1].clone());
            index += 2;
        } else if limit.is_none() {
            limit = Some(arguments[index].as_str());
            index += 1;
        } else {
            return Err(usage());
        }
    }
    Ok(Options {
        script,
        snapshot,
        prefix,
        limit: parse_instruction_limit(limit)?,
    })
}

fn usage() -> Stage {
    eprintln!(
        "usage: native_replay <decoded-script.js> <snapshot.json> [--prefix <prefix.json>] [N: 1..=16]"
    );
    Stage::Usage
}

struct NativeMachine<'a>(Machine<'a>);

trait InstructionMachine {
    fn instruction(&mut self, program: &[u8], pc: u32, key: u8) -> Result<Instruction, Cause>;
}

impl InstructionMachine for NativeMachine<'_> {
    fn instruction(&mut self, program: &[u8], pc: u32, key: u8) -> Result<Instruction, Cause> {
        self.0
            .instruction(program, pc, key)
            .map_err(|failure| failure.cause)
    }
}

fn walk_vm(
    machine: &mut impl InstructionMachine,
    program: &[u8],
    entry: Position,
    limit: usize,
    expected_first_opcode: u8,
) -> std::result::Result<Vec<InstructionSummary>, (u32, u8, Cause)> {
    let mut position = entry;
    let mut instructions = Vec::with_capacity(limit);
    for index in 0..limit {
        let instruction = machine
            .instruction(program, position.pc, position.key)
            .map_err(|cause| (position.pc, position.key, cause))?;
        let next = shared_continuation(&instruction.paths);
        instructions.push(instruction_summary(
            index,
            &instruction,
            expected_first_opcode,
        ));
        let Some(next) = next else {
            break;
        };
        position = next;
    }
    Ok(instructions)
}

fn instruction_summary(
    index: usize,
    instruction: &Instruction,
    expected_first_opcode: u8,
) -> InstructionSummary {
    let paths = path_summaries(&instruction.paths);
    InstructionSummary {
        index,
        pc: instruction.pc,
        key: instruction.key,
        opcode: instruction.opcode,
        opcode_matches_chrome: index == 0 && instruction.opcode == expected_first_opcode,
        path_count: paths.len(),
        paths,
    }
}

fn valid_prefix_chain(prefix: &Prefix) -> bool {
    !prefix.steps.is_empty()
        && prefix.steps.len() <= 4096
        && prefix.steps.iter().enumerate().all(|(index, step)| {
            step.seq == index
                && (index == 0 || {
                    let previous = &prefix.steps[index - 1];
                    previous.next_pc == step.pc && previous.next_key == step.dispatch_key
                })
        })
}

fn prefix_identity_matches(prefix: &Prefix, snapshot: &Snapshot, entry: Position) -> bool {
    prefix.source_sha256 == snapshot.artifact.sha256
        && prefix.program_fnv1a64 == snapshot.artifact.program_fnv1a64
        && prefix.program_decoded_bytes == snapshot.artifact.program_decoded_bytes
        && Position::from(prefix.entry) == entry
}

fn replay_prefix(
    machine: &mut impl InstructionMachine,
    program: &[u8],
    prefix: &Prefix,
    entry: Position,
    fallback_limit: usize,
) -> PrefixOutcome {
    let mut position = entry;
    let mut instructions = Vec::with_capacity(prefix.steps.len());
    for step in &prefix.steps {
        let mismatch = if step.seq != 0
            && (position.pc != step.pc || position.key != step.dispatch_key)
        {
            Some("prefix_guard")
        } else {
            match machine.instruction(program, position.pc, position.key) {
                Err(_) => Some("prefix_instruction"),
                Ok(instruction)
                    if instruction.pc != step.pc || instruction.key != step.dispatch_key =>
                {
                    Some("prefix_guard")
                }
                Ok(instruction) if instruction.opcode != step.opcode => Some("prefix_opcode"),
                Ok(instruction) => {
                    let next = shared_continuation(&instruction.paths);
                    if next.is_none() {
                        Some("prefix_branch")
                    } else if next != Some(step.next()) {
                        Some("prefix_continuation")
                    } else {
                        instructions.push(instruction_summary(step.seq, &instruction, step.opcode));
                        position = step.next();
                        None
                    }
                }
            }
        };
        if let Some(reason) = mismatch {
            let (fallback_instructions, failure) =
                match walk_vm(machine, program, position, fallback_limit, step.opcode) {
                    Ok(instructions) => (instructions, None),
                    Err((pc, key, cause)) => (vec![], Some(failure_summary(pc, key, cause))),
                };
            let fallback = FallbackSummary {
                reason,
                step_seq: step.seq,
                instructions: fallback_instructions,
                failure,
            };
            return PrefixOutcome {
                total: prefix.steps.len(),
                matched: instructions.len(),
                instructions,
                fallback: Some(fallback),
            };
        }
    }
    PrefixOutcome {
        total: prefix.steps.len(),
        matched: instructions.len(),
        instructions,
        fallback: None,
    }
}

impl ReplaySummary {
    fn json(&self) -> ReplayJson<'_> {
        ReplayJson {
            source_sha256: &self.source_sha256,
            program_bytes: self.program_bytes,
            program_fnv1a64: &self.program_fnv1a64,
            entry_pc: self.entry_pc,
            entry_key: self.entry_key,
            entry_key_matches_snapshot: self.entry_key_matches_snapshot,
            expected_first_opcode: self.expected_first_opcode,
            requested_instructions: self.requested_instructions,
            decoded_instructions: self.decoded_instructions,
            instructions: &self.instructions,
            payload: self.payload.as_ref(),
            prefix: self.prefix.as_ref().map(|outcome| PrefixReportRef {
                schema: "specialized-replay-result-v1",
                status: outcome.status(),
                matched: outcome.matched,
                total: outcome.total,
                fallback: outcome.fallback.as_ref(),
            }),
        }
    }
}

#[derive(Serialize)]
struct ReplayJson<'a> {
    source_sha256: &'a str,
    program_bytes: usize,
    program_fnv1a64: &'a str,
    entry_pc: u32,
    entry_key: u8,
    entry_key_matches_snapshot: bool,
    expected_first_opcode: u8,
    requested_instructions: usize,
    decoded_instructions: usize,
    instructions: &'a [InstructionSummary],
    payload: Option<&'a PayloadSummary>,
    prefix: Option<PrefixReportRef<'a>>,
}

#[derive(Serialize)]
struct PrefixReportRef<'a> {
    schema: &'static str,
    status: &'static str,
    matched: usize,
    total: usize,
    fallback: Option<&'a FallbackSummary>,
}

impl PrefixOutcome {
    fn status(&self) -> &'static str {
        match &self.fallback {
            None => "full_match",
            Some(fallback) if fallback.failure.is_some() => "fallback_failure",
            Some(_) => "fallback",
        }
    }
}

fn parse_instruction_limit(argument: Option<&str>) -> std::result::Result<usize, Stage> {
    let limit = argument.map_or(Ok(1), |argument| {
        argument.parse::<usize>().map_err(|_| Stage::Usage)
    })?;
    ensure_limit(limit)?;
    Ok(limit)
}

fn ensure_limit(limit: usize) -> std::result::Result<(), Stage> {
    if (1..=MAX_INSTRUCTIONS).contains(&limit) {
        Ok(())
    } else {
        Err(Stage::Usage)
    }
}

fn validate_artifacts(script: &[u8], snapshot: &Snapshot) -> std::result::Result<Vec<u8>, Stage> {
    let source_hash = format!("{:x}", Sha256::digest(script));
    if source_hash != snapshot.artifact.sha256 {
        return Err(Stage::SourceHash);
    }
    let program = STANDARD
        .decode(snapshot.program_table_base64.trim())
        .map_err(|_| Stage::ProgramDecode)?;
    if program.len() != snapshot.artifact.program_decoded_bytes {
        return Err(Stage::ProgramLength);
    }
    if fnv1a64(&program) != snapshot.artifact.program_fnv1a64 {
        return Err(Stage::ProgramFingerprint);
    }
    Ok(program)
}

fn fnv1a64(bytes: &[u8]) -> u64 {
    bytes.iter().fold(0xcbf29ce484222325, |hash, byte| {
        (hash ^ u64::from(*byte)).wrapping_mul(0x100000001b3)
    })
}

/// Continue only through a single normal `Next` path. Branches and unsupported
/// handler tails are reported, not guessed at.
fn shared_continuation(paths: &[Path]) -> Option<Position> {
    let [
        Path {
            exit: Exit::Next { pc, key },
            ..
        },
    ] = paths
    else {
        return None;
    };
    Some(Position::new(*pc, *key))
}

fn path_summaries(paths: &[Path]) -> Vec<PathSummary> {
    paths
        .iter()
        .enumerate()
        .map(|(index, path)| {
            let (exit, continuation) = match path.exit {
                Exit::Next { pc, key } => ("next", Some((pc, key))),
                Exit::Unfollowed { pc, key, .. } => ("unfollowed", Some((pc, key))),
                Exit::Return => ("return", None),
                Exit::Throw => ("throw", None),
            };
            let (pc, key) = continuation.map_or((None, None), |(pc, key)| (Some(pc), Some(key)));
            PathSummary {
                index,
                conditions: path.conditions.len(),
                effects: path.effects.len(),
                exit,
                pc,
                key,
            }
        })
        .collect()
}

fn simple_failure(stage: Stage) -> (Stage, FailureSummary) {
    (
        stage,
        FailureSummary {
            stage: stage.label(),
            machine_error_kind: None,
            pc: None,
            key: None,
            cause: None,
            opcode: None,
        },
    )
}

fn machine_failure(error: anyhow::Error) -> (Stage, FailureSummary) {
    let text = format!("{error:#}");
    let kind = if text.contains("finding the VM") {
        "finding_vm"
    } else if text.contains("session") || text.contains("constructor") {
        "session"
    } else if text.contains("dispatch") {
        "dispatch"
    } else {
        "other"
    };
    (
        Stage::Machine,
        FailureSummary {
            stage: Stage::Machine.label(),
            machine_error_kind: Some(kind),
            pc: None,
            key: None,
            cause: None,
            opcode: None,
        },
    )
}

fn instruction_failure(pc: u32, key: u8, cause: Cause) -> (Stage, FailureSummary) {
    (Stage::Instruction, failure_summary(pc, key, cause))
}

fn failure_summary(pc: u32, key: u8, cause: Cause) -> FailureSummary {
    let (cause, opcode) = match cause {
        Cause::PastEnd => ("past_end", None),
        Cause::Undecoded { .. } => ("undecoded", None),
        Cause::NoHandler { opcode } => ("no_handler", Some(opcode)),
        Cause::Faults { opcode, .. } => ("faults", Some(opcode)),
        Cause::TooManyPaths { opcode, .. } => ("too_many_paths", Some(opcode)),
    };
    FailureSummary {
        stage: Stage::Instruction.label(),
        machine_error_kind: None,
        pc: Some(pc),
        key: Some(key),
        cause: Some(cause),
        opcode,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fnv1a64_matches_standard_check_value() {
        assert_eq!(fnv1a64(b"123456789"), 0x06d5573923c6cdfc);
    }

    #[test]
    fn artifact_validation_accepts_matching_synthetic_input() {
        let snapshot = synthetic_snapshot();
        let program = validate_artifacts(b"synthetic", &snapshot).expect("matching artifacts");
        assert_eq!(program, [0]);
    }

    #[test]
    fn snapshot_fingerprint_accepts_hex_or_integer() {
        let hex: Artifact = serde_json::from_str(
            r#"{"sha256":"00","program_decoded_bytes":1,"program_fnv1a64":"0xcbf29ce484222325"}"#,
        )
        .unwrap();
        assert_eq!(hex.program_fnv1a64, 0xcbf29ce484222325);
        let integer: Artifact = serde_json::from_str(
            r#"{"sha256":"00","program_decoded_bytes":1,"program_fnv1a64":14695981039346656037}"#,
        )
        .unwrap();
        assert_eq!(integer.program_fnv1a64, 0xcbf29ce484222325);
        let invalid = serde_json::from_str::<Artifact>(
            r#"{"sha256":"00","program_decoded_bytes":1,"program_fnv1a64":"not-hex"}"#,
        );
        assert!(invalid.is_err());
    }

    #[test]
    fn snapshot_entry_uses_pab_initial_instead_of_qab() {
        let entry: Entry = serde_json::from_str(r#"{"pab_initial":0,"qab":218}"#)
            .expect("real snapshot entry metadata");
        assert_eq!(entry.pab_initial, 0);
        assert_eq!(entry.qab, Some(218));
        assert!(entry_key_matches(&entry, Position::new(1, 0)));
        assert!(!entry_key_matches(&entry, Position::new(1, 218)));
        assert!(serde_json::from_str::<Entry>(r#"{"qab":0}"#).is_err());
        let without_qab: Entry =
            serde_json::from_str(r#"{"pab_initial":0}"#).expect("qab is optional metadata");
        assert_eq!(without_qab.qab, None);
    }

    #[test]
    fn artifact_validation_rejects_wrong_source_length_and_fingerprint() {
        let snapshot = synthetic_snapshot();
        assert_eq!(
            validate_artifacts(b"wrong", &snapshot),
            Err(Stage::SourceHash)
        );
        let mut wrong_length = synthetic_snapshot();
        wrong_length.artifact.program_decoded_bytes = 2;
        assert_eq!(
            validate_artifacts(b"synthetic", &wrong_length),
            Err(Stage::ProgramLength)
        );
        let mut wrong_fingerprint = synthetic_snapshot();
        wrong_fingerprint.artifact.program_fnv1a64 = 0;
        assert_eq!(
            validate_artifacts(b"synthetic", &wrong_fingerprint),
            Err(Stage::ProgramFingerprint)
        );
        let mut malformed = synthetic_snapshot();
        malformed.program_table_base64 = "!".into();
        assert_eq!(
            validate_artifacts(b"synthetic", &malformed),
            Err(Stage::ProgramDecode)
        );
    }

    #[test]
    fn path_summaries_preserve_all_exit_kinds_and_numeric_continuations() {
        let paths = vec![
            Path {
                conditions: vec![],
                effects: vec![],
                exit: Exit::Next { pc: 8, key: 13 },
            },
            Path {
                conditions: vec![],
                effects: vec![],
                exit: Exit::Unfollowed {
                    pc: 21,
                    key: 34,
                    reason: "private synthetic reason".into(),
                },
            },
            Path {
                conditions: vec![],
                effects: vec![],
                exit: Exit::Return,
            },
            Path {
                conditions: vec![],
                effects: vec![],
                exit: Exit::Throw,
            },
        ];
        let summaries = path_summaries(&paths);
        assert_eq!(
            summaries,
            vec![
                PathSummary::numeric(0, 0, 0, "next", Some((8, 13))),
                PathSummary::numeric(1, 0, 0, "unfollowed", Some((21, 34))),
                PathSummary::numeric(2, 0, 0, "return", None),
                PathSummary::numeric(3, 0, 0, "throw", None),
            ]
        );
        let encoded = serde_json::to_string(&summaries).unwrap();
        assert!(!encoded.contains("private synthetic reason"));
    }

    #[test]
    fn continuation_requires_one_normal_next_path() {
        let next = |pc| Path {
            conditions: vec![],
            effects: vec![],
            exit: Exit::Next { pc, key: 13 },
        };
        assert_eq!(shared_continuation(&[next(8)]), Some(Position::new(8, 13)));
        assert_eq!(shared_continuation(&[next(8), next(8)]), None);
        assert_eq!(shared_continuation(&[next(8), next(9)]), None);
        assert_eq!(shared_continuation(&[]), None);
    }

    #[test]
    fn instruction_limit_is_bounded() {
        assert_eq!(parse_instruction_limit(None), Ok(1));
        assert_eq!(parse_instruction_limit(Some("16")), Ok(16));
        assert_eq!(parse_instruction_limit(Some("0")), Err(Stage::Usage));
        assert_eq!(parse_instruction_limit(Some("17")), Err(Stage::Usage));
        assert_eq!(parse_instruction_limit(Some("nope")), Err(Stage::Usage));
    }

    #[test]
    fn prefix_deserializes_numeric_steps_and_rejects_invalid_chains() {
        let prefix: Prefix = serde_json::from_str(
            r#"{
              "schema":"specialized-replay-prefix-v1",
              "source_sha256":"00",
              "program_fnv1a64":"cbf29ce484222325",
              "program_decoded_bytes":1,
              "entry":{"pc":0,"key":0},
              "steps":[
                {"seq":0,"pc":1,"dispatch_key":62,"opcode":43,"next_pc":6,"next_key":210},
                {"seq":1,"pc":6,"dispatch_key":210,"opcode":55,"next_pc":11,"next_key":54}
              ]
            }"#,
        )
        .expect("numeric prefix JSON");
        assert_eq!(prefix.steps.len(), 2);
        assert_eq!(prefix.steps[0].next(), Position::new(6, 210));
        assert!(valid_prefix_chain(&prefix));
        assert!(serde_json::from_str::<Prefix>(r#"{"schema":"wrong"}"#).is_err());
        let mut wrong_chain = synthetic_prefix();
        wrong_chain.steps[1].pc = 7;
        assert!(!valid_prefix_chain(&wrong_chain));
        let mut wrong_sequence = synthetic_prefix();
        wrong_sequence.steps[1].seq = 2;
        assert!(!valid_prefix_chain(&wrong_sequence));
        let mut empty = synthetic_prefix();
        empty.steps.clear();
        assert!(!valid_prefix_chain(&empty));
    }

    #[test]
    fn prefix_identity_requires_matching_artifact_and_entry() {
        let snapshot = synthetic_snapshot();
        let prefix = synthetic_prefix();
        let entry = Position::new(1, 0);
        assert!(prefix_identity_matches(&prefix, &snapshot, entry));
        let mut wrong = synthetic_prefix();
        wrong.program_fnv1a64 = 0;
        assert!(!prefix_identity_matches(&wrong, &snapshot, entry));
        assert!(!prefix_identity_matches(
            &prefix,
            &snapshot,
            Position::new(2, 0)
        ));
        assert!(!prefix_identity_matches(
            &prefix,
            &snapshot,
            Position::new(1, 218)
        ));
    }

    #[test]
    fn prefix_match_executes_every_native_handler() {
        let mut machine = SyntheticMachine::new(vec![
            synthetic_instruction(1, 0, 43, 6, 210),
            synthetic_instruction(6, 210, 55, 11, 54),
        ]);
        let outcome = replay_prefix(
            &mut machine,
            &[0],
            &synthetic_prefix(),
            Position::new(1, 0),
            1,
        );
        assert_eq!(machine.calls, vec![(1, 0), (6, 210)]);
        assert_eq!(outcome.matched, 2);
        assert!(outcome.fallback.is_none());
        assert_eq!(outcome.instructions.len(), 2);
        assert_eq!(outcome.status(), "full_match");
        assert_eq!(outcome.compatible_instructions().len(), 2);
    }

    #[test]
    fn g0_prefix_executes_entry_before_validating_first_decoded_step() {
        let prefix = g0_prefix();
        assert!(valid_prefix_chain(&prefix));
        assert!(prefix_identity_matches(
            &prefix,
            &synthetic_snapshot(),
            Position::new(0, 0)
        ));
        assert!(!prefix_identity_matches(
            &prefix,
            &synthetic_snapshot(),
            Position::new(1, 62)
        ));

        let mut machine = SyntheticMachine::new(vec![
            synthetic_instruction(1, 62, 43, 6, 210),
            synthetic_instruction(6, 210, 55, 11, 54),
        ]);
        let outcome = replay_prefix(&mut machine, &[0], &prefix, Position::new(0, 0), 1);

        assert_eq!(machine.calls, vec![(0, 0), (6, 210)]);
        assert_eq!(outcome.matched, 2);
        assert!(outcome.fallback.is_none());
        assert_eq!(outcome.instructions[0].pc, 1);
        assert_eq!(outcome.instructions[0].key, 62);
        assert_eq!(outcome.instructions[0].opcode, 43);
    }

    #[test]
    fn prefix_replay_rejects_wrong_first_decoded_key() {
        let mut prefix = synthetic_prefix();
        prefix.steps.truncate(1);
        let mut machine = SyntheticMachine::new(vec![
            synthetic_instruction(1, 62, 43, 6, 210),
            synthetic_instruction(1, 0, 43, 6, 210),
        ]);
        let outcome = replay_prefix(&mut machine, &[0], &prefix, Position::new(1, 0), 1);

        assert_eq!(machine.calls, vec![(1, 0), (1, 0)]);
        assert_eq!(outcome.matched, 0);
        let fallback = outcome
            .fallback
            .expect("wrong decoded key must be rejected");
        assert_eq!(fallback.reason, "prefix_guard");
        assert_eq!(fallback.step_seq, 0);
    }

    #[test]
    fn prefix_opcode_mismatch_falls_back_without_skipping_handler() {
        let mut machine = SyntheticMachine::new(vec![
            synthetic_instruction(1, 0, 99, 6, 210),
            synthetic_instruction(1, 0, 43, 6, 210),
        ]);
        let outcome = replay_prefix(
            &mut machine,
            &[0],
            &synthetic_prefix(),
            Position::new(1, 0),
            1,
        );
        assert_eq!(machine.calls, vec![(1, 0), (1, 0)]);
        assert_eq!(outcome.matched, 0);
        let fallback = outcome.fallback.as_ref().expect("normal VM fallback");
        assert_eq!(fallback.reason, "prefix_opcode");
        assert_eq!(fallback.step_seq, 0);
        assert_eq!(fallback.instructions.len(), 1);
        assert_eq!(fallback.instructions[0].opcode, 43);
        assert_eq!(outcome.status(), "fallback");
        assert_eq!(outcome.compatible_instructions()[0].opcode, 43);
    }

    #[test]
    fn prefix_continuation_mismatch_falls_back_from_same_position() {
        let mut machine = SyntheticMachine::new(vec![
            synthetic_instruction(1, 0, 43, 7, 210),
            synthetic_instruction(1, 0, 43, 6, 210),
        ]);
        let outcome = replay_prefix(
            &mut machine,
            &[0],
            &synthetic_prefix(),
            Position::new(1, 0),
            1,
        );
        assert_eq!(machine.calls, vec![(1, 0), (1, 0)]);
        assert_eq!(outcome.fallback.unwrap().reason, "prefix_continuation");
    }

    #[test]
    fn prefix_branch_falls_back_after_native_handler_execution() {
        let mut machine = SyntheticMachine::new(vec![
            Instruction {
                pc: 1,
                key: 0,
                opcode: 43,
                paths: vec![],
            },
            synthetic_instruction(1, 0, 43, 6, 210),
        ]);
        let outcome = replay_prefix(
            &mut machine,
            &[0],
            &synthetic_prefix(),
            Position::new(1, 0),
            1,
        );
        assert_eq!(machine.calls, vec![(1, 0), (1, 0)]);
        assert_eq!(outcome.fallback.unwrap().reason, "prefix_branch");
    }

    #[test]
    fn prefix_guard_mismatch_falls_back_to_current_native_position() {
        let mut prefix = synthetic_prefix();
        prefix.steps[0].pc = 2;
        let mut machine = SyntheticMachine::new(vec![synthetic_instruction(1, 0, 43, 6, 210)]);
        let outcome = replay_prefix(&mut machine, &[0], &prefix, Position::new(1, 0), 1);
        assert_eq!(machine.calls, vec![(1, 0), (1, 0)]);
        assert_eq!(outcome.fallback.unwrap().reason, "prefix_guard");
    }

    #[test]
    fn mid_prefix_mismatch_stops_prefix_and_runs_normal_vm() {
        let mut machine = SyntheticMachine::new(vec![
            synthetic_instruction(1, 0, 43, 6, 210),
            synthetic_instruction(6, 210, 99, 11, 54),
            synthetic_instruction(6, 210, 55, 11, 54),
        ]);
        let outcome = replay_prefix(
            &mut machine,
            &[0],
            &synthetic_prefix(),
            Position::new(1, 0),
            1,
        );
        assert_eq!(machine.calls, vec![(1, 0), (6, 210), (6, 210)]);
        assert_eq!(outcome.matched, 1);
        assert_eq!(outcome.instructions.len(), 1);
        let fallback = outcome.fallback.as_ref().unwrap();
        assert_eq!(fallback.step_seq, 1);
        assert_eq!(fallback.instructions[0].opcode, 55);
        assert_eq!(outcome.compatible_instructions().len(), 1);
        assert_eq!(outcome.compatible_instructions()[0].opcode, 43);
        assert_eq!(outcome.compatible_instructions()[0].pc, 1);
    }

    #[test]
    fn prefix_instruction_failure_retries_normal_vm_and_preserves_reason() {
        let mut machine = SyntheticMachine::new(vec![synthetic_instruction(1, 0, 43, 6, 210)]);
        machine.fail_next = true;
        let outcome = replay_prefix(
            &mut machine,
            &[0],
            &synthetic_prefix(),
            Position::new(1, 0),
            1,
        );
        assert_eq!(machine.calls, vec![(1, 0), (1, 0)]);
        assert_eq!(outcome.matched, 0);
        let fallback = outcome.fallback.as_ref().unwrap();
        assert_eq!(fallback.reason, "prefix_instruction");
        assert_eq!(fallback.instructions.len(), 1);
        assert_eq!(outcome.status(), "fallback");
    }

    #[test]
    fn prefix_fallback_failure_has_distinct_status() {
        let mut machine = SyntheticMachine::new(vec![]);
        machine.fail_next = true;
        let outcome = replay_prefix(
            &mut machine,
            &[0],
            &synthetic_prefix(),
            Position::new(1, 0),
            1,
        );
        assert_eq!(outcome.status(), "fallback_failure");
        assert!(outcome.fallback.as_ref().unwrap().failure.is_some());
        assert!(outcome.compatible_instructions().is_empty());
    }

    #[test]
    fn prefix_json_accepts_producer_loop_and_handler_fields() {
        let mut value = serde_json::to_value(synthetic_prefix()).unwrap();
        value["steps"][0]["loop"] = serde_json::Value::String("pi".into());
        value["steps"][0]["handler"] = serde_json::Value::String("IY[43]".into());
        let prefix: Prefix = serde_json::from_value(value).expect("producer metadata fields");
        assert_eq!(prefix.steps[0].r#loop.as_deref(), Some("pi"));
        assert_eq!(prefix.steps[0].handler.as_deref(), Some("IY[43]"));
    }

    #[test]
    fn replay_json_includes_payload_status_and_shape_only() {
        let summary = synthetic_replay_summary(Some(PayloadSummary {
            status: "ok",
            field_count: 1,
            fields: vec![PayloadField {
                index: 0,
                field_type: "string",
                source: "constant",
            }],
        }));
        let encoded = serde_json::to_value(summary.json()).unwrap();
        assert_eq!(
            encoded["payload"],
            serde_json::json!({
                "status": "ok",
                "field_count": 1,
                "fields": [{"index": 0, "type": "string", "source": "constant"}],
            })
        );
    }

    #[test]
    fn payload_extraction_failure_is_explicit_and_secret_safe() {
        let source = Source::try_new(r#"const privateToken = "session=abc123";"#).unwrap();
        let payload = extract_payload_summary(&source).expect("explicit extraction status");
        assert_eq!(payload.status, "failed");
        assert_eq!(payload.field_count, 0);
        assert!(payload.fields.is_empty());
        let encoded = serde_json::to_string(&payload).unwrap();
        assert!(!encoded.contains("session=abc123"));
        assert!(!encoded.contains("privateToken"));
    }

    #[test]
    fn payload_shape_summary_distinguishes_missing_and_over_limit() {
        let missing = summarize_payload_fields(vec![]);
        assert_eq!(missing.status, "missing");
        assert_eq!(missing.field_count, 0);
        assert!(missing.fields.is_empty());

        let oversized = summarize_payload_fields(
            (0..=MAX_PAYLOAD_FIELDS)
                .map(|index| PayloadField {
                    index,
                    field_type: "string",
                    source: "constant",
                })
                .collect(),
        );
        assert_eq!(oversized.status, "failed");
        assert_eq!(oversized.field_count, 0);
        assert!(oversized.fields.is_empty());
    }

    fn synthetic_replay_summary(payload: Option<PayloadSummary>) -> ReplaySummary {
        ReplaySummary {
            source_sha256: "00".into(),
            program_bytes: 1,
            program_fnv1a64: "af63bd4c8601b7df".into(),
            entry_pc: 1,
            entry_key: 0,
            entry_key_matches_snapshot: true,
            expected_first_opcode: 43,
            requested_instructions: 1,
            decoded_instructions: 0,
            instructions: vec![],
            prefix: None,
            payload,
        }
    }

    fn synthetic_snapshot() -> Snapshot {
        Snapshot {
            artifact: Artifact {
                sha256: "b3cc0475bb78a5026098858e9889acf666d31062d513d303314eca31d36e72f2".into(),
                program_decoded_bytes: 1,
                program_fnv1a64: 0xaf63bd4c8601b7df,
            },
            program_table_base64: "AA==".into(),
            gbb_entry: Entry {
                pab_initial: 0,
                qab: Some(218),
            },
            first_opcode: 43,
        }
    }

    fn synthetic_prefix() -> Prefix {
        Prefix {
            schema: "specialized-replay-prefix-v1".into(),
            source_sha256: synthetic_snapshot().artifact.sha256,
            program_fnv1a64: 0xaf63bd4c8601b7df,
            program_decoded_bytes: 1,
            entry: PrefixEntry { pc: 1, key: 0 },
            steps: vec![
                PrefixStep {
                    seq: 0,
                    r#loop: None,
                    pc: 1,
                    dispatch_key: 0,
                    opcode: 43,
                    next_pc: 6,
                    next_key: 210,
                    handler: None,
                },
                PrefixStep {
                    seq: 1,
                    r#loop: None,
                    pc: 6,
                    dispatch_key: 210,
                    opcode: 55,
                    next_pc: 11,
                    next_key: 54,
                    handler: None,
                },
            ],
        }
    }

    fn g0_prefix() -> Prefix {
        let mut prefix = synthetic_prefix();
        prefix.entry = PrefixEntry { pc: 0, key: 0 };
        prefix.steps[0].dispatch_key = 62;
        prefix
    }

    fn synthetic_instruction(
        pc: u32,
        key: u8,
        opcode: u8,
        next_pc: u32,
        next_key: u8,
    ) -> Instruction {
        Instruction {
            pc,
            key,
            opcode,
            paths: vec![Path {
                conditions: vec![],
                effects: vec![],
                exit: Exit::Next {
                    pc: next_pc,
                    key: next_key,
                },
            }],
        }
    }

    struct SyntheticMachine {
        instructions: std::collections::VecDeque<Instruction>,
        calls: Vec<(u32, u8)>,
        fail_next: bool,
    }

    impl SyntheticMachine {
        fn new(instructions: Vec<Instruction>) -> Self {
            Self {
                instructions: instructions.into(),
                calls: vec![],
                fail_next: false,
            }
        }
    }

    impl InstructionMachine for SyntheticMachine {
        fn instruction(&mut self, _program: &[u8], pc: u32, key: u8) -> Result<Instruction, Cause> {
            self.calls.push((pc, key));
            if std::mem::take(&mut self.fail_next) {
                return Err(Cause::Undecoded {
                    reason: "synthetic failure".into(),
                });
            }
            self.instructions.pop_front().ok_or(Cause::Undecoded {
                reason: "synthetic queue exhausted".into(),
            })
        }
    }

    #[test]
    fn machine_failure_is_categorized_without_raw_error() {
        let (stage, failure) = machine_failure(anyhow::anyhow!("finding the VM: PRIVATE_MEMBER"));
        assert_eq!(stage, Stage::Machine);
        assert_eq!(failure.machine_error_kind, Some("finding_vm"));
        let json = serde_json::to_string(&failure).unwrap();
        assert!(!json.contains("PRIVATE_MEMBER"));
    }
}
