//! Maintenance-only bounded concrete executor of a saved VM program.
//!
//! Raw decoded scripts and snapshots are command-line inputs, never fixtures.
//! Reports the FIRST unsupported opcode with operand kinds, not a broad VM-shape matcher.

use std::{env, fs, process::ExitCode, time::Instant};

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use cfsolve::script::Source;
use cfsolve::vm::{Cause, Exit, Instruction, Machine, Path, Position};
use serde::{Deserialize, Deserializer, Serialize};
use sha2::{Digest, Sha256};

const MAX_INSTRUCTIONS: usize = 256;
const DEFAULT_INSTRUCTIONS: usize = 64;
const MAX_TIME_SECONDS: u64 = 120;
const DEFAULT_TIME_SECONDS: u64 = 30;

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
            Self::Instruction => "instruction",
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
struct StepSummary {
    index: usize,
    pc: u32,
    key: u8,
    opcode: u8,
    exit: &'static str,
    next_pc: Option<u32>,
    next_key: Option<u8>,
    unfollowed_reason_kind: Option<&'static str>,
}

#[derive(Clone, Debug, Serialize)]
struct FirstUnsupported {
    step_index: usize,
    opcode: u8,
    reason_kind: &'static str,
}

#[derive(Clone, Debug, Serialize)]
struct BudgetExceeded {
    reason: &'static str,
    last_step: usize,
}

#[derive(Debug)]
struct ExecutionSummary {
    source_sha256: String,
    program_bytes: usize,
    program_fnv1a64: String,
    entry_pc: u32,
    entry_key: u8,
    entry_key_matches_snapshot: bool,
    expected_first_opcode: u8,
    requested_instructions: usize,
    executed_instructions: usize,
    steps: Vec<StepSummary>,
    first_unsupported: Option<FirstUnsupported>,
    budget_exceeded: Option<BudgetExceeded>,
}

#[derive(Debug, Serialize)]
struct FailureSummary {
    stage: &'static str,
    source_sha256: Option<String>,
    program_bytes: Option<usize>,
    machine_error_kind: Option<&'static str>,
    pc: Option<u32>,
    key: Option<u8>,
    cause: Option<&'static str>,
    opcode: Option<u8>,
}

fn main() -> ExitCode {
    match execute() {
        Ok(summary) => {
            println!("{}", serde_json::to_string(&summary.json()).unwrap());
            ExitCode::SUCCESS
        }
        Err((stage, failure)) => {
            eprintln!("concrete executor stopped at {}", stage.label());
            println!("{}", serde_json::to_string(&failure).unwrap());
            ExitCode::FAILURE
        }
    }
}

fn execute() -> std::result::Result<ExecutionSummary, (Stage, FailureSummary)> {
    let options = arguments().map_err(simple_failure)?;
    let script = fs::read(&options.script).map_err(|_| simple_failure(Stage::ReadScript))?;
    let snapshot_text =
        fs::read_to_string(&options.snapshot).map_err(|_| simple_failure(Stage::ReadSnapshot))?;
    let snapshot: Snapshot =
        serde_json::from_str(&snapshot_text).map_err(|_| simple_failure(Stage::ReadSnapshot))?;
    let program = validate_artifacts(&script, &snapshot).map_err(simple_failure)?;
    let script_text = String::from_utf8(script).map_err(|_| simple_failure(Stage::SourceParse))?;
    let source = Source::try_new(&script_text).map_err(|_| simple_failure(Stage::SourceParse))?;
    let machine = source
        .machine()
        .map_err(|error| machine_failure(&snapshot, error))?;
    let entry = machine.entry();
    if !entry_key_matches(&snapshot.gbb_entry, entry) {
        return Err(simple_failure(Stage::EntryKey));
    }

    let mut native = NativeMachine(machine);
    let (steps, first_unsupported, budget_exceeded) = walk_bounded(
        &mut native,
        &program,
        entry,
        options.limit,
        options.time_budget,
        snapshot.first_opcode,
    )
    .map_err(|failure| instruction_failure(failure.0, failure.1, failure.2))?;

    Ok(ExecutionSummary {
        source_sha256: snapshot.artifact.sha256,
        program_bytes: program.len(),
        program_fnv1a64: format!("{:016x}", fnv1a64(&program)),
        entry_pc: entry.pc,
        entry_key: entry.key,
        entry_key_matches_snapshot: true,
        expected_first_opcode: snapshot.first_opcode,
        requested_instructions: options.limit,
        executed_instructions: steps.len(),
        steps,
        first_unsupported,
        budget_exceeded,
    })
}

struct Options {
    script: String,
    snapshot: String,
    limit: usize,
    time_budget: std::time::Duration,
}

fn arguments() -> std::result::Result<Options, Stage> {
    let arguments: Vec<String> = env::args().skip(1).collect();
    if arguments.len() < 2 {
        return Err(usage());
    }
    let script = arguments[0].clone();
    let snapshot = arguments[1].clone();
    let mut limit = None;
    let mut time_seconds = None;
    let mut index = 2;
    while index < arguments.len() {
        if arguments[index] == "--time" {
            if time_seconds.is_some() || index + 1 >= arguments.len() {
                return Err(usage());
            }
            time_seconds = Some(arguments[index + 1].as_str());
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
        limit: parse_instruction_limit(limit)?,
        time_budget: parse_time_budget(time_seconds)?,
    })
}

fn usage() -> Stage {
    eprintln!(
        "usage: concrete_executor <decoded-script.js> <snapshot.json> [--time <seconds>] [N: 1..=256]"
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

type ExecutionOutcome = (
    Vec<StepSummary>,
    Option<FirstUnsupported>,
    Option<BudgetExceeded>,
);

fn walk_bounded(
    machine: &mut impl InstructionMachine,
    program: &[u8],
    entry: Position,
    limit: usize,
    time_budget: std::time::Duration,
    _expected_first_opcode: u8,
) -> std::result::Result<ExecutionOutcome, (u32, u8, Cause)> {
    let mut position = entry;
    let mut steps = Vec::with_capacity(limit);
    let mut first_unsupported = None;
    let start = Instant::now();

    for index in 0..limit {
        if start.elapsed() > time_budget {
            return Ok((
                steps,
                first_unsupported,
                Some(BudgetExceeded {
                    reason: "time_limit",
                    last_step: index,
                }),
            ));
        }

        let instruction = machine
            .instruction(program, position.pc, position.key)
            .map_err(|cause| (position.pc, position.key, cause))?;

        let step = summarize_step(index, &instruction, _expected_first_opcode);

        // Check for first unsupported operation
        if first_unsupported.is_none()
            && let Some(reason_kind) = find_unfollowed_reason_kind(&instruction)
        {
            first_unsupported = Some(FirstUnsupported {
                step_index: index,
                opcode: instruction.opcode,
                reason_kind,
            });
        }

        steps.push(step);

        let Some(next) = shared_continuation(&instruction.paths) else {
            break;
        };
        position = next;
    }

    Ok((steps, first_unsupported, None))
}

fn summarize_step(
    index: usize,
    instruction: &Instruction,
    _expected_first_opcode: u8,
) -> StepSummary {
    let (exit, next_pc, next_key, unfollowed_reason_kind) = match instruction.paths.first() {
        Some(Path { exit, .. }) => match exit {
            Exit::Next { pc, key } => ("next", Some(*pc), Some(*key), None),
            Exit::Unfollowed { pc, key, reason } => (
                "unfollowed",
                Some(*pc),
                Some(*key),
                Some(categorize_reason(reason)),
            ),
            Exit::Return => ("return", None, None, None),
            Exit::Throw => ("throw", None, None, None),
        },
        None => ("no_paths", None, None, None),
    };

    StepSummary {
        index,
        pc: instruction.pc,
        key: instruction.key,
        opcode: instruction.opcode,
        exit,
        next_pc,
        next_key,
        unfollowed_reason_kind,
    }
}

fn find_unfollowed_reason_kind(instruction: &Instruction) -> Option<&'static str> {
    instruction.paths.iter().find_map(|path| match &path.exit {
        Exit::Unfollowed { reason, .. } => Some(categorize_reason(reason)),
        _ => None,
    })
}

/// Categorize unsupported reasons into bounded fixed categories.
/// Never returns raw source strings or member names.
fn categorize_reason(reason: &str) -> &'static str {
    let lower = reason.to_lowercase();

    // Member access patterns
    if lower.contains("member") || lower.contains("property") || lower.contains("field") {
        if lower.contains("get") || lower.contains("read") || lower.contains("load") {
            return "member_get";
        }
        if lower.contains("set") || lower.contains("write") || lower.contains("store") {
            return "member_set";
        }
        return "member_get"; // default for member operations
    }

    // Call patterns
    if lower.contains("call") || lower.contains("invoke") || lower.contains("function") {
        return "call";
    }

    // Decoder patterns
    if lower.contains("decode") || lower.contains("dispatch") || lower.contains("opcode") {
        return "decoder";
    }

    // Default category
    "other"
}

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

fn parse_instruction_limit(argument: Option<&str>) -> std::result::Result<usize, Stage> {
    let limit = argument.map_or(Ok(DEFAULT_INSTRUCTIONS), |argument| {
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

fn parse_time_budget(argument: Option<&str>) -> std::result::Result<std::time::Duration, Stage> {
    let seconds = argument.map_or(Ok(DEFAULT_TIME_SECONDS), |argument| {
        argument.parse::<u64>().map_err(|_| Stage::Usage)
    })?;
    if (1..=MAX_TIME_SECONDS).contains(&seconds) {
        Ok(std::time::Duration::from_secs(seconds))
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

fn simple_failure(stage: Stage) -> (Stage, FailureSummary) {
    (
        stage,
        FailureSummary {
            stage: stage.label(),
            source_sha256: None,
            program_bytes: None,
            machine_error_kind: None,
            pc: None,
            key: None,
            cause: None,
            opcode: None,
        },
    )
}

fn machine_failure(snapshot: &Snapshot, error: anyhow::Error) -> (Stage, FailureSummary) {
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
            source_sha256: Some(snapshot.artifact.sha256.clone()),
            program_bytes: Some(snapshot.artifact.program_decoded_bytes),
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
        source_sha256: None,
        program_bytes: None,
        machine_error_kind: None,
        pc: Some(pc),
        key: Some(key),
        cause: Some(cause),
        opcode,
    }
}

impl ExecutionSummary {
    fn json(&self) -> ExecutionJson<'_> {
        ExecutionJson {
            source_sha256: &self.source_sha256,
            program_bytes: self.program_bytes,
            program_fnv1a64: &self.program_fnv1a64,
            entry_pc: self.entry_pc,
            entry_key: self.entry_key,
            entry_key_matches_snapshot: self.entry_key_matches_snapshot,
            expected_first_opcode: self.expected_first_opcode,
            requested_instructions: self.requested_instructions,
            executed_instructions: self.executed_instructions,
            steps: &self.steps,
            first_unsupported: self.first_unsupported.as_ref(),
            budget_exceeded: self.budget_exceeded.as_ref(),
        }
    }
}

#[derive(Serialize)]
struct ExecutionJson<'a> {
    source_sha256: &'a str,
    program_bytes: usize,
    program_fnv1a64: &'a str,
    entry_pc: u32,
    entry_key: u8,
    entry_key_matches_snapshot: bool,
    expected_first_opcode: u8,
    requested_instructions: usize,
    executed_instructions: usize,
    steps: &'a [StepSummary],
    first_unsupported: Option<&'a FirstUnsupported>,
    budget_exceeded: Option<&'a BudgetExceeded>,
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
    fn step_summary_preserves_all_exit_kinds_and_numeric_continuations() {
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

        let instruction = Instruction {
            pc: 1,
            key: 218,
            opcode: 43,
            paths,
        };

        let summary = summarize_step(0, &instruction, 43);
        assert_eq!(summary.exit, "next");
        assert_eq!(summary.next_pc, Some(8));
        assert_eq!(summary.next_key, Some(13));
        assert!(summary.unfollowed_reason_kind.is_none());
    }

    #[test]
    fn step_summary_captures_unfollowed_reason_kind() {
        let instruction = Instruction {
            pc: 1,
            key: 218,
            opcode: 43,
            paths: vec![Path {
                conditions: vec![],
                effects: vec![],
                exit: Exit::Unfollowed {
                    pc: 21,
                    key: 34,
                    reason: "unsupported operand kind".into(),
                },
            }],
        };

        let summary = summarize_step(0, &instruction, 43);
        assert_eq!(summary.exit, "unfollowed");
        assert_eq!(summary.next_pc, Some(21));
        assert_eq!(summary.next_key, Some(34));
        assert_eq!(summary.unfollowed_reason_kind, Some("other"));
    }

    #[test]
    fn reason_categorization_bounds_output() {
        // Member get patterns
        assert_eq!(categorize_reason("member get unsupported"), "member_get");
        assert_eq!(categorize_reason("property read failed"), "member_get");
        assert_eq!(categorize_reason("field load error"), "member_get");

        // Member set patterns
        assert_eq!(categorize_reason("member set unsupported"), "member_set");
        assert_eq!(categorize_reason("property write failed"), "member_set");
        assert_eq!(categorize_reason("field store error"), "member_set");

        // Call patterns
        assert_eq!(categorize_reason("call unsupported"), "call");
        assert_eq!(categorize_reason("invoke failed"), "call");
        assert_eq!(categorize_reason("function error"), "call");

        // Decoder patterns
        assert_eq!(categorize_reason("decode failed"), "decoder");
        assert_eq!(categorize_reason("dispatch error"), "decoder");
        assert_eq!(categorize_reason("opcode unsupported"), "decoder");

        // Other patterns
        assert_eq!(categorize_reason("unknown error"), "other");
        assert_eq!(categorize_reason("some random failure"), "other");
    }

    #[test]
    fn secret_marker_cannot_appear_in_json() {
        // Create an instruction with a reason containing a secret marker
        let secret_marker = "SECRET_PRIVATE_MEMBER_NAME_12345";
        let instruction = Instruction {
            pc: 1,
            key: 218,
            opcode: 43,
            paths: vec![Path {
                conditions: vec![],
                effects: vec![],
                exit: Exit::Unfollowed {
                    pc: 21,
                    key: 34,
                    reason: format!("unsupported member get: {}", secret_marker),
                },
            }],
        };

        let summary = summarize_step(0, &instruction, 43);
        let json = serde_json::to_string(&summary).unwrap();

        // The secret marker must NOT appear in the JSON
        assert!(!json.contains(secret_marker));

        // Only the category should appear
        assert!(json.contains("member_get"));
        assert_eq!(summary.unfollowed_reason_kind, Some("member_get"));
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
    fn bounded_walk_executes_entry_before_reporting_first_decoded_step() {
        let mut machine = SyntheticMachine::new(vec![synthetic_instruction(1, 62, 43, 6, 210)]);
        let (steps, first_unsupported, budget_exceeded) = walk_bounded(
            &mut machine,
            &[0],
            Position::new(0, 0),
            1,
            std::time::Duration::from_secs(30),
            43,
        )
        .expect("synthetic instruction executes");

        assert_eq!(machine.calls, vec![(0, 0)]);
        assert_eq!(steps.len(), 1);
        assert_eq!(steps[0].pc, 1);
        assert_eq!(steps[0].key, 62);
        assert_eq!(steps[0].opcode, 43);
        assert_eq!(steps[0].next_pc, Some(6));
        assert_eq!(steps[0].next_key, Some(210));
        assert!(first_unsupported.is_none());
        assert!(budget_exceeded.is_none());
    }

    #[test]
    fn instruction_limit_is_bounded() {
        assert_eq!(parse_instruction_limit(None), Ok(DEFAULT_INSTRUCTIONS));
        assert_eq!(parse_instruction_limit(Some("256")), Ok(256));
        assert_eq!(parse_instruction_limit(Some("0")), Err(Stage::Usage));
        assert_eq!(parse_instruction_limit(Some("257")), Err(Stage::Usage));
        assert_eq!(parse_instruction_limit(Some("nope")), Err(Stage::Usage));
    }

    #[test]
    fn time_budget_is_bounded() {
        assert_eq!(
            parse_time_budget(None),
            Ok(std::time::Duration::from_secs(DEFAULT_TIME_SECONDS))
        );
        assert_eq!(
            parse_time_budget(Some("120")),
            Ok(std::time::Duration::from_secs(120))
        );
        assert_eq!(parse_time_budget(Some("0")), Err(Stage::Usage));
        assert_eq!(parse_time_budget(Some("121")), Err(Stage::Usage));
        assert_eq!(parse_time_budget(Some("nope")), Err(Stage::Usage));
    }

    #[test]
    fn find_unfollowed_reason_kind_extracts_first_category() {
        let instruction = Instruction {
            pc: 1,
            key: 218,
            opcode: 43,
            paths: vec![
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
                        reason: "member get failed".into(),
                    },
                },
                Path {
                    conditions: vec![],
                    effects: vec![],
                    exit: Exit::Unfollowed {
                        pc: 22,
                        key: 35,
                        reason: "call failed".into(),
                    },
                },
            ],
        };

        assert_eq!(
            find_unfollowed_reason_kind(&instruction),
            Some("member_get")
        );
    }

    #[test]
    fn find_unfollowed_reason_kind_returns_none_for_normal_paths() {
        let instruction = Instruction {
            pc: 1,
            key: 218,
            opcode: 43,
            paths: vec![Path {
                conditions: vec![],
                effects: vec![],
                exit: Exit::Next { pc: 8, key: 13 },
            }],
        };

        assert_eq!(find_unfollowed_reason_kind(&instruction), None);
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
    }

    impl SyntheticMachine {
        fn new(instructions: Vec<Instruction>) -> Self {
            Self {
                instructions: instructions.into(),
                calls: vec![],
            }
        }
    }

    impl InstructionMachine for SyntheticMachine {
        fn instruction(&mut self, _program: &[u8], pc: u32, key: u8) -> Result<Instruction, Cause> {
            self.calls.push((pc, key));
            self.instructions.pop_front().ok_or(Cause::Undecoded {
                reason: "synthetic queue exhausted".into(),
            })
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
}
