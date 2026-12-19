//! Maintenance-only native replay of a saved VM program.
//!
//! Raw decoded scripts and snapshots are command-line inputs, never fixtures.

use std::{env, fs, process::ExitCode};

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use cfsolve::script::Source;
use cfsolve::vm::{Cause, Exit, Path, Position};
use serde::{Deserialize, Deserializer, Serialize};
use sha2::{Digest, Sha256};

const MAX_INSTRUCTIONS: usize = 16;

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
    qab: u8,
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

#[derive(Debug, Eq, PartialEq, Serialize)]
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

#[derive(Serialize)]
struct InstructionSummary {
    index: usize,
    pc: u32,
    key: u8,
    opcode: u8,
    opcode_matches_chrome: bool,
    path_count: usize,
    paths: Vec<PathSummary>,
}

#[derive(Serialize)]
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
}

#[derive(Serialize)]
struct FailureSummary {
    stage: &'static str,
    pc: Option<u32>,
    key: Option<u8>,
    cause: Option<&'static str>,
    opcode: Option<u8>,
}

fn main() -> ExitCode {
    match replay() {
        Ok(summary) => {
            println!("{}", serde_json::to_string(&summary).unwrap());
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
    let (script_path, snapshot_path, limit) = arguments().map_err(simple_failure)?;
    let script = fs::read(&script_path).map_err(|_| simple_failure(Stage::ReadScript))?;
    let snapshot_text =
        fs::read_to_string(&snapshot_path).map_err(|_| simple_failure(Stage::ReadSnapshot))?;
    let snapshot: Snapshot =
        serde_json::from_str(&snapshot_text).map_err(|_| simple_failure(Stage::ReadSnapshot))?;
    let program = validate_artifacts(&script, &snapshot).map_err(simple_failure)?;
    let script_text = String::from_utf8(script).map_err(|_| simple_failure(Stage::SourceParse))?;
    let source = Source::try_new(&script_text).map_err(|_| simple_failure(Stage::SourceParse))?;
    let machine = source.machine().map_err(|_| simple_failure(Stage::Machine))?;
    let entry = machine.entry();
    if entry.key != snapshot.gbb_entry.qab {
        return Err(simple_failure(Stage::EntryKey));
    }

    let mut position = entry;
    let mut instructions = Vec::with_capacity(limit);
    for index in 0..limit {
        let instruction = machine
            .instruction(&program, position.pc, position.key)
            .map_err(|failure| instruction_failure(failure.pc, failure.key, failure.cause))?;
        let paths = path_summaries(&instruction.paths);
        let next = shared_continuation(&instruction.paths);
        instructions.push(InstructionSummary {
            index,
            pc: instruction.pc,
            key: instruction.key,
            opcode: instruction.opcode,
            opcode_matches_chrome: index == 0 && instruction.opcode == snapshot.first_opcode,
            path_count: paths.len(),
            paths,
        });
        let Some(next) = next else {
            break;
        };
        position = next;
    }

    Ok(ReplaySummary {
        source_sha256: snapshot.artifact.sha256,
        program_bytes: program.len(),
        program_fnv1a64: format!("{:016x}", fnv1a64(&program)),
        entry_pc: entry.pc,
        entry_key: entry.key,
        entry_key_matches_snapshot: true,
        expected_first_opcode: snapshot.first_opcode,
        requested_instructions: limit,
        decoded_instructions: instructions.len(),
        instructions,
    })
}

fn arguments() -> std::result::Result<(String, String, usize), Stage> {
    let arguments: Vec<String> = env::args().skip(1).collect();
    let (script, snapshot, limit) = match arguments.as_slice() {
        [script, snapshot] => (script, snapshot, None),
        [script, snapshot, count] => (script, snapshot, Some(count.as_str())),
        _ => {
            eprintln!("usage: native_replay <decoded-script.js> <snapshot.json> [N: 1..=16]");
            return Err(Stage::Usage);
        }
    };
    Ok((
        script.clone(),
        snapshot.clone(),
        parse_instruction_limit(limit)?,
    ))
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

fn validate_artifacts(
    script: &[u8],
    snapshot: &Snapshot,
) -> std::result::Result<Vec<u8>, Stage> {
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
    let [Path {
        exit: Exit::Next { pc, key },
        ..
    }] = paths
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
            pc: None,
            key: None,
            cause: None,
            opcode: None,
        },
    )
}

fn instruction_failure(pc: u32, key: u8, cause: Cause) -> (Stage, FailureSummary) {
    let (cause, opcode) = match cause {
        Cause::PastEnd => ("past_end", None),
        Cause::Undecoded { .. } => ("undecoded", None),
        Cause::NoHandler { opcode } => ("no_handler", Some(opcode)),
        Cause::Faults { opcode, .. } => ("faults", Some(opcode)),
        Cause::TooManyPaths { opcode, .. } => ("too_many_paths", Some(opcode)),
    };
    (
        Stage::Instruction,
        FailureSummary {
            stage: Stage::Instruction.label(),
            pc: Some(pc),
            key: Some(key),
            cause: Some(cause),
            opcode,
        },
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fnv1a64_matches_standard_check_value() {
        assert_eq!(fnv1a64(b"123456789"), 0x06c5572bb70f500f);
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

    fn synthetic_snapshot() -> Snapshot {
        Snapshot {
            artifact: Artifact {
                sha256: "b3cc0475bb78a5026098858e9889acf666d31062d513d303314eca31d36e72f2".into(),
                program_decoded_bytes: 1,
                program_fnv1a64: 0xcbf29ce484222325,
            },
            program_table_base64: "AA==".into(),
            gbb_entry: Entry { qab: 218 },
            first_opcode: 43,
        }
    }
}
