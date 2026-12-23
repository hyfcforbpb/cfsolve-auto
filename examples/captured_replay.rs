//! Validates one captured dispatch entry without network access or static VM recovery.
//! The report is first-payload readiness evidence only; it never claims payload or clearance
//! success from a single-entry capture.
//!
//! `cargo run --example captured_replay -- <semantic.json> <captured-ast-spans.json>`
//!
//! The semantic sidecar supplies the evidence, raw/decoded source, program, and full function-span
//! paths and hashes. The separate mapped-span document supplies the reviewed role/handler mapping.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail, ensure};
use cfsolve::challenge::program::{CAPTURED_VALIDATION_REASON, PreparedSession};
use cfsolve::script::Source;
use cfsolve::vm::{CapturedDefinition, CapturedLayout, Exit};
use serde::Serialize;
use serde_json::Value as Json;
use sha2::{Digest, Sha256};

const USAGE: &str = "usage: captured_replay <semantic.json> <captured-ast-spans.json>";
const MAX_NEXT: usize = 8;
const MAX_FAILURE_CHARS: usize = 512;

#[derive(Serialize)]
struct Entry {
    pc: u32,
    input_key: u8,
}

#[derive(Serialize)]
struct Next {
    pc: u32,
    key: u8,
}

#[derive(Serialize)]
struct Layout {
    pc_field: String,
    key_field: String,
    program_field: String,
    cells_field: String,
    special_field: Option<String>,
    mask_field: Option<String>,
    pc: u8,
    key: u8,
    program: u8,
    cells: u8,
    special: Option<u8>,
}

#[derive(Serialize)]
struct Report {
    stage: &'static str,
    entry: Entry,
    decoder: Option<Next>,
    opcode: u8,
    next: Vec<Next>,
    next_total: usize,
    next_truncated: bool,
    full_listing_ready: bool,
    payload_ready: bool,
    readiness_reason: &'static str,
    outcome: &'static str,
    layout: Layout,
    failure: Option<String>,
}

fn main() -> Result<()> {
    let arguments: Vec<String> = std::env::args().skip(1).collect();
    let [semantic, mapped] = arguments.as_slice() else {
        bail!(USAGE)
    };
    let semantic: Json = serde_json::from_slice(&std::fs::read(semantic)?)?;
    ensure!(
        semantic["schema"] == "captured-session-semantics-v2",
        "semantic sidecar is not captured-session-semantics-v2"
    );
    let capture: Json = serde_json::from_slice(&read_artifact(&semantic["evidence"])?)?;
    let mapped: Json = serde_json::from_slice(&std::fs::read(mapped)?)?;
    let functions: Json =
        serde_json::from_slice(&read_artifact(&semantic["sources"]["functionSpans"])?)?;
    let raw = String::from_utf8(read_artifact(&semantic["sources"]["raw"])?)?;
    let decoded = String::from_utf8(read_artifact(&semantic["sources"]["decoded"])?)?;
    let program = read_artifact(&semantic["program"])?;
    let source = Source::try_new_captured(&decoded)?;
    let captured = CapturedDefinition::from_json(&source, &raw, &capture, &mapped, &functions)?;
    let entry = captured.entry();
    let layout = captured.layout().clone();
    let mut report = Report {
        stage: "captured-entry",
        entry: Entry {
            pc: entry.position.pc,
            input_key: entry.position.key,
        },
        decoder: None,
        opcode: entry.opcode,
        next: Vec::new(),
        next_total: 0,
        next_truncated: false,
        full_listing_ready: false,
        payload_ready: false,
        readiness_reason: CAPTURED_VALIDATION_REASON,
        outcome: "pending",
        layout: output_layout(&layout),
        failure: None,
    };
    let outcome = PreparedSession::validate_captured(&source, &captured, &program).map(|proof| {
        let decoder = proof.decoder();
        report.decoder = Some(Next {
            pc: decoder.pc,
            key: decoder.key,
        });
        report.full_listing_ready = proof.full_listing_ready();
        report.payload_ready = proof.payload_ready();
        report.readiness_reason = proof.reason();
        proof.instruction().clone()
    });
    match outcome {
        Ok(instruction) => apply_outcome(&mut report, instruction),
        Err(error) => {
            report.outcome = "failed";
            report.failure = Some(bounded(&format!("{error:#}")));
        }
    }
    println!("{}", serde_json::to_string(&report)?);
    if report.failure.is_some() {
        bail!("captured replay failed")
    }
    Ok(())
}

fn apply_outcome(report: &mut Report, instruction: cfsolve::vm::Instruction) {
    report.opcode = instruction.opcode;
    report.outcome = "proof";
    if instruction.paths.is_empty() {
        report.failure = Some("captured entry has no handler paths".into());
    }
    let mut next = BTreeSet::new();
    for path in &instruction.paths {
        if let Some(position) = path.exit.continues_at() {
            next.insert((position.pc, position.key));
        }
        match &path.exit {
            Exit::Unfollowed { reason, .. } => {
                report.failure.get_or_insert_with(|| bounded(reason));
            }
            Exit::Throw => {
                report
                    .failure
                    .get_or_insert_with(|| "captured handler path throws".into());
            }
            Exit::Next { .. } | Exit::Return => {}
        }
    }
    report.next_total = next.len();
    report.next_truncated = next.len() > MAX_NEXT;
    if report.next_truncated {
        report.failure.get_or_insert_with(|| {
            format!(
                "captured entry has {} next states, exceeding the bounded proof",
                next.len()
            )
        });
    }
    report.next = next
        .into_iter()
        .take(MAX_NEXT)
        .map(|(pc, key)| Next { pc, key })
        .collect();
    if report.failure.is_some() {
        report.outcome = "failed";
    }
}

fn output_layout(layout: &CapturedLayout) -> Layout {
    Layout {
        pc_field: layout.pc_field.clone(),
        key_field: layout.key_field.clone(),
        program_field: "da".into(),
        cells_field: "o".into(),
        special_field: layout.special_field.clone(),
        mask_field: layout.mask_field.clone(),
        pc: layout.pc,
        key: layout.key,
        program: layout.program,
        cells: layout.cells,
        special: layout.special,
    }
}

fn bounded(reason: &str) -> String {
    reason.chars().take(MAX_FAILURE_CHARS).collect()
}

fn read_artifact(descriptor: &Json) -> Result<Vec<u8>> {
    let path = required_path(descriptor)?;
    let bytes = std::fs::read(&path).with_context(|| format!("reading {}", path.display()))?;
    if let Some(expected) = descriptor["bytes"].as_u64() {
        ensure!(
            bytes.len() as u64 == expected,
            "{} has {} bytes, expected {expected}",
            path.display(),
            bytes.len()
        );
    }
    if let Some(expected) = descriptor["sha256"].as_str() {
        let actual = hex(&Sha256::digest(&bytes));
        ensure!(
            actual == expected,
            "{} has SHA-256 {actual}, expected {expected}",
            path.display()
        );
    }
    Ok(bytes)
}

fn required_path(descriptor: &Json) -> Result<PathBuf> {
    let path = descriptor["path"]
        .as_str()
        .context("artifact descriptor has no path")?;
    ensure!(!path.is_empty(), "artifact path is empty");
    Ok(Path::new(path).to_path_buf())
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

#[cfg(test)]
mod tests {
    use cfsolve::vm::{Instruction, Path};

    use super::*;

    fn report() -> Report {
        Report {
            stage: "captured-entry",
            entry: Entry {
                pc: 0,
                input_key: 0,
            },
            decoder: Some(Next { pc: 1, key: 2 }),
            opcode: 182,
            next: Vec::new(),
            next_total: 0,
            next_truncated: false,
            full_listing_ready: false,
            payload_ready: false,
            readiness_reason: CAPTURED_VALIDATION_REASON,
            outcome: "pending",
            layout: output_layout(&CapturedLayout {
                pc_field: "la".into(),
                key_field: "ka".into(),
                pc: 158,
                key: 200,
                program: 58,
                cells: 209,
                special_field: Some("N".into()),
                special: Some(235),
                mask_field: Some("j".into()),
            }),
            failure: None,
        }
    }

    fn instruction(paths: Vec<Exit>) -> Instruction {
        Instruction {
            pc: 0,
            key: 0,
            opcode: 182,
            paths: paths
                .into_iter()
                .map(|exit| Path {
                    conditions: Vec::new(),
                    effects: Vec::new(),
                    exit,
                })
                .collect(),
        }
    }

    #[test]
    fn throw_is_not_a_successful_proof() {
        let mut report = report();
        apply_outcome(&mut report, instruction(vec![Exit::Throw]));
        assert_eq!(report.outcome, "failed");
        assert!(report.failure.is_some());
    }

    #[test]
    fn truncated_next_states_are_not_a_successful_proof() {
        let exits = (0..=MAX_NEXT as u32)
            .map(|pc| Exit::Next { pc, key: 0 })
            .collect();
        let mut report = report();
        apply_outcome(&mut report, instruction(exits));
        assert_eq!(report.outcome, "failed");
        assert_eq!(report.next_total, MAX_NEXT + 1);
        assert!(report.next_truncated);
        assert_eq!(report.next.len(), MAX_NEXT);
        assert!(report.failure.is_some());
    }

    #[test]
    fn entry_proof_does_not_claim_first_payload_readiness() {
        let mut report = report();
        apply_outcome(&mut report, instruction(vec![Exit::Next { pc: 5, key: 2 }]));

        assert_eq!(report.outcome, "proof");
        assert!(!report.full_listing_ready);
        assert!(!report.payload_ready);
        assert!(report.readiness_reason.contains("complete prefix"));
        assert!(report.readiness_reason.contains("per-step snapshots"));
    }
}
