//! Replays one captured dispatch entry without network access or static VM recovery.
//!
//! `cargo run --example captured_replay -- <semantic.json> <captured-ast-spans.json>`
//!
//! The semantic sidecar supplies the evidence, raw/decoded source, program, and full function-span
//! paths and hashes. The separate mapped-span document supplies the reviewed role/handler mapping.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

use anyhow::{bail, ensure, Context, Result};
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
    opcode: u8,
    next: Vec<Next>,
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
        opcode: entry.opcode,
        next: Vec::new(),
        layout: output_layout(&layout),
        failure: None,
    };
    let outcome = source
        .machine_from_captured(&captured, &program)
        .and_then(|machine| {
            machine
                .instruction(&program, entry.position.pc, entry.position.key)
                .map_err(|error| anyhow::anyhow!(error))
        });
    match outcome {
        Ok(instruction) => {
            report.opcode = instruction.opcode;
            let mut next = BTreeSet::new();
            for path in &instruction.paths {
                if let Some(position) = path.exit.continues_at() {
                    next.insert((position.pc, position.key));
                }
                if let Exit::Unfollowed { reason, .. } = &path.exit {
                    report.failure.get_or_insert_with(|| bounded(reason));
                }
            }
            report.next = next
                .into_iter()
                .take(MAX_NEXT)
                .map(|(pc, key)| Next { pc, key })
                .collect();
        }
        Err(error) => report.failure = Some(bounded(&format!("{error:#}"))),
    }
    println!("{}", serde_json::to_string(&report)?);
    if report.failure.is_some() {
        bail!("captured replay failed")
    }
    Ok(())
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
