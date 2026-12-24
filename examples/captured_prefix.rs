//! Offline maintenance proof for the real 13-step captured initialization prefix.
//!
//! `cargo run --example captured_prefix -- <captured-prefix-13.json> [--json report.json]`
//!
//! The input descriptors identify private local artifacts. The report contains only hashes,
//! spans, counts, and proof booleans: never source, initial-call text, secrets, or payloads.
//! No static VM recovery, network request, continuous-replay claim, or clearance claim is made.

use std::path::{Path, PathBuf};
use std::process::ExitCode;

use anyhow::{Context, Result, bail, ensure};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use cfsolve::challenge::installed;
use cfsolve::challenge::program::{CapturedInitializeKey, PreparedSession};
use cfsolve::script::Source;
use cfsolve::vm::{CapturedDefinition, CapturedPrefix};
use oxc::allocator::Allocator;
use oxc::ast::ast::{CallExpression, Expression};
use oxc::ast_visit::{Visit, walk};
use oxc::parser::Parser;
use oxc::span::SourceType;
use serde_json::Value as Json;
use sha2::{Digest, Sha256};
use url::Url;

const REAL_STEPS: usize = 13;
const REAL_PREFIX_SHA256: &str = "6b32bade2b3edb969093d8bcb2f60d4e054f18eb432265dec1be62717348eb83";
const PAGE_URL: &str = "https://challenge.buytea.xyz/resources/js-protected";

fn main() -> ExitCode {
    let arguments: Vec<String> = std::env::args().skip(1).collect();
    let Some(prefix_path) = arguments.first() else {
        eprintln!("usage: captured_prefix <prefix.json> [--json report.json]");
        return ExitCode::FAILURE;
    };
    let report_path = arguments
        .iter()
        .position(|argument| argument == "--json")
        .and_then(|index| arguments.get(index + 1))
        .map(PathBuf::from);
    match prove(prefix_path) {
        Ok(report) => {
            let text = match serde_json::to_string_pretty(&report) {
                Ok(text) => format!("{text}\n"),
                Err(error) => {
                    eprintln!("captured_prefix report serialization failed: {error}");
                    return ExitCode::FAILURE;
                }
            };
            if let Some(path) = report_path
                && let Err(error) = write_report(&path, &text)
            {
                eprintln!("captured_prefix report write failed: {error:#}");
                return ExitCode::FAILURE;
            }
            print!("{text}");
            ExitCode::SUCCESS
        }
        Err(error) => {
            eprintln!("captured_prefix private diagnostic: {error:#}");
            let failure = public_failure(&error);
            let stage = if failure.starts_with("captured_prefix_") {
                "captured-prefix-validation"
            } else {
                "captured-prefix-proof"
            };
            let report = serde_json::json!({
                "schema": "captured-prefix-prepared-proof-v1",
                "status": "FAIL",
                "proof": "captured-prefix-to-prepared-session",
                "mode": "captured-prefix",
                "continuous": false,
                "online": false,
                "clearanceClaim": false,
                "prefixSha256": REAL_PREFIX_SHA256,
                "failureStage": stage,
                "failure": failure,
            });
            let text = match serde_json::to_string_pretty(&report) {
                Ok(text) => format!("{text}\n"),
                Err(error) => {
                    eprintln!("captured_prefix failure report serialization failed: {error}");
                    return ExitCode::FAILURE;
                }
            };
            if let Some(path) = report_path
                && let Err(error) = write_report(&path, &text)
            {
                eprintln!("captured_prefix failure report write failed: {error:#}");
                return ExitCode::FAILURE;
            }
            print!("{text}");
            ExitCode::FAILURE
        }
    }
}

fn prove(prefix_path: &str) -> Result<Json> {
    let prefix_bytes = std::fs::read(prefix_path).context("reading captured prefix")?;
    let prefix_sha256 = hex(&prefix_bytes);
    ensure!(
        prefix_sha256 == REAL_PREFIX_SHA256,
        "captured_prefix_identity: manifest identity mismatch"
    );
    let sequence: Json = serde_json::from_slice(&prefix_bytes)?;
    let steps = sequence["steps"]
        .as_array()
        .context("captured prefix steps")?;
    ensure!(sequence["schema"] == "captured-prefix-v1", "prefix schema");
    ensure!(sequence["mode"] == "captured-prefix", "prefix mode");
    ensure!(sequence["continuous"] == false, "prefix continuity claim");
    ensure!(
        sequence["requestedSteps"] == REAL_STEPS,
        "requested step contract"
    );
    ensure!(
        sequence["capturedSteps"] == REAL_STEPS,
        "captured step contract"
    );
    ensure!(sequence["complete"] == true, "prefix completeness");
    ensure!(steps.len() == REAL_STEPS, "actual step count");
    ensure!(
        sequence["errors"].as_array().is_some_and(Vec::is_empty),
        "prefix errors must be empty"
    );

    let program = read_artifact(&sequence["program"])?;
    let program_sha256 = hex(&program);
    let first_semantic: Json = serde_json::from_slice(&read_artifact(&steps[0]["semantic"])?)?;
    let raw = String::from_utf8(read_artifact(&first_semantic["sources"]["raw"])?)?;
    let decoded = String::from_utf8(read_artifact(&first_semantic["sources"]["decoded"])?)?;
    let source_sha256 = hex(decoded.as_bytes());
    ensure!(
        sequence["sourceSha256"] == source_sha256,
        "decoded source identity"
    );
    let functions: Json =
        serde_json::from_slice(&read_artifact(&first_semantic["sources"]["functionSpans"])?)?;
    let source = Source::try_new_captured(&decoded)?;
    ensure!(source.machine().is_err(), "captured-only source fallback");

    let mut definitions = Vec::with_capacity(REAL_STEPS);
    for (seq, step) in steps.iter().enumerate() {
        ensure!(step["seq"] == seq, "step sequence at {seq}");
        let semantic: Json = serde_json::from_slice(&read_artifact(&step["semantic"])?)?;
        ensure!(
            semantic["schema"] == "captured-session-semantics-v2",
            "semantic schema"
        );
        ensure!(
            semantic["evidence"] == step["capture"],
            "capture binding at {seq}"
        );
        ensure!(
            semantic["program"] == sequence["program"],
            "program binding at {seq}"
        );
        ensure!(
            semantic["sources"] == first_semantic["sources"],
            "source binding at {seq}"
        );
        let capture: Json = serde_json::from_slice(&read_artifact(&step["capture"])?)?;
        let mapped: Json = serde_json::from_slice(&read_artifact(&step["mapped"])?)?;
        let captured = CapturedDefinition::from_json(&source, &raw, &capture, &mapped, &functions)
            .with_context(|| format!("binding captured step {seq}"))?;
        let entry = captured.entry();
        ensure!(
            entry.position.pc == step["entry"]["pc"].as_u64().context("entry pc")? as u32
                && entry.position.key
                    == step["entry"]["inputKey"].as_u64().context("entry key")? as u8
                && entry.opcode == step["opcode"].as_u64().context("opcode")? as u8,
            "captured entry mismatch at {seq}"
        );
        definitions.push(captured);
    }

    let prefix = CapturedPrefix::from_steps(definitions)?;
    ensure!(!prefix.continuous(), "prefix continuity claim");
    let validation = PreparedSession::validate_captured_prefix(&source, &prefix, &program)?;
    ensure!(validation.full_listing_ready(), "Listing is not ready");
    ensure!(!validation.continuous(), "Listing continuity claim");
    let listing = validation.listing().context("validated Listing")?;
    ensure!(listing.failures.is_empty(), "Listing has failures");
    let main_steps = prefix
        .steps()
        .iter()
        .filter(|step| listing.instructions.contains_key(&step.entry().position.pc))
        .count();
    ensure!(main_steps == REAL_STEPS, "Listing main-step count");
    let auxiliary_instructions = listing.instructions.len() - main_steps;
    let auxiliary_closures = listing.functions.len() - 1;
    ensure!(
        listing
            .instructions
            .values()
            .all(|instruction| instruction.paths.len() == 1),
        "Listing paths are not concrete"
    );

    let initialize_key = discover_initialize_key(&decoded, &program)?;
    let bound = CapturedInitializeKey::bind(&source, initialize_key.text(), &program)?;
    ensure!(
        bound.span == initialize_key.span,
        "initial-call span changed"
    );
    let page = Url::parse(PAGE_URL)?;
    let prepared =
        PreparedSession::try_new_with_prefix(&source, &page, &program, &initialize_key, &prefix)?;
    let target = prepared.program().key_transform.clone();
    let installation = installed::read_captured_prefix(&source, &program, &target, &prefix)?;
    ensure!(installation.built.len() == 1, "installed target count");
    ensure!(
        installation.target_rejection.is_none(),
        "installed target rejection"
    );
    let built = &installation.built[&target];
    ensure!(
        built.secret == prepared.program().installed.built[&target].secret,
        "installation/PreparedSession transform mismatch"
    );
    ensure!(
        installation.diagnostics.failures_total == 0,
        "installation failures"
    );
    ensure!(
        installation.diagnostics.instructions_total >= main_steps,
        "installation main-step count"
    );
    ensure!(
        installation.diagnostics.program_bytes == program.len(),
        "installation program length"
    );
    ensure!(source.machine().is_err(), "static source machine was used");

    Ok(serde_json::json!({
        "schema": "captured-prefix-prepared-proof-v1",
        "status": "PASS",
        "proof": "captured-prefix-to-prepared-session",
        "mode": "captured-prefix",
        "continuous": false,
        "online": false,
        "clearanceClaim": false,
        "prefixSha256": prefix_sha256,
        "sourceSha256": source_sha256,
        "program": { "bytes": program.len(), "sha256": program_sha256 },
        "steps": REAL_STEPS,
        "listing": {
            "instructions": listing.instructions.len(),
            "mainSteps": main_steps,
            "auxiliaryInstructions": auxiliary_instructions,
            "functions": listing.functions.len(),
            "auxiliaryClosures": auxiliary_closures,
            "failures": listing.failures.len(),
            "singlePathInstructions": listing.instructions.values().filter(|instruction| instruction.paths.len() == 1).count(),
            "fullListingReady": validation.full_listing_ready(),
        },
        "initialCall": {
            "span": { "start": initialize_key.span.start, "end": initialize_key.span.end },
            "textBytes": initialize_key.text().len(),
            "textSha256": hex(initialize_key.text().as_bytes()),
            "programSha256": program_sha256,
            "exactSourceBinding": true,
        },
        "installation": {
            "builtTargets": installation.built.len(),
            "targetSha256": hex(target.as_bytes()),
            "probeBuiltTarget": true,
            "samePreparedSecret": true,
            "instructions": installation.diagnostics.instructions_total,
            "mainSteps": main_steps,
            "auxiliaryInstructions": installation.diagnostics.instructions_total - main_steps,
            "initializationInstructions": installation.diagnostics.initialization_instructions,
            "failures": installation.diagnostics.failures_total,
            "programFnv1a64": format!("{:016x}", installation.diagnostics.program_fnv1a64),
        },
        "preparedSession": {
            "constructed": true,
            "payloadTemplateFields": prepared.program().payload_fields.len(),
            "capturedSourceOnly": source.machine().is_err(),
        },
    }))
}

struct InitializeCalls<'source> {
    source: &'source str,
    program: &'source [u8],
    found: Vec<CapturedInitializeKey>,
}

impl<'ast> Visit<'ast> for InitializeCalls<'_> {
    fn visit_call_expression(&mut self, call: &CallExpression<'ast>) {
        let literal = call
            .arguments
            .first()
            .and_then(oxc::ast::ast::Argument::as_expression)
            .map(Expression::without_parentheses)
            .and_then(|expression| match expression {
                Expression::StringLiteral(literal) => literal.value.as_str(),
                _ => None,
            });
        if literal
            .and_then(|literal| STANDARD.decode(literal.trim()).ok())
            .is_some_and(|decoded| decoded == self.program)
        {
            let start = call.span.start as usize;
            let end = call.span.end as usize;
            self.found.push(CapturedInitializeKey {
                text: self.source[start..end].to_owned(),
                span: call.span,
                program_sha256: Sha256::digest(self.program).into(),
            });
        }
        walk::walk_call_expression(self, call);
    }
}

fn discover_initialize_key(decoded: &str, program: &[u8]) -> Result<CapturedInitializeKey> {
    let allocator = Allocator::new();
    let parsed = Parser::new(&allocator, decoded, SourceType::script()).parse();
    ensure!(
        parsed.diagnostics.is_empty(),
        "initial-call source parse failed"
    );
    let mut calls = InitializeCalls {
        source: decoded,
        program,
        found: Vec::new(),
    };
    calls.visit_program(&parsed.program);
    ensure!(
        calls.found.len() == 1,
        "initial-call program binding is missing or ambiguous: {}",
        calls.found.len()
    );
    let Some(bound) = calls.found.pop() else {
        bail!("initial-call binding missing");
    };
    Ok(bound)
}

fn read_artifact(descriptor: &Json) -> Result<Vec<u8>> {
    let path = required_path(descriptor)?;
    let bytes = std::fs::read(&path).with_context(|| format!("reading {}", path.display()))?;
    let expected_bytes = descriptor["bytes"]
        .as_u64()
        .context("artifact byte length")?;
    ensure!(
        bytes.len() as u64 == expected_bytes,
        "artifact length mismatch: {}",
        path.display()
    );
    let expected_sha256 = descriptor["sha256"].as_str().context("artifact SHA-256")?;
    ensure!(
        hex(&bytes) == expected_sha256,
        "artifact hash mismatch: {}",
        path.display()
    );
    Ok(bytes)
}

fn required_path(descriptor: &Json) -> Result<PathBuf> {
    let path = descriptor["path"].as_str().context("artifact path")?;
    ensure!(!path.is_empty(), "artifact path is empty");
    ensure!(
        !path.get(..2).is_some_and(|prefix| {
            prefix.eq_ignore_ascii_case("C:") || prefix.eq_ignore_ascii_case("D:")
        }),
        "artifact drive is forbidden"
    );
    Ok(Path::new(path).to_path_buf())
}

fn write_report(path: &Path, text: &str) -> Result<()> {
    let path_text = path.to_string_lossy();
    ensure!(
        !path_text.get(..2).is_some_and(|prefix| {
            prefix.eq_ignore_ascii_case("C:") || prefix.eq_ignore_ascii_case("D:")
        }),
        "report drive is forbidden"
    );
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    std::fs::write(path, text)?;
    Ok(())
}

fn hex(bytes: impl AsRef<[u8]>) -> String {
    Sha256::digest(bytes.as_ref())
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

fn public_failure(error: &anyhow::Error) -> String {
    error
        .chain()
        .find_map(|cause| {
            let text = cause.to_string();
            let code = text.split([' ', ':']).next()?;
            (code.starts_with("captured_prefix_")
                && code
                    .chars()
                    .all(|character| character.is_ascii_lowercase() || character == '_'))
            .then(|| code.to_owned())
        })
        .unwrap_or_else(|| "captured_prefix_proof_failed".into())
}

#[cfg(test)]
mod tests {
    use anyhow::anyhow;

    #[test]
    fn public_failure_omits_private_paths_parser_and_interpreter_details() {
        let private = "E:\\private\\capture.json secret parser interpreter detail";
        let error = anyhow!(private)
            .context("captured_prefix_missing_closure: no captured instruction at 31002:92");
        assert_eq!(
            super::public_failure(&error),
            "captured_prefix_missing_closure"
        );
        assert_eq!(
            super::public_failure(&anyhow!(private)),
            "captured_prefix_proof_failed"
        );
    }
}
