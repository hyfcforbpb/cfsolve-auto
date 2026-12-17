# g-generation Structure Export Implementation Plan

**Superseded before implementation:** replaced by the user's real AO3 g-generation handoff; no code from this plan is retained.

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Export one bounded, normalized AST dependency-closure report from the real Cloudflare g-generation capture without exposing raw challenge material.

**Architecture:** Oxc serializes relevant AST on the GitHub runner; Rust replaces identifiers/strings and strips source metadata, then Python independently validates the schema and placeholders before an explicit failure-only artifact upload. The report informs a later g-VM design and does not alter solving behavior.

**Tech Stack:** Rust/Oxc `serialize`, serde_json, Python 3.10+, GitHub Actions.

**Spec:** `docs/superpowers/specs/2026-12-17-g-structure-export-design.md`

## Global Constraints

- All tests, Cargo/Clippy, wheel builds, browser captures and live execution run on GitHub Actions, not the Windows workstation.
- Raw HTML, JavaScript, URLs, Cookies, challenge bodies, CA keys and browser profiles never leave the runner's deleted temporary capture.
- Maximum 24 dependency declarations, BFS depth 2, 16 MiB, AST depth 256 and 400,000 AST nodes.
- Only `id_N`/`str_N` dynamic placeholders survive; AST `type`, `kind`, `operator`, numeric and boolean semantics survive.
- Default CLI emits no analysis. Production gains no browser dependency, solver behavior change, answers, stable Profile or Release.

## Review Focus

- Canary identifiers, string literals, comments, source text and spans must be absent from serialized output; cover this in Task 1 sanitization tests.
- Constructor class and direct run helpers must precede deeper dependencies; cover this in Task 1 BFS tests.
- Missing old runner plus four-argument constructor gates report generation; cover old/new/no-constructor cases in Task 1.
- Extra files, invalid schemas, oversized/deep reports and non-placeholder dynamic strings must fail closed; cover this in Task 2 validation tests.
- Capture failure must still preserve its original error and upload only the explicit sanitized analysis directory; cover this in Task 2 workflow tests and Task 3 real evidence.

---

### Task 1: Rust normalized AST report

**Files:**
- Create: `src/vm/g_report.rs`
- Modify: `src/vm.rs`, `src/capture/sessions.rs`, `Cargo.toml`
- Test inside: `src/vm/g_report.rs` and existing session tests if required

**Interfaces:**
- Consumes: existing `Source`, `Script`, Oxc AST/semantic declarations and `runner_name`.
- Produces: `pub(crate) fn analysis_for_original(original: &str) -> Option<serde_json::Value>`.
- Produces: `g-analysis.json` beside a failed raw session only when the old runner is absent and four-argument construction exists.

- [ ] **Step 1: Write failing Rust tests** for canary removal, numeric/boolean/operator preservation, dependency order, depth/count limits and old/new/no-constructor gating.
- [ ] **Step 2: Push the tests to GitHub and confirm focused RED before implementation.**
- [ ] **Step 3: Implement Oxc serialization, BFS dependency collection, recursive normalization and bounded best-effort session output.**
- [ ] **Step 4: Run full GitHub Cargo tests and Clippy; verify GREEN.**
- [ ] **Step 5: Commit only the scoped Rust changes.**

### Task 2: Python validation and failure-only artifact

**Files:**
- Modify: `tools/profile_lab/normal_chrome.py`
- Modify: `tests/profile_lab/test_normal_chrome.py`
- Modify: `.github/workflows/chrome-clean-capture.yml`
- Modify: `tests/profile_lab/test_chrome_clean_workflow.py`

**Interfaces:**
- Consumes: Task 1 `sessions/session-*/g-analysis.json`.
- Produces: `run_candidate(..., analysis_out: str | Path | None = None)` and CLI `--analysis-out`.
- Produces: failure-only `g-analysis-<runner>-<protocol>-<run>-<attempt>` artifact from the explicit directory.

- [ ] **Step 1: Write failing Python/workflow tests** for valid export, default no-output, canary/schema/size/depth/node/extra-file rejection and failure-only upload.
- [ ] **Step 2: Run the offline GitHub gate and confirm RED before implementation.**
- [ ] **Step 3: Implement recursive second-layer validation, bounded export and workflow wiring without changing candidate filenames or success behavior.**
- [ ] **Step 4: Run the offline GitHub gate and full Python matrix; verify GREEN.**
- [ ] **Step 5: Commit only the scoped Python/workflow changes.**

### Task 3: Real sanitized export

**Files:**
- Modify after evidence only: `docs/STATUS.md` and the new local analysis notes under `.agents`.

**Interfaces:**
- Consumes: Tasks 1–2 at one reviewed commit and a newly built Ubuntu wheel.
- Produces: one downloaded `g-analysis/v1` JSON used by the later VM design.

- [ ] **Step 1: Run full integrated GitHub CI, then one authorized normal-Chrome ChallengePage capture with `--analysis-out`.**
- [ ] **Step 2: Require the expected known extraction failure plus a successful sanitized analysis artifact; never require or claim native acceptance from this spike.**
- [ ] **Step 3: Download only the sanitized artifact, independently inspect schema/placeholders/counts and record no raw residue.**
- [ ] **Step 4: Record the artifact's structural findings and the remaining g-VM design boundary in `docs/STATUS.md`; do not promote or publish.**
