# ProfileLab Maintenance Capture Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Turn ProfileLab into a maintenance-only, offline-testable target registry, evidence validator, browser capture controller, and GitHub workflow while keeping the production package browser-free.

**Architecture:** All browser/orchestration code lives under `tools/profile-lab`, with lazy optional Playwright/native imports and protocols for offline fakes. Production `cfsolve_auto` receives only sanitized incident/bundle artifacts. Real native capture and live Cloudflare runs remain explicit opt-in and are reported as NOT_RUN until actually executed.

**Tech Stack:** Python 3.10+, asyncio, Playwright (maintenance-only), JSON Schema, existing ProfileBundle signing, GitHub Actions.

**Spec:** `README.md` and `tools/profile-lab/README.md`

## Global Constraints

- No browser import, driver, fallback, or runtime dependency may enter `python/cfsolve_auto` or production dependencies.
- Browser code exists only under `tools/profile-lab` and is invoked only by maintenance commands/workflows.
- Live targets require explicit authorization records and a positive token/cookie acceptance oracle plus a negative control; HTTP 200 alone is not proof.
- Browser, CaptureProxy, and native solver egress observations must be recorded; missing proof yields `INCONCLUSIVE`.
- Raw HTML, cookies, tokens, proxy credentials, CA keys, and challenge payloads must not enter logs, manifests, or ordinary test artifacts.
- Native capture and live runs require explicit opt-in and cannot be reported as passing until actually executed.
- Reuse the existing deterministic maintenance store and signed ProfileBundle implementation instead of duplicating them.

## Review Focus

- Missing or mismatched authorization must reject a target: Task 1 adds registry validation tests.
- A page that returns 200 without a challenge must not pass Canary: Task 1 adds positive/negative oracle tests.
- Egress mismatch or missing evidence must produce `INCONCLUSIVE`: Task 1 adds evidence tests.
- Browser crashes/timeouts must clean up driver/proxy processes and never leak secrets: Task 2 adds lifecycle and redaction tests.
- Production must remain browser-free even with ProfileLab installed: Task 3 adds import/dependency/workflow tests.
- Native extension absence must produce an explicit NOT_RUN capability result rather than a fake capture: Task 3 adds capability tests.

---

### Task 1: Authorized Target Registry and Evidence Oracle

**Files:**
- Create: `tools/profile_lab/__init__.py`, `tools/profile_lab/models.py`, `tools/profile_lab/registry.py`, `tools/profile_lab/evidence.py`
- Create: `tests/live/targets.example.json`, `tests/profile_lab/test_registry.py`, `tests/profile_lab/test_evidence.py`

**Interfaces:**
- Produces: `TargetRegistry.load(path)`, `Target`, `EvidenceSet`, `OracleResult` with `PASS`, `FAIL`, and `INCONCLUSIVE`; `evaluate_evidence(evidence) -> OracleResult`.

- [ ] **Step 1: Write registry/oracle tests**

Cover valid authorized registry loading; missing URL/authorization/challenge mode; duplicate targets; unsafe URLs; expired authorization; missing acceptance oracle; challenge absent despite HTTP 200; token/cookie acceptance; negative control unexpectedly passing; egress match/mismatch/missing; and ambiguous evidence returning INCONCLUSIVE. Include secret fields in fixtures and assert they never appear in serialized manifests/repr.

- [ ] **Step 2: Run tests and verify RED**

Run: `uv run pytest tests/profile_lab/test_registry.py tests/profile_lab/test_evidence.py -v`
Expected: FAIL because ProfileLab models/registry/evidence do not exist.

- [ ] **Step 3: Implement immutable registry and deterministic oracle**

Use frozen dataclasses and allowlisted JSON serialization. Validate HTTPS by default, explicit authorization and expiry, supported challenge types, and an independent acceptance check definition. Evidence evaluation requires observed challenge, accepted result, failing negative control, and matching observed egress; otherwise return a typed reason with no sensitive values.

- [ ] **Step 4: Run tests and verify GREEN**

Run: `uv run pytest tests/profile_lab/test_registry.py tests/profile_lab/test_evidence.py -v`
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add tools/profile_lab tests/profile_lab tests/live/targets.example.json
git commit -m "feat: add authorized profile lab evidence oracle"
```

### Task 2: Maintenance-Only Browser Capture Controller and Sanitized Manifests

**Files:**
- Create: `tools/profile_lab/driver.py`, `tools/profile_lab/runner.py`, `tools/profile_lab/manifest.py`, `tools/profile_lab/redaction.py`
- Test: `tests/profile_lab/test_runner.py`, `tests/profile_lab/test_manifest.py`, `tests/profile_lab/test_redaction.py`

**Interfaces:**
- Consumes: `Target` and `EvidenceSet` from Task 1.
- Produces: `BrowserDriver` async protocol, `ProfileLabRunner.capture(target) -> CaptureResult`, and sanitized `CaptureManifest` compatible with `manifest_schema.json`.

- [ ] **Step 1: Write controller and manifest tests**

Use a fake async driver to prove target navigation, bounded attempts, actual egress collection, positive/negative oracle execution, and evidence conversion. Simulate success, native error, browser crash, timeout, missing challenge, and driver cleanup failure. Verify all driver/proxy resources close, secrets are redacted, artifact SHA256 values are correct, and manifest data matches the existing schema's required fields.

- [ ] **Step 2: Run tests and verify RED**

Run: `uv run pytest tests/profile_lab/test_runner.py tests/profile_lab/test_manifest.py tests/profile_lab/test_redaction.py -v`
Expected: FAIL because controller/manifest support is missing.

- [ ] **Step 3: Implement lifecycle-safe controller and redaction**

Define the driver protocol and runner with injected clock/id factory, strict resource ownership, and no production imports. Provide an optional lazy Playwright driver factory that raises a clear capability error when unavailable. Emit only allowlisted manifest fields and redacted artifact metadata; never include raw cookie/token/proxy values or raw HTML in manifests.

- [ ] **Step 4: Run tests and verify GREEN**

Run: `uv run pytest tests/profile_lab/test_runner.py tests/profile_lab/test_manifest.py tests/profile_lab/test_redaction.py -v`
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add tools/profile_lab tests/profile_lab
git commit -m "feat: add lifecycle-safe profile lab capture controller"
```

### Task 3: Native Capture Capability, GitHub Workflow, and Validation Status

**Files:**
- Create: `tools/profile_lab/native_capture.py`, `tools/profile_lab/cli.py`, `tools/profile_lab/pyproject.toml`, `.github/workflows/profile-lab.yml`, `tests/profile_lab/test_native_capture.py`, `tests/profile_lab/test_workflow.py`
- Modify: `tools/profile-lab/README.md`, `docs/STATUS.md`

**Interfaces:**
- Produces: lazy native `CaptureProxy`/`generate_profile` adapter with explicit `UNAVAILABLE`/`NOT_RUN` results, `python -m profile_lab capture --target <id> --registry <path>`, GitHub maintenance-only workflow, and sanitized output suitable for later ProfileBundle signing.

- [ ] **Step 1: Write capability and workflow tests**

Verify missing native extension yields a typed unavailable result rather than an exception/fake profile; fake native capture generates only validated artifacts; CLI requires an authorized registry ID and emits redacted JSON; production dependency files do not include Playwright/ProfileLab; workflow uses full verified Action SHAs, runs only lab tests, and gates live capture on explicit authorized target configuration.

- [ ] **Step 2: Run tests and verify RED**

Run: `uv run pytest tests/profile_lab/test_native_capture.py tests/profile_lab/test_workflow.py -v`
Expected: FAIL because native adapter/workflow is missing.

- [ ] **Step 3: Implement native adapter, CLI, workflow, and status**

Keep all native imports lazy and maintenance-only. Reuse existing `TargetRegistry`, `ProfileLabRunner`, `CaptureManifest`, and signing models; do not implement or claim unattended live Cloudflare capture before it runs. The workflow uses the already verified checkout/setup-uv SHAs and a required aggregate result gate. Document exact offline coverage and native/live NOT_RUN status.

- [ ] **Step 4: Run complete ProfileLab and project tests**

Run: `uv run pytest tests/profile_lab -v`
Expected: PASS.
Run: `uv run pytest -v`
Expected: all tests pass.
Run optional live/native checks only if their real prerequisites exist; otherwise record exact NOT_RUN reasons.

- [ ] **Step 5: Commit**

```bash
git add tools .github/workflows/profile-lab.yml tests/profile_lab docs/STATUS.md
git commit -m "build: add maintenance-only profile lab workflow"
```

### Task 4: Independent ProfileLab Review and Evidence Update

**Files:**
- Modify only proven review findings and `docs/STATUS.md`.

- [ ] **Step 1: Review authorization, oracle logic, cleanup, secret redaction, native capability handling, workflow pinning, and production isolation.** Require file:line findings and reject unverifiable claims.
- [ ] **Step 2: Fix each confirmed Critical/Important finding with a failing regression test first, then rerun owning tests and the full suite.**
- [ ] **Step 3: Record exactly what is implemented, what offline tests prove, and what remains for real native/GitHub/Cloudflare validation.**
- [ ] **Step 4: Commit with message `docs: record profile lab verification status`.**
