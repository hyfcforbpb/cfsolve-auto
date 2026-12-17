# Independent Core Recovery Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Restore a clean native base and prove the current g-generation payload with an owned, demand-driven backward data-flow rather than upstream fixes or online patch guessing.

**Architecture:** Reset the unproductive forward-alias experiment, then trace only values proven to reach `send` back through local definitions, encoder calls, timer arguments, object creation and ordered writes. Profile-drift recovery and automatic publishing are separate follow-up projects; this plan implements the first core-evolution incident and its reusable evidence discipline.

**Tech Stack:** Rust/Oxc, existing native PyO3 wheel, Python maintenance canary, GitHub Actions.

**Spec:** `docs/superpowers/specs/2026-12-17-independent-recovery-architecture-design.md`

## Global Constraints

- No upstream fix is required; recovery uses local evidence and owned native code.
- Production stays native/browser-free and Stable/Release state does not change.
- Preserve Tasks 1–3, `EncodedBody`, binary request bodies and safe canary categories from `fe3061f`.
- No raw AO3/BuyTea scripts, names, cookies, tokens, bodies or private captures in Git/artifacts.
- No global union-all, arbitrary member-encoder origin or largest-field-count selection.
- Full CI and independent review precede one milestone canary; no per-hypothesis online runs.
- Partial extraction, wheel builds and CI are not clearance or Stable acceptance.

## Review Focus

- Multiple senders or two complete origins must remain ambiguous, never merge by variable name (Task 2 negative matrix).
- A callback with more declared parameters than timer arguments binds only supplied positions (Task 2 comprehensive fixture).
- Local overwrites and unrelated member calls must not change the reaching definition selected by backward tracing (Task 2 negatives).
- Existing ObjectExpression payloads and direct `send(encode(payload))` must keep their old behavior (Task 3 regression run).
- The canary must distinguish clearance from the next exact unsupported boundary without leaking raw errors (Task 4).

---

### Task 1: Reset the rejected experiment and preserve evidence

**Files:**
- Restore from `fe3061f`: `src/challenge/program.rs`, `src/challenge/source.rs`, `src/stage2/payload/recover.rs`, `tools/profile_lab/native_buytea_canary.py`, `tests/profile_lab/test_native_buytea_canary.py`.
- Delete: `src/challenge/program/setter.rs`.
- Local only: `.agents/recovery/forward-payload-experiment.diff`.

**Interfaces:**
- Consumes: known-safe `fe3061f` Task 1–3/binary/canary behavior.
- Produces: a clean base for backward recovery; no production feature change.

- [ ] Save the experiment diff under `.agents/recovery/`, outside tracked artifacts.
- [ ] Restore the scoped files and delete only `program/setter.rs`; leave unrelated worktree changes untouched.
- [ ] Commit the revert with the real reason: no eligible template and excessive forward aliases. Do not run a new canary for the reset itself.

### Task 2: Comprehensive backward-flow fixture and negative matrix

**Files:**
- Create: `src/challenge/program/backward.rs` with fixtures/tests and a no-op `BackwardTemplates` that returns no candidates so RED is behavioral rather than a compile error.
- Modify: `src/challenge/program.rs` only to register the test module if needed.

**Interfaces:**
- Produces: `BackwardTemplates::finish(...) -> (Vec<Result<Vec<Field>>>, FlowDiagnostics)` and fixed counters `send_anchors`, `complete`, `ambiguous`, `unsupported`.

- [ ] Write one comprehensive fixture: member-owned factory slot1/slot6 plus transparent helper; 24 ordered fields; timer callback with eight parameters but two supplied values; member encoder; local wrapper; `send(local)`.
- [ ] Add direct-send/ObjectExpression regression fixtures and negatives for two complete origins, missing timer payload, dynamic keys, unrelated member calls, overwrites, nontransparent wrappers and factory mismatch.
- [ ] Push tests once and confirm the expected focused RED on GitHub; do not run an online canary.
- [ ] Commit tests separately so the subsequent implementation diff is reviewable.

### Task 3: Demand-driven backward payload recovery

**Files:**
- Create: `src/challenge/program/backward.rs` production implementation.
- Modify: `src/challenge/program.rs` to run the backward second pass after `Components::collect`, append backward candidates to `Components.templates`, and call `candidates::exactly_one` only after both paths are combined (never replace literal candidates).
- Modify: `src/challenge/source.rs` only to expose the existing challenge-option predicate needed by write validation.

**Interfaces:**
- Consumes: existing `Field::parse`, `payload_fields`, `source::is_payload_template` and `candidates::exactly_one`.
- Produces: backward template candidates, `FlowDiagnostics`, and local `FactoryId(root + static path)` / `Callable` function/arrow metadata; no global object equivalence classes.

- [ ] Implement send anchors and reaching definitions for direct and local sends.
- [ ] Trace encoded values through exact copy/wrapper/encoder edges; then callback/callsite and timeout positions to unique slot1 creation.
- [ ] Attach only writes on the selected slice; preserve first field position/last value, factory identity, challenge-option read and `>20` distinct fields.
- [ ] Preserve multiple call contexts and reject multiple complete origins with `candidates::exactly_one`.
- [ ] Run the complete GitHub Cargo, Clippy and Python 3.10–3.13 matrix once; fix evidenced compile/test issues without online requests.
- [ ] Commit the coherent implementation and obtain an independent correctness/security review.

### Task 4: One milestone native canary and truthful next state

**Files:**
- Modify only if independently evidenced: `tools/profile_lab/native_buytea_canary.py` and its tests for safe fixed-stage parsing.
- Update: `docs/STATUS.md` and `.agents/sdd/ao3-g-handoff/progress.md` with exact run IDs and limits.

**Interfaces:**
- Consumes: reviewed candidate SHA and its newly built Ubuntu wheel.
- Produces: clearance/get_cleared or the next exact unsupported boundary; no success inference from extraction.

- [ ] Run one authorized canary against only `https://challenge.buytea.xyz/resources/js-protected`.
- [ ] If cleared, validate nonempty clearance and a 2xx nonempty ordinary same-origin `get_cleared` response; otherwise record the exact fixed-stage failure.
- [ ] If another structure blocks progress, write a separate small incident spec instead of patching this plan further. If cleared, schedule normal-Chrome acceptance and fresh negative control before any Stable decision.
- [ ] Update documentation truthfully and commit the reviewed evidence/state only.
