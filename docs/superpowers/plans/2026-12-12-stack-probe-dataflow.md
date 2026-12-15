# Stack Probe Dataflow Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Recover the live Error-stack probe and obtain a real native Turnstile demo token without hardcoded session answers.

**Architecture:** Extend stack recognition with construction-to-stack-to-record dataflow, then extend call-stack recovery for the observed forwarding IIFE. Validate offline before rebuilding and running the live native demo.

**Tech Stack:** Rust, VM analysis, Oxc AST, Cargo, Maturin, Python native wheel.

**Spec:** `docs/superpowers/specs/2026-12-12-stack-probe-dataflow-design.md`

## Global Constraints

- No probe-index or field-name hardcoding, no threshold reduction, no fake replay/stack/token.
- Preserve all existing probe recognition and stack-format tests.
- Use E-side Cargo/Rustup/cache/temp storage.
- Live success must be measured separately from tests and reported without exposing the token.

### Task 1: Stack Output Dataflow and Forwarder Recovery

**Files:** `src/stage2/probes/stack.rs`, `src/stage2/call_stack.rs`, focused tests in those modules or existing test fixtures, `docs/STATUS.md` after live verification.

- [ ] Add RED tests showing two non-header output fields where only the field fed by `.stack` is selected, and an IIFE-wrapped `Reflect.construct` forwarder whose stack geometry includes the anonymous forwarding frame.
- [ ] Implement the smallest structural recognition change. Reject ambiguity and unrelated fields; do not alter global vocabulary pairing.
- [ ] Implement exact forwarding-function resolution and reflected-frame accounting. Reject unsupported/ambiguous shapes instead of fabricating a stack.
- [ ] Run focused tests, full Cargo tests, and Clippy through the E-side runner.
- [ ] Commit as `fix: recover live stack probe dataflow`.
- [ ] Write `.superpowers/sdd/2026-12-12-stack-probe-dataflow/task-1-report.md` with RED/GREEN and remaining risks.

### Task 2: Independent Review and Live Native Verification

- [ ] Review the Task 1 diff for generic dataflow correctness, alias/argument safety, stack-frame fidelity, and absence of hardcoded answers.
- [ ] Fix confirmed Critical/Important findings with scoped RED-GREEN tests.
- [ ] Rebuild the unified wheel with `scripts/native-windows.ps1 -Task Wheel -Offline` and install it into a fresh E-side wheel-only environment.
- [ ] Run the public demo with `https://demo.turnstile.workers.dev/` and public sitekey `1x00000000000000000000AA`; report only outcome and whether a token exists.
- [ ] Update `docs/STATUS.md` with the exact live result and commit final evidence as `docs: record stack probe verification`.
