# Linearized Switch Flow Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Recover the real 24-field payload when deterministic flattened-switch execution order differs from source order.

**Architecture:** Add a focused recognizer for static-string `charCodeAt(counter++)` dispatchers. `Collector` visits recognized cases in execution order, so existing definitions, calls, creations and writes receive flow order without a second graph or generic CFG. Unrecognized/malformed dispatchers are rejected rather than interpreted lexically.

**Tech Stack:** Rust/Oxc, existing backward payload recovery, GitHub Actions CI and native wheel canary.

**Spec:** `docs/superpowers/specs/2026-12-18-linear-switch-flow-incident.md`

## Global Constraints

- Base is `b9419f9`; implementation baseline `980b40a` has full CI and independent Task 3 review.
- Preserve all linear backward-flow, ObjectExpression, direct-send, arrow and negative tests.
- Only static-string UTF-16 `charCodeAt` with a simple postfix identifier increment and unique integer cases is supported.
- No generic CFG, dynamic evaluation, global alias union or VM switch-handler changes.
- No raw AO3/BuyTea source, identifiers, challenge bodies, cookies, tokens or dynamic URLs in Git.
- Rust builds/tests/Clippy run on GitHub Actions; no local Rust toolchain or C-drive project caches.
- Full CI and independent review precede one milestone canary; no per-hypothesis online runs.
- Partial extraction, CI and wheel builds are not clearance or Stable acceptance.

## Review Focus

- Source-scrambled cases must produce execution-ordered definitions/writes (Task 1 comprehensive test).
- Duplicate/missing cases, repeated codes, dynamic strings and non-increment counters must reject safely (Task 1 parser negatives, Task 2 implementation).
- A nested `var alias = payload = factory[1]()` creation must retain its actual object identity (Task 1 comprehensive fixture).
- Independent dispatchers must not share order or object candidates (Task 1 ambiguity test).
- Existing linear and callback behavior must remain unchanged (Task 2 full regression matrix).

---

### Task 1: Comprehensive dispatcher RED and negative matrix

**Files:**
- Create: `src/challenge/program/flow_order.rs`
- Modify: `src/challenge/program.rs`
- Test: `src/challenge/program/flow_order.rs`
- Test: `src/challenge/program/backward.rs`

**Interfaces:**
- Produces: `pub(super) enum LinearDispatcher<'a> { NotDispatcher, Unsupported, Ordered(Vec<&'a SwitchCase<'a>>) }`
- Produces: `pub(super) fn linear_dispatch(statement: &'a WhileStatement<'a>) -> LinearDispatcher<'a>`
- Task 1 implements only a no-op recognizer returning `NotDispatcher`; `Collector` is unchanged.

- [ ] **Step 1: Write parser contract tests**
  - A three-case static dispatcher returns `Ordered` case labels in encoded order rather than source order.
  - Dynamic sequence, duplicate/missing labels, repeated encoded codes and non-postfix-increment counters return `Unsupported`.
  - Ordinary `while` and non-`charCodeAt` switches return `NotDispatcher`.

- [ ] **Step 2: Write the comprehensive 27-case backward fixture**
  - Rename all identifiers; keep the existing callback, member encoder and boolean-configured envelope wrapper.
  - Execution entries 0–2 are setup, entry 3 is `var alias = o = vm.factory[1]()`, entries 4–25 are 22 mixed direct/helper writes, entry 26 is the timer handoff.
  - Source cases are deliberately scrambled with timer before creation; the static string defines execution order 100 through 126.
  - Assert exactly one 24-field template ordered `f0..f23`, one send anchor and one complete candidate.
  - Repeating the complete fixture creates two independent origins and remains ambiguous.

- [ ] **Step 3: Run one GitHub behavioral RED**
  - Expected: parser positive and comprehensive recovery fail because the recognizer/ordered visitor is absent; ordinary unrelated tests remain green.
  - No BuyTea run.

- [ ] **Step 4: Commit tests and obtain independent fixture review**

```bash
git add src/challenge/program.rs src/challenge/program/flow_order.rs src/challenge/program/backward.rs
git commit -m "test: add linearized switch flow fixtures"
```

### Task 2: Execution-ordered dispatcher traversal

**Files:**
- Modify: `src/challenge/program/flow_order.rs`
- Modify: `src/challenge/program/backward.rs`

**Interfaces:**
- Consumes Task 1's `LinearDispatcher` and `linear_dispatch`.
- Adds `Collector::visit_while_statement`; `Ordered` cases are visited in their returned order.
- Adds a fixed integer `Graph.unsupported_dispatchers` count folded into `FlowDiagnostics.unsupported`.

- [ ] **Step 1: Implement the minimal recognizer**
  - Recognize `while (true)` with one switch and optional trailing `break`.
  - Require a static string, `.charCodeAt`, one postfix identifier `++`, unique integer cases, unique encoded codes, and a one-to-one case/code mapping.
  - Return `Unsupported` for malformed dispatcher-like shapes and `NotDispatcher` for unrelated loops.

- [ ] **Step 2: Visit cases in execution order**
  - Visit statements in order within each case.
  - A direct `continue` ends the case; a direct `return` terminates the dispatcher; do not walk the switch a second time.
  - Increment `unsupported_dispatchers` and collect no linear candidate for `Unsupported`.

- [ ] **Step 3: Run full GitHub CI**
  - Expected: all dispatcher and prior backward fixtures, Cargo, Clippy and Python 3.10–3.13 pass.
  - Fix only evidenced failures; no online canary.

- [ ] **Step 4: Commit and obtain independent SPEC/QUALITY review**

```bash
git add src/challenge/program/flow_order.rs src/challenge/program/backward.rs
git commit -m "fix: follow linearized switch execution order"
```

### Task 3: One milestone canary and honest boundary

**Files:**
- Update local ledger/report only; no production edits unless a new separately specified incident is required.

- [ ] **Step 1: Run one native canary on the reviewed commit**
  - Verify run `headSha` exactly matches the reviewed implementation.

- [ ] **Step 2: Classify the result**
  - Clearance requires the existing native oracle and subsequent nonempty same-origin cleared GET.
  - A new unsupported structure becomes a separate small incident, not another patch/canary loop.

- [ ] **Step 3: Record evidence**
  - Record run ID, commit, category/stage, artifact observations and whether clearance was actually established.
  - Do not promote Stable/Release/PyPI.
