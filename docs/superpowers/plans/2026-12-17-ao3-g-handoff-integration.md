# AO3 g-generation Handoff Integration Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Integrate the handoff's real switch-based g-VM path without regressions and obtain the listing evidence required for one correct key-transform fix.

**Architecture:** Selectively merge factory/delegated runner, switch handler metadata/arguments and constructor initialization into current APIs. Add a target-specific, name-free installation diagnostic and a fixed-target native GitHub canary; a later small plan implements only the evidenced key-transform branch.

**Tech Stack:** Rust/Oxc, existing native PyO3 wheel, Python maintenance CLI, GitHub Actions.

**Spec:** `docs/superpowers/specs/2026-12-17-ao3-g-handoff-integration-design.md`

## Global Constraints

- No whole-file overlay copy. Preserve `EncodedBody`, native bytes, arrow runner, runner diagnostics, reachable `Components`, `Machine::decode/ways` and `Way.fields`.
- No raw AO3 files/logs/programs/URLs/secrets in Git or public artifacts; no local builds/tests/browser/live target use.
- Exclude array dispatch, arrow handlers, `Traces`, setup skips, all-PC initialization, `/tmp` writes, debug source/name logging and payload-template heuristics.
- Arrow handler input fails explicitly. Constructor helper parameter swapping fails explicitly.
- Production remains native/browser-free; no answers, stable Profile or Release changes.
- Online targets are only `https://challenge.buytea.xyz/resources/turnstile`, `https://challenge.buytea.xyz/resources/js-protected` and `https://challenge.buytea.xyz/resources/interstitial`; AO3 is offline reference only.
- Independent Tasks 1, 4A (Rust diagnostics) and 4B (Python/workflow) may run in parallel with disjoint write scopes; Tasks 2–3 remain sequential. A combined RED may defer Task 1 runtime RED until any Task 4A compile-time RED is resolved.

## Review Focus

- Similar non-runner IIFEs and delegated functions must not become ambiguous runners; Task 1 tests valid/invalid factory/delegation and preserves direct function/arrow cases.
- Old single-argument switch handlers and new numeric arguments/fall-through must coexist with identical slot/fallback order; Task 2 tests both interpreter paths and malformed arguments.
- Constructor helpers must write the actual PC/key parameters without swallowing other constructor effects; Task 3 tests direct/helper writes, swapped/wrong helpers and field roles.
- Installation diagnostics must not change the existing frame/install semantics or leak target names/secrets; Task 4 compares legacy results and validates fixed fields.
- The native canary must fail closed, use only the fixed authorized BuyTea target `https://challenge.buytea.xyz/resources/js-protected` and emit only safe categories/counts; Task 4 tests CLI, success/failure and message sanitization.

---

### Task 1: Factory and delegated runner

**Files:**
- Modify: `src/vm/extract.rs` only.

**Interfaces:**
- Consumes: current direct function/arrow `Runner::installed_by` and `Runner::find`.
- Produces: factory-wrapped four-argument construction and parameter-forwarding delegated run, with existing runner signatures preserved for callers.

- [ ] Write failing synthetic tests for direct function/arrow, IIFE factory, nested factory (maximum four), delegated run, same-scope class/run, non-runner IIFE, wrong pc/key/forwarding and multiple candidates.
- [ ] Push tests to GitHub and observe focused RED before implementation.
- [ ] Selectively port `Runner::factory`, `FactoryMachine`, `factory_function`, `direct_returns`, `declared_function` and `delegated_run`; retain the current direct arrow implementation and shape summary, remove all overlay logging.
- [ ] Run GitHub Cargo tests and Clippy; review old-runner results unchanged, then commit the scoped file.

### Task 2: Switch handler metadata and arguments

**Files:**
- Modify: `src/vm/extract.rs`, `src/vm/session.rs`, `src/vm/machine.rs`, `src/vm/interpret/explore.rs`.

**Interfaces:**
- Produces: `Handler { function, arguments }`, `Session.handlers: HashMap<u8, Handler>`, `Invocation.handler_arguments`; current `Machine::decode/ways` and `Way.fields` remain.
- Consumes: Task 1 four-argument factory/delegated runner.

- [ ] Write failing tests for legacy one-machine handlers, extra numeric handler arguments, consecutive-case fall-through, default/duplicate/missing/non-numeric rejection, and identical slot-plan/fallback argument order.
- [ ] Push and observe focused RED on GitHub.
- [ ] Port only switch handler selection/fall-through and metadata propagation, tied to the switch identity already selected by dispatch decoding rather than a largest-switch heuristic. Use `handler.function` and `handler.arguments` in current `ways`; do not add array dispatch, arrow `continue`, `Traces`, setup skips or field-dropping behavior.
- [ ] Run full GitHub Cargo tests and Clippy, compare old switch fixtures, then commit the four scoped files.

### Task 3: Constructor initialization and field roles

**Files:**
- Modify: `src/vm/session.rs`, `src/vm/registers.rs` and only directly required extraction helpers in `src/vm/extract.rs`.

**Interfaces:**
- Produces: exact-position PC/key helper recognition with a structured/boolean match; field roles `G -> PcIndex`, `I -> KeyIndex`, `P/R -> Integer` only where the existing register-role protocol proves them.
- Consumes: Tasks 1–2 machine construction and handler metadata.

- [ ] Write failing tests for direct PC/key writes, helper writes, other writes in the same sequence, wrong/swapped helpers and unrelated same-name fields; retain old `D/F` behavior.
- [ ] Push and observe focused RED on GitHub.
- [ ] Port the required constructor helper and aliases without unused `(usize, usize)` returns, debug output or setup bypass. Do not drop subsequent constructor effects.
- [ ] Run full GitHub CI at this integration point, then commit the scoped files.

### Task 4: Target-specific installation evidence and native BuyTea canary

**Files:**
- Modify: `src/challenge/installed.rs`, `src/challenge/program.rs` without changing `EncodedBody`.
- Create: `tools/profile_lab/native_buytea_canary.py`, `tests/profile_lab/test_native_buytea_canary.py`, `.github/workflows/buytea-native-canary.yml`.

**Interfaces:**
- `installed::read(source, program, target_name)` retains the existing installation algorithm and additionally returns fixed target diagnostics. Keep a compatibility wrapper only if existing callers require it.
- Fixed counts: `instructions_total`, `initialization_instructions`, `target_paths`, `target_initialization`, `target_window_writes`, `target_direct_calls`, `target_known_string_calls`, `target_unresolved_values`, `unresolved_keys`.
- On missing key, `program.rs` appends only `install_shapes=<allowlisted integer fields>`; it does not print the target or secret.
- `python -m tools.profile_lab.native_buytea_canary --execute` uses the fixed BuyTea HTTPS target `https://challenge.buytea.xyz/resources/js-protected` and existing Safari profile/answers, validates clearance/get_cleared only if solving succeeds, and otherwise emits a safe native category plus parsed `install_shapes`. It never emits raw exception text, URL, names, cookies, tokens, response bodies or artifacts.

- [ ] Write failing tests proving diagnostics do not alter legacy `Installed` results, count direct/stored/unknown target writes correctly, exclude non-initialization installs and contain no names/secrets; write fail-closed CLI/workflow/sanitizer tests.
- [ ] Push and observe focused RED on GitHub before implementation.
- [ ] Implement diagnostics using a separate diagnostic frame so the production installation frame and `initialization(&listing)` behavior remain unchanged. Implement the fixed-target CLI/workflow with an explicit execution gate and no raw artifact upload.
- [ ] Run full integrated GitHub CI and build a new Ubuntu wheel. Run one authorized BuyTea native canary against `https://challenge.buytea.xyz/resources/js-protected`; success requires either real clearance/get_cleared or the known missing-key failure with complete fixed-shape evidence. A wheel build or runner progression alone is not acceptance.
- [ ] Record only the fixed-shape result and commit the scoped source/tests/workflow.

## Follow-up Gate

Do not implement key-transform or payload-template guesses in this plan. Use Task 4's actual counts to write a short follow-up spec with exactly one key-transform branch, its failing synthetic fixture and negative controls. After that fix, repeat the BuyTea native canary and the normal-Chrome ChallengePage native acceptance before any stable/release decision.
