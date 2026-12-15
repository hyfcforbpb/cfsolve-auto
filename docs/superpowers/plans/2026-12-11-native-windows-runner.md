# Native Windows Runner Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Turn the verified portable MSVC/SDK configuration into a reproducible Windows command runner for native checks, Cargo tests, Clippy, and unified-wheel builds.

**Architecture:** A PowerShell runner locates the pre-provisioned toolchain under the main repository's `.agents` directory, validates required executables, and exports the exact working compiler/linker/resource environment. It generates the CMake resource toolchain file without BOM and exposes explicit tasks rather than hiding build behavior in a long command line.

**Tech Stack:** PowerShell, MSVC 14.44, Windows SDK, LLVM/libclang, Cargo, Maturin, pytest.

**Spec:** `docs/STATUS.md` and `docs/superpowers/specs/2026-12-11-cross-platform-ci-design.md`

## Global Constraints

- Use the already verified signed Microsoft `cl.exe/link.exe/rc.exe/mt.exe`, not LLD or response-file wrappers.
- Toolchain discovery must work in the current worktree and normal checkout without hardcoding `E:\code\cfsolve-auto` in the script.
- Production remains native-only; the runner adds no browser dependency.
- Keep `CARGO_NET_OFFLINE` opt-in, not a silent security/environment change.
- Record the actual Turnstile demo failure separately from native build/import success; do not claim live solving.

## Review Focus

- Missing compiler, linker, SDK resource tool, libclang, NASM, Ninja, or CMake must fail before a build: Task 1 adds validation tests.
- A worktree must locate the main repository's toolchain instead of a nonexistent nested `.agents`: Task 1 adds path-discovery tests.
- The CMake file must use actual SDK resources and no UTF-16/BOM assumptions: Task 1 adds content/encoding tests.
- Offline mode must be explicit and must not hide missing crates: Task 1 adds switch-contract tests.
- Status must distinguish Cargo/wheel PASS from the real demo `UnsupportedError`: Task 1 checks exact wording.

---

### Task 1: Reproducible Native Windows Command Runner

**Files:**
- Create: `scripts/native-windows.ps1`, `tests/test_native_build_script.py`, `docs/BUILD-WINDOWS.md`
- Modify: `docs/STATUS.md`

**Interfaces:**
- Produces: `scripts/native-windows.ps1 -Task Check|Test|Clippy|Wheel [-ToolchainRoot <path>] [-Python <path>] [-Offline]`.
- `Check` validates and prints non-secret tool paths; `Test` runs Cargo all-features locked tests; `Clippy` runs the existing Clippy command; `Wheel` builds the unified wheel to `.agents/dist`.

- [ ] **Step 1: Write failing script-contract tests**

Test task validation, main-worktree `.agents` discovery, required-file checks, actual SDK `rc.exe/mt.exe`, UTF-8-without-BOM toolchain generation, explicit `-Offline`, and absence of LLD/response-wrapper configuration. Tests must run statically on non-Windows CI too; the real `Check` is an additional local integration check.

- [ ] **Step 2: Run tests and verify RED**

Run: `uv run pytest tests/test_native_build_script.py -v`
Expected: FAIL because the runner does not exist.

- [ ] **Step 3: Implement the runner**

Resolve the main repository root through the Git common directory, allow an explicit `-ToolchainRoot` override, validate all required tools before exporting the working environment, and generate `.agents/tools/msvc-toolchain.cmake` with SDK resources, Release compiler checks, and `MultiThreadedDLL`. Keep the existing CMake/Ninja/NASM/libclang configuration and avoid any response-file wrapper. Set test optimization to avoid the unavailable Debug CRT.

- [ ] **Step 4: Verify offline and real integration checks**

Run: `uv run pytest tests/test_native_build_script.py -v` and `uv run pytest -v`.
Run: `& .\scripts\native-windows.ps1 -Task Check`.
Run: `& .\scripts\native-windows.ps1 -Task Test`.
Run: `& .\scripts\native-windows.ps1 -Task Wheel -Offline`.
Expected: static/full tests pass; Check prints validated paths; Cargo tests and Maturin wheel build succeed using the already provisioned/verified toolchain.

- [ ] **Step 5: Document commands and actual demo result**

Add exact Check/Test/Clippy/Wheel commands and prerequisite layout to `docs/BUILD-WINDOWS.md`. Update `docs/STATUS.md` with the successful native/wheel evidence and the actual public Turnstile demo failure `UnsupportedError: answering probe 12 (unknown): probe 12 matches no known collector`; do not leave that attempt as NOT_RUN or present it as success.

- [ ] **Step 6: Commit**

```bash
git add scripts/native-windows.ps1 tests/test_native_build_script.py docs/BUILD-WINDOWS.md docs/STATUS.md
git commit -m "build: add reproducible native windows runner"
```

### Task 2: Independent Runner Review

- [ ] **Step 1: Review path discovery, fail-closed validation, environment correctness, offline semantics, generated CMake content, and truthful live-demo status.** Require file:line findings.
- [ ] **Step 2: Fix confirmed Critical/Important findings with RED-GREEN tests and rerun Check/Test/full Python suite.**
- [ ] **Step 3: Commit any final documentation with message `docs: record native runner verification`.**
