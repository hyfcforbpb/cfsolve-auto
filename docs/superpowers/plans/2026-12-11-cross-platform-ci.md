# Cross-Platform CI and Release Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Build native wheels for Linux, Windows, and macOS on Python 3.10–3.13 and make CI test those Python versions with reproducible dependencies.

**Architecture:** Extend the existing GitHub matrices without adding a build framework. Linux keeps manylinux; host builds use setup-python's absolute interpreter and OS-specific native prerequisites. CI uses the same setup action and explicit dev extras.

**Tech Stack:** GitHub Actions, Maturin, setup-python, uv, pytest.

**Spec:** `docs/superpowers/specs/2026-12-11-cross-platform-ci-design.md`

## Global Constraints

- `actions/setup-python` is pinned to verified commit `a26af69be951a213d495a4c3e4e4022e16d87065`.
- All existing Action SHAs remain unchanged and all Actions stay full-SHA pinned.
- Matrix OS values are `ubuntu-latest`, `windows-latest`, and `macos-latest`; Python values are `3.10`, `3.11`, `3.12`, and `3.13`.
- Linux retains `manylinux: "2_28"` and `python${{ matrix.python-version }}`; host builds use `${{ steps.setup-python.outputs.python-path }}`.
- No GitHub execution or native wheel success is claimed until actually run.

## Review Focus

- Windows cannot use Linux's `python3.x` executable name: Task 1 adds separate host-build interpreter tests.
- Artifact names must not collide across three operating systems: Task 1 adds unique-name tests.
- Fresh CI must install optional dev dependencies: Task 1 adds explicit-extra tests.
- Native Rust jobs need C build tools on clean runners: Task 1 adds prerequisite-step tests.
- macOS/Windows must not receive Linux-only setup scripts: Task 1 adds per-OS condition tests.

---

### Task 1: Cross-Platform Workflow Matrix and Reproducible CI

**Files:**
- Modify: `.github/workflows/ci.yml`, `.github/workflows/release.yml`, `tests/test_workflows.py`, `docs/STATUS.md`

**Interfaces:**
- Consumes: existing pinned Actions, Maturin build, root `dev` optional dependencies, and aggregate CI gate.
- Produces: three-OS/four-Python release artifacts and four-Python CI test matrix with explicit dependency installation.

- [ ] **Step 1: Write failing workflow tests**

Add tests that require all three OS and four Python values in release; unique `wheels-${{ matrix.os }}-${{ matrix.python-version }}` artifacts; separate Linux and host Maturin steps with correct conditions and interpreter selection; Windows/macOS native prerequisites; setup-python at the verified SHA; CI's four Python versions; `uv run --extra dev` with the setup-python absolute interpreter; and native CMake/Clang/libclang installation for Rust jobs. Preserve aggregate/publish gate assertions.

- [ ] **Step 2: Run tests and verify RED**

Run: `uv run pytest tests/test_workflows.py -v`
Expected: FAIL because the current release is Linux-only and CI lacks explicit Python/dependency setup.

- [ ] **Step 3: Implement the CI matrix and native prerequisites**

Add setup-python with id `setup-python`, all four Python versions, and `uv run --extra dev --python "${{ steps.setup-python.outputs.python-path }}" pytest -v`. Add an Ubuntu `cmake clang libclang-dev` installation step before both Clippy and Cargo tests. Keep the aggregate gate and existing Action SHAs.

- [ ] **Step 4: Implement the release OS matrix and per-OS builds**

Use all three OS values and four Python versions. Add setup-python. Keep a Linux-only Maturin step with manylinux_2_28 and the existing interpreter naming. Add a host-only Maturin step using the setup-python absolute path. Install LLVM/CMake and set `LIBCLANG_PATH` on Windows/macOS using supported shell steps, not nonexistent Maturin inputs. Name artifacts with both OS and Python values and keep publishing dependent on the matrix build.

- [ ] **Step 5: Verify tests and lockfile**

Run: `uv run pytest tests/test_workflows.py -v`
Expected: PASS.
Run: `uv run pytest -v` and `uv lock --check`
Expected: all tests pass and lock check exits 0.

- [ ] **Step 6: Update status and commit**

Record that the workflow matrices and offline contracts are implemented while GitHub execution and wheel builds remain NOT_RUN. Commit with message `build: add cross-platform native wheel matrix`.

### Task 2: Independent Workflow Review

- [ ] **Step 1: Review exact GitHub Expressions, OS conditions, interpreter paths, native prerequisites, artifact names, Action SHAs, and publish/CI gates.** Require file:line findings and check Maturin inputs against the pinned action definition.
- [ ] **Step 2: Fix confirmed Critical/Important findings with RED-GREEN tests, then rerun the full suite.**
- [ ] **Step 3: Update `docs/STATUS.md` with only actual offline evidence and commit any changes with message `docs: record cross-platform workflow verification`.**
