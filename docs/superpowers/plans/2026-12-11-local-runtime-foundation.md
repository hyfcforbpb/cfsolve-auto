# cfsolve-auto Local Runtime Foundation Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Build a self-hosted, locally testable cfsolve-auto foundation with a native-only production API, production-safe runtime primitives, deterministic maintenance state, signed ProfileBundles, and GitHub maintenance/build scaffolding.

**Architecture:** Import the complete cfsolve-python snapshot as the Rust/native baseline, then add an independent `cfsolve_auto` Python package. Production code talks only to a native backend protocol; browser capture exists only under `tools/profile-lab` for future GitHub maintenance jobs. Deterministic offline fixtures and fake backends prove runtime behavior before native integration.

**Tech Stack:** Python 3.10+, asyncio, dataclasses, SQLite/JSON, pytest/pytest-asyncio, Rust/PyO3/Maturin (imported baseline), GitHub Actions, Ed25519 signatures via `cryptography`.

**Spec:** `README.md`

## Global Constraints

- Production solving must remain native-only: no Chromium, Playwright, Selenium, or browser fallback in `python/cfsolve_auto` or its API.
- Browser capture is maintenance-only and belongs under `tools/profile-lab`, invoked by GitHub workflows, never by production `AutoSolver`.
- Preserve upstream licenses and record source commit/hash in `upstream.lock`.
- Distribution name is `cfsolve-auto`; high-level import is `cfsolve_auto`; native resources use `cfsolve_auto_native` so an installed `cfsolve-python` is not required.
- Offline tests are deterministic and must not require live Cloudflare access, proxy credentials, Rust, or a browser. Native/live tests are explicit opt-in.
- Turnstile tokens are never cached; clearance caching preserves complete cookie attributes.
- Secrets, full tokens, cookie values, proxy credentials, CA keys, and raw challenge payloads must not enter logs or test artifacts.
- Do not claim GitHub Actions, live Cloudflare recovery, or unattended browser capture has been validated until it has actually run.
- Commit each completed task with its tests. Keep `README.md` and implementation status truthful.

## Review Focus

- Different URLs or widget parameters must never singleflight together: Task 3 adds exact-key and cancellation tests.
- `direct` must remain direct when system proxy environment variables exist: Task 4 adds route-resolution tests; native integration later verifies real transport behavior.
- Deadline includes queue wait and retry backoff; one waiter cancelling must not cancel shared work: Task 4 adds fake-clock/backend tests.
- Clearance cookies retain Domain/Path/Secure/SameSite/expiry and are bounded by TTL/LRU: Task 3 adds cookie and cache tests.
- Production must not import or start a browser, and diagnostics must redact secrets: Tasks 5 and 7 add static dependency and log-safety tests.
- Profile updates must reject incompatible signatures/content and roll back failed health checks: Task 6 adds signature, compatibility, swap, and rollback tests.

---

### Task 1: Repository, Upstream Snapshot, and Python Development Scaffold

**Files:**
- Create: `.gitignore`, `pyproject.toml`, `uv.lock`, `upstream.lock`, `LICENSE`, `NOTICE`
- Create: `python/cfsolve_auto/__init__.py`, `tests/conftest.py`, `tests/test_project_bootstrap.py`
- Import: all non-README source from pinned `cfsolve-python` into repository root, excluding `.git`
- Modify: `bindings/python/pyproject.toml`, `bindings/python/src/browser.rs` only in Task 7, not here

**Interfaces:**
- Produces: self-contained upstream source baseline; `uv run pytest` works for pure Python tests; upstream source URL and exact commit are available from `upstream.lock`.

- [ ] **Step 1: Write bootstrap tests**

Test that `upstream.lock` contains `source = "https://github.com/iqbalmh18/cfsolve-python"` and a 40-character `commit`, that upstream `src/solver.rs` and `bindings/python/Cargo.toml` exist, that `README.md` retains the cfsolve-auto design, and that `python/cfsolve_auto` contains no browser imports.

- [ ] **Step 2: Run tests and verify failure**

Run: `uv run pytest tests/test_project_bootstrap.py -v`
Expected: FAIL because the project/upstream snapshot is missing.

- [ ] **Step 3: Create the scaffold and import the snapshot**

Initialize Git only if absent. Use Python `shutil.copytree` from the verified local cfsolve-python clone, ignoring `.git` and upstream `README.md`, so the design README is preserved. Configure root pytest/uv development metadata with `python/` as the package root and dependencies `pytest`, `pytest-asyncio`, and `cryptography`. Record the actual cloned commit and SHA256 of the source archive/tree in `upstream.lock`; copy upstream license texts without removing copyright.

- [ ] **Step 4: Run bootstrap tests**

Run: `uv run pytest tests/test_project_bootstrap.py -v`
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add .
git commit -m "chore: import native baseline and bootstrap project"
```

### Task 2: Domain Models and Exact Request Identity

**Files:**
- Create: `python/cfsolve_auto/models.py`, `python/cfsolve_auto/identity.py`
- Test: `tests/test_identity.py`

**Interfaces:**
- Produces: frozen `SolveRequest`, `SolvePolicy`, `SolveResult`, `RouteIdentity`, `Cookie`, `Clearance`, `Outcome`; `request_key(request: SolveRequest) -> str` returning a SHA256 hex digest; `solve_cache_key` is never used for token results.

- [ ] **Step 1: Write identity tests**

Cover stable key generation; different path, sitekey, action, cdata, page_source, HTML, referrer policy, profile content hash, route, or User-Agent produces a different key; equivalent requests produce the same key; proxy credentials are not present in the key material or `repr`.

- [ ] **Step 2: Run tests and verify failure**

Run: `uv run pytest tests/test_identity.py -v`
Expected: FAIL because models/identity do not exist.

- [ ] **Step 3: Implement immutable models and canonical identity**

Use frozen dataclasses and canonical JSON with sorted keys. `SolvePolicy(timeout=90.0, attempts=3)` validates timeout > 0 and 1 <= attempts <= 3. `request_key` includes operation, normalized URL, full widget/page parameters, profile content hash, route identity, and User-Agent; store only a keyed/non-credential route ID in `RouteIdentity.public_id`.

- [ ] **Step 4: Run tests**

Run: `uv run pytest tests/test_identity.py -v`
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add python/cfsolve_auto/models.py python/cfsolve_auto/identity.py tests/test_identity.py
git commit -m "feat: add exact solve request identity"
```

### Task 3: Clearance Cache and Singleflight

**Files:**
- Create: `python/cfsolve_auto/cache.py`, `python/cfsolve_auto/singleflight.py`
- Test: `tests/test_cache.py`, `tests/test_singleflight.py`

**Interfaces:**
- Consumes: `SolveRequest`, `Clearance`, `Cookie`, `request_key` from Task 2.
- Produces: `ClearanceCache.get/set/invalidate/clear`, `Singleflight.run(request, factory)` where `factory` is an awaitable returning `SolveResult`.

- [ ] **Step 1: Write cache and singleflight tests**

Verify complete cookie attributes survive cache round-trip; TTL expiry; LRU eviction; explicit invalidation; failed solves are not cached; token results are never cached. Verify N identical calls execute one factory, different widget/path calls do not merge, one cancelled waiter does not cancel the shared factory, and `close()` cancels/cleans in-flight state.

- [ ] **Step 2: Run tests and verify failure**

Run: `uv run pytest tests/test_cache.py tests/test_singleflight.py -v`
Expected: FAIL because cache/singleflight are missing.

- [ ] **Step 3: Implement bounded async-safe primitives**

Implement an asyncio lock around cache and in-flight maps, monotonic clock injection for tests, complete immutable cookies, bounded LRU, and supervisor-owned shared tasks shielded from waiter cancellation. `Singleflight.run` returns each factory's result to all eligible waiters and removes completed/failed entries.

- [ ] **Step 4: Run tests**

Run: `uv run pytest tests/test_cache.py tests/test_singleflight.py -v`
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add python/cfsolve_auto/cache.py python/cfsolve_auto/singleflight.py tests/test_cache.py tests/test_singleflight.py
git commit -m "feat: add clearance cache and shared solve supervision"
```

### Task 4: Scheduler, Routing, Retry, and AutoSolver Facade

**Files:**
- Create: `python/cfsolve_auto/backend.py`, `python/cfsolve_auto/routing.py`, `python/cfsolve_auto/scheduler.py`, `python/cfsolve_auto/solver.py`, `python/cfsolve_auto/errors.py`, `python/cfsolve_auto/logging.py`
- Test: `tests/test_scheduler.py`, `tests/test_solver.py`, `tests/test_routing.py`, `tests/test_logging.py`, `tests/test_production_dependencies.py`

**Interfaces:**
- Consumes: all Task 2/3 types and primitives.
- Produces: `NativeBackend` async protocol; `AutoSolver.solve/clear/invalidate/close`; `SolveResult` includes `route_id`, `user_agent`, `profile_content_hash`, and recovery metadata.

- [ ] **Step 1: Write runtime behavior tests**

Use a controllable fake backend and fake monotonic clock. Verify global/host/proxy concurrency bounds, bounded queue `QueueBusy`, deadline including queue/backoff, maximum 3 total attempts only for `NetworkError`, new native call per attempt with the same route, no `RejectedError` blind retry, route metadata in results, idempotent close, and no browser module imported by production. Verify system-proxy/direct distinctions and secret-free logs.

- [ ] **Step 2: Run tests and verify failure**

Run: `uv run pytest tests/test_scheduler.py tests/test_solver.py tests/test_routing.py tests/test_logging.py tests/test_production_dependencies.py -v`
Expected: FAIL because runtime facade is missing.

- [ ] **Step 3: Implement the native-only runtime**

Define the async backend protocol, direct/system/named route resolution without credential leakage, semaphores and bounded queue, overall deadline, network-only retry, structured allowlist events, and AutoSolver facade. Production modules must not import browser packages. Do not claim strict termination of Rust blocking threads; document cancellation as best-effort until native cooperative cancellation is added.

- [ ] **Step 4: Run runtime tests**

Run: `uv run pytest tests/test_scheduler.py tests/test_solver.py tests/test_routing.py tests/test_logging.py tests/test_production_dependencies.py -v`
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add python/cfsolve_auto tests/test_scheduler.py tests/test_solver.py tests/test_routing.py tests/test_logging.py tests/test_production_dependencies.py
git commit -m "feat: add native-only asynchronous solver runtime"
```

### Task 5: Incident Store and Deterministic Maintenance CLI

**Files:**
- Create: `python/cfsolve_auto/maintenance/models.py`, `python/cfsolve_auto/maintenance/store.py`, `python/cfsolve_auto/maintenance/classifier.py`, `python/cfsolve_auto/maintenance/cli.py`, `python/cfsolve_auto/maintenance/__main__.py`
- Test: `tests/maintenance/test_classifier.py`, `tests/maintenance/test_store.py`, `tests/maintenance/test_cli.py`, `tests/fixtures/incidents/profile_stale.json`, `tests/fixtures/incidents/ambiguous.json`

**Interfaces:**
- Produces: `Incident`, `Evidence`, `Candidate`, `Classification`; JSON incident store; `python -m cfsolve_auto.maintenance reproduce/classify/export` with deterministic fixture input and JSON output.

- [ ] **Step 1: Write maintenance tests**

Verify incident IDs are content-stable, duplicate incidents deduplicate, stale candidates expire when base SHA changes, profile-stale evidence yields a Profile-only candidate, ambiguous evidence produces no candidate, and CLI output never emits cookies/tokens/proxy secrets.

- [ ] **Step 2: Run tests and verify failure**

Run: `uv run pytest tests/maintenance -v`
Expected: FAIL because maintenance models/store/classifier/CLI are missing.

- [ ] **Step 3: Implement deterministic incident processing**

Use explicit dataclasses and JSON storage with atomic writes. Classifier rules include target/network/runner/rate-limit/upstream/profile/dependency/core-evolution/ambiguous states; insufficient evidence stays `AMBIGUOUS`. CLI operates locally on fixtures and does not invoke a browser or claim live recovery.

- [ ] **Step 4: Run maintenance tests**

Run: `uv run pytest tests/maintenance -v`
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add python/cfsolve_auto/maintenance tests/maintenance tests/fixtures/incidents
git commit -m "feat: add deterministic maintenance incident pipeline"
```

### Task 6: Signed ProfileBundles and Native Hot-Swap Manager

**Files:**
- Create: `python/cfsolve_auto/bundle/manifest.py`, `python/cfsolve_auto/bundle/signing.py`, `python/cfsolve_auto/bundle/manager.py`, `python/cfsolve_auto/bundle/__init__.py`
- Test: `tests/test_bundle_signing.py`, `tests/test_bundle_manager.py`

**Interfaces:**
- Produces: `ProfileBundleManifest`, Ed25519 sign/verify helpers, `ProfileBundleManager.load_candidate/promote/health_check/rollback/current`; native factory protocol accepting bundle JSON and returning an opaque immutable native handle.

- [ ] **Step 1: Write bundle tests**

Verify valid signatures pass, tampering/wrong keys fail, incompatible core/schema/browser versions fail, valid candidates construct before promotion, current handle swaps atomically, old handles drain, failed health checks restore the previous bundle, and cache identity uses `content_sha256` rather than bundle name.

- [ ] **Step 2: Run tests and verify failure**

Run: `uv run pytest tests/test_bundle_signing.py tests/test_bundle_manager.py -v`
Expected: FAIL because bundle support is missing.

- [ ] **Step 3: Implement signed bundles and hot-swap management**

Use canonical JSON and Ed25519. Keep active and previous handles with async lock/ref-count drain semantics. Health checks are injected async callables for deterministic tests. Core package replacement is out of scope for this in-process manager and remains staged/supervised as documented.

- [ ] **Step 4: Run bundle tests**

Run: `uv run pytest tests/test_bundle_signing.py tests/test_bundle_manager.py -v`
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add python/cfsolve_auto/bundle tests/test_bundle_signing.py tests/test_bundle_manager.py
git commit -m "feat: add signed profile bundle hot swaps"
```

### Task 7: Native Namespace/Build Integration, GitHub Workflows, and Status Documentation

**Files:**
- Modify: `bindings/python/pyproject.toml`, `bindings/python/src/browser.rs`, native Python resources/tests
- Create: `python/cfsolve_auto_native/` native package resources, `python/cfsolve_auto/native_backend.py`
- Create: `scripts/bootstrap-windows.ps1`, `.github/workflows/ci.yml`, `.github/workflows/maintenance.yml`, `tools/profile-lab/README.md`, `tools/profile-lab/manifest_schema.json`, `docs/STATUS.md`
- Test: `tests/test_native_backend.py`, `tests/test_workflows.py`

**Interfaces:**
- Produces: native import namespace `cfsolve_auto_native`, AutoSolver backend adapter, local toolchain bootstrap, CI for pure Python and imported Rust tests, GitHub maintenance entrypoint using the same CLI, explicit unvalidated ProfileLab manifest contract.

- [ ] **Step 1: Write native/workflow tests**

Verify native profile loading references `cfsolve_auto_native`, AutoSolver does not import a browser, CI has an aggregate required gate with explicit result checks, Actions are pinned to full SHAs, maintenance calls the shared CLI, and ProfileLab is not part of production dependencies. Test bootstrap script syntax with PowerShell AST if available.

- [ ] **Step 2: Run tests and verify failure**

Run: `uv run pytest tests/test_native_backend.py tests/test_workflows.py -v`
Expected: FAIL until native namespace and workflow files are implemented.

- [ ] **Step 3: Implement namespace, adapter, bootstrap, workflows, and truthful status**

Move native Python resources to `python/cfsolve_auto_native`, update Maturin module paths and Rust resource import, adapt the high-level backend, and add a Windows toolchain bootstrap that checks before installing only missing prerequisites. CI runs offline tests and imported Rust tests where supported. Maintenance workflow is manual/scheduled but requires explicit authorized target configuration. ProfileLab receives only a schema/manifest and documentation until unattended capture is actually implemented and validated. Record all native/live/unimplemented limitations in `docs/STATUS.md`.

- [ ] **Step 4: Run all offline checks and available native checks**

Run: `uv run pytest -v`
Expected: PASS for all offline tests.
Run: `cargo test --all-features --locked` when the pinned Rust/native toolchain is available; otherwise record `NOT_RUN` with the exact missing tool in `docs/STATUS.md`, without treating it as a pass.
Run: `uvx maturin build --release -m bindings/python/Cargo.toml` when prerequisites are available; otherwise record `NOT_RUN` accurately.

- [ ] **Step 5: Commit**

```bash
git add bindings python/cfsolve_auto_native python/cfsolve_auto/native_backend.py scripts .github tools docs/STATUS.md tests/test_native_backend.py tests/test_workflows.py
git commit -m "build: integrate native packaging and maintenance workflows"
```

### Task 8: Whole-Foundation Verification and Integration Review

**Files:**
- Modify only issues proven by review: exact files identified by evidence
- Update: `docs/STATUS.md`, `README.md` implementation-status link

**Interfaces:**
- Produces: reviewed foundation, full offline test result, native build/test evidence or explicit blockers, and a prioritized next-phase list.

- [ ] **Step 1: Perform independent code review**

Dispatch fresh reviewers for runtime correctness, security/secrets, maintenance state, and spec alignment. Every reported issue must cite file/line and be reproduced or technically rejected with evidence.

- [ ] **Step 2: Fix verified findings with regression tests**

For each valid finding, add a failing test first, implement the smallest correction, and rerun the owning test file.

- [ ] **Step 3: Run complete verification**

Run: `uv run pytest -v`
Run: available native build/test commands from Task 7.
Run: `git diff --check` and inspect the final diff for accidental browser production dependencies or secrets.

- [ ] **Step 4: Update status and commit**

Document exactly what works, what was tested, and what remains for real GitHub/Cloudflare validation. Commit the verified result with message `docs: record foundation verification status`.

- [ ] **Step 5: Start the next subsystem plan only after this foundation is verified**

Next independent plan: actual GitHub ProfileLab unattended capture and online evidence validation, followed by supervised core update distribution. Do not mark the overall self-healing goal complete from offline scaffolding alone.
