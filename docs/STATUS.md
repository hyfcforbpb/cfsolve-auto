# cfsolve-auto Implementation Status

> Last updated: 2026-12-17 (the integrated `tdd/chrome-stderr` CI is green; real g-generation extraction and native acceptance remain unresolved; PyPI publication remains skipped)

The complete audit scope, fixes, and remaining blockers are recorded in [RELEASE-AUDIT-2026-12-15.md](RELEASE-AUDIT-2026-12-15.md).

## Offline Tests

| Check | Command | Result |
|-------|---------|--------|
| Python test suite (3.12) | `.venv\Scripts\python.exe -m pytest -q` | **PASS** — 633 passed, 2 skipped after the WebKit JSD and independent normal-Chrome protocol matrix additions |
| Python test suite (3.10) | `E:\code\cfsolve-auto\.agents\venvs\py310\Scripts\python.exe -m pytest -q` | **PASS** — 633 passed, 2 skipped on real Python 3.10.19 |
| Workflow contracts | `.venv\Scripts\python.exe -m pytest -q tests/test_workflows.py tests/profile_lab/test_workflow.py` | **PASS** — 44 passed, including read-only CI token permissions, matrices, native host architecture, locked/toolchain-pinned builds, tool discovery, interpreter isolation, artifact names, Action SHAs, and dependency gates |
| actionlint | `actionlint 1.7.12` with ShellCheck and Pyflakes | **PASS** — all five workflows, 0 errors; YAML 1.2 parsing passed and Action references resolve to pinned full SHAs |
| Lockfile | `uv lock --check --offline` | **PASS** — current lockfile includes the optional curl dependency |
| Native library | `cargo test --offline --all-features --locked` | **PASS** — 384 library + 4 capture-proxy + 3 challenge + 1 doctest |
| Python binding library | `cargo test --offline --manifest-path bindings/python/Cargo.toml --lib` | **PASS** — 8 tests including sink/proxy/CA and sensitive-repr boundaries |
| ProfileLab offline tests | `uv run pytest tests/profile_lab -q` | **PASS** — 237 passed: registry, evidence, lifecycle, redaction, schema, fake native artifacts, CLI, WebKit clean-frame, independent normal-Chrome protocol acceptance, and workflow contracts |
| Playwright driver tests | `uv run pytest tests/profile_lab/test_playwright_driver.py -v` | **PASS** — 37 passed, including the shared-request retry-lifecycle regression |
| Native backend tests | `.venv\Scripts\python.exe -m pytest tests/test_native_backend.py --no-header -q` | **PASS** — 27 passed in 0.08s |
| Legacy binding tests | Wheel environment with `cfsolve_auto_native` aliased as `cfsolve` for the test process | **PASS** — 16 passed, 1 skipped; stale Chrome fails closed as asserted |

### Real Python 3.10 Verification

The first real Python 3.10.19 full-suite run revealed 5 failures (338 passed):

1. `tests/profile_lab/test_workflow.py` imported stdlib `tomllib` (3.11+) at lines 140/208.
2. `tests/test_scheduler.py::test_scheduler_bounded_queue_raises_queue_busy` used `sleep(0.01)` which does not guarantee semaphore acquisition ordering on 3.10.
3. `tests/test_scheduler.py::test_scheduler_cancellation_releases_queue_capacity` had the same timing issue.

Fixes applied:
- Added `tomli>=2.0; python_version < '3.11'` to root dev dependencies and refreshed `uv.lock`.
- Added `tomllib`/`tomli` compatibility import in `tests/profile_lab/test_workflow.py`.
- Made scheduler tests deterministic with `FakeBackend.started` Event and bounded event-loop condition waiting on `scheduler._pending`.
- No production code changes; all assertions preserved.

### Native Direct Transport Source Patch

`BrowserClient::try_new` in `src/http/client.rs` now calls wreq's supported
`ClientBuilder::no_proxy()` in the `else` branch when no explicit proxy is
configured. The existing `builder.proxy(Proxy::all(proxy)?)` branch is unchanged,
so explicit proxy routes retain their behavior while direct native clients disable
automatic system-proxy discovery. The offline regression
`test_native_client_disables_system_proxy_when_no_proxy_is_configured` verifies
both source branches. Native compilation and import are now verified below;
live proxy behavior has not been validated.

### Native Wheel Packaging

`bindings/python/pyproject.toml` now points `tool.maturin.python-source` at the
existing root `python` directory. Maturin 1.16.0 recognizes that external
source directory but does not automatically walk it when collecting wheel
files, so wheel-only `include` patterns for `cfsolve_auto/**/*` and
`cfsolve_auto_native/**/*` explicitly package the high-level runtime, native
namespace, and profile resources in one self-contained wheel. Generated Python
cache files are excluded. No package or second release flow was added.
`AutoSolver` is exported from `cfsolve_auto` for the public package import.

The regression test failed before the fix because the resolved source was
`bindings/python/python`, which lacked `cfsolve_auto_native/__init__.py`. It
passes after the fix. The locked release wheel was built offline with the
supplied MSVC environment and `CARGO_NET_OFFLINE=true`. A new Python 3.12.1
venv installed only that wheel with `--no-deps`; no root package or editable
source was installed. From outside the repository, `from cfsolve_auto import
AutoSolver` succeeded and both packages resolved to the venv's `site-packages`.
Direct `Browser.impersonate('safari-26-ios')` and
`CfsolveNativeBackend()._ensure_browser()` constructed native browsers. No
solve or other network operation was invoked.

## Native Checks

| Check | Command | Result | Notes |
|-------|---------|--------|-------|
| Native toolchain discovery | `& .\scripts\native-windows.ps1 -Task Check` | **PASS** | From the isolated `local-runtime-foundation` worktree, resolved the main `E:\code\cfsolve-auto\.agents` toolchain; validated signed Microsoft compiler/linker/SDK tools, libclang, NASM, Ninja, CMake, and generated the BOM-free CMake toolchain file. |
| Rust tests | `& .\scripts\native-windows.ps1 -Task Test -Offline` | **PASS** | Locked all-features tests passed: 384 library tests, 4 capture-proxy tests, 3 challenge tests, and 1 doctest; 0 failures. |
| Clippy | `& .\scripts\native-windows.ps1 -Task Clippy` | **PASS** | Real runner execution of `cargo clippy --all-targets --all-features --locked -- -D warnings` exited 0 in 0.45s after the shared command-plan refactor. Only the existing btls-sys patch warnings were emitted. |
| Maturin build | `& .\scripts\native-windows.ps1 -Task Wheel -Offline` | **PASS** | Maturin built `E:\code\cfsolve-auto\.agents\dist\cfsolve_python-0.1.5-cp312-cp312-win_amd64.whl` in 3m 08s with `CARGO_NET_OFFLINE=true` and the locked cache. Maturin included both `cfsolve_auto/**/*` and `cfsolve_auto_native/**/*`; the wheel contains the high-level runtime, native extension, type information, and profile resources. |
| Unified wheel-only import | New `E:\code\cfsolve-auto\.agents\venvs\native-wheel-only` Python 3.12.1 environment | **PASS** | Only `cfsolve-python==0.1.5` is installed, using the wheel with `--no-deps`. From outside the repository, both packages imported from the venv's `site-packages`; `from cfsolve_auto import AutoSolver` succeeded; `_NATIVE_AVAILABLE=True`; direct Safari-profile construction and `CfsolveNativeBackend()._ensure_browser()` both returned `<class 'builtins.Browser'>`. |
| Cross-platform wheel builds | GitHub Release matrix (3 OS × 4 Python) | **PASS — 12/12 BUILD + 12/12 VERIFY** | Public run `49808813083` completed successfully after rerunning only cancelled macOS queue entries. Every wheel was installed and verified outside the source tree, including the experimental WebKit JSD Profile/clean-frame. PyPI publication stayed skipped. |

### Build Environment Notes

- **Reproducible runner**: `scripts/native-windows.ps1` now discovers the main checkout through Git's common directory, validates the complete portable toolchain and Microsoft signatures before building, and exports the working MSVC/SDK/LLVM environment directly. It generates `.agents/tools/msvc-toolchain.cmake` as UTF-8 without BOM and does not require sourcing `.agents/temp/native-env.ps1`. See `docs/BUILD-WINDOWS.md` for prerequisites and commands. Offline Cargo access remains opt-in with `-Offline`.
- **Earlier toolchain attempts**: Zig 0.15.1 / cargo-zigbuild and Visual Studio Build Tools installation did not produce a working native build environment. Earlier successful builds used the separately supplied `.agents\temp\native-env.ps1`; the new runner is self-contained and uses `.agents/target-msvc` for Cargo artifacts.

## Candidate and Stable Release Pipeline (2026-12-15)

- ProfileLab now has an explicit `--live` maintenance path and a separate native
  `validate` path. Default capture remains `NOT_RUN` and never launches a browser.
  Live mode starts a native recording proxy before Playwright, then generates
  `profile.json` and `answers.json` locally. Raw POST sessions and private keys
  are deleted, not uploaded.
- Capture manifests use target IDs only: no full URL, query, authorization ticket,
  Cookie names, or token names. Summaries contain counts only. Candidate evidence
  binds `target_id`, `capture_id`, and the exact profile/answers SHA256 values;
  stale or cross-target evidence is rejected.
- Native acceptance currently supports only clearance/Cookie flows. It validates
  the configured Cookie name, domain and path, the final page, and a fresh-session
  negative control. A maintenance-only `probe_egress` reuses the exact retained
  native client and returns only a validated IP; mismatching actual egress fails.
  Generic Turnstile token acceptance
  requires a target-specific receiver and otherwise returns `INCONCLUSIVE`.
- `release_gate` implements atomic candidate/stable/rejected/previous_stable
  state, protocol subsets, validation hashes, explicit rollback, and CLI
  `validate`/`promote`/`rollback`. Real CLI smokes promoted two candidates,
  rejected a third without changing stable, explicitly restored candidate 1,
  and verified that state, validation and profile/answers all refer to that
  same restored candidate.
- An offline generation smoke against the real Chrome160 capture returned
  `chrome_capture_160`, reference `f60d35ea941bf6cb`, and 23 probes.
- The Action workflow uses pinned Playwright 1.66.0/Chrome160 on Windows, builds
  and imports the native wheel in each required job, and uses `uv run python`.
  Stable history is recovered across runs through the GitHub Artifacts API and
  includes the exact stable candidate and validation evidence. Candidate failure
  never automatically downgrades stable; rollback is a separate explicit input.
- `chrome-clean-capture.yml` now provides explicit opt-in GitHub-only, independent
  `turnstile` and `challenge_page` matrix legs for normal Chrome 160: no Playwright
  launch, CDP or `--enable-automation`, a clean-donor `webdriver=false` gate,
  loopback-HTML clean-frame capture where required, native acceptance, fresh
  negative controls, and raw-capture cleanup. Ubuntu uses Xvfb for headed Chrome;
  the Windows runner remains selectable. A separate successful job builds and
  caches one OS-matched locked wheel; live legs download it instead of rebuilding.
  Each leg uploads only its exact sanitized artifact allowlist and never promotes
  stable; one protocol's failure cannot cancel or fabricate the other's evidence.
- Release wheel verification covers every OS/Python matrix entry with native
  import and built-in Profile load checks. PyPI publication additionally requires
  the protected `production` environment. No publication has been run.
- **Online limitations:** Main CI, the full wheel build/verification matrix, and
  the default offline ProfileLab workflow have passed on GitHub after the
  repository became public. Authorized normal-Chrome capture has been attempted
  repeatedly, but no candidate has passed native acceptance or been promoted;
  current captures can also remain incomplete after bounded retries. Cross-run
  stable promotion remains **NOT_RUN**. This is not a claimed deployed
  self-healing service.

## Current Cloudflare g-generation Boundary (2026-12-17)

- Integrated binary-envelope, Profile-matched native body and diagnostic changes are on `tdd/chrome-stderr`, not promoted to stable. GitHub run `49928698150` passed Cargo tests, Clippy and Python 3.10–3.13 at `aa83d86`.
- Before binary rewrap support, authorized ChallengePage capture produced five sessions, zero recorded POSTs and five non-UTF8 failures. Run `49900841000` then advanced to one session and two recorded POSTs with `non_utf8=0`; run `49929645043` reproduced `sessions=1 max_posts=2` with identity `application/octet-stream` bodies. This is real capture progress, not native acceptance.
- Extraction still returns no payload because the old VM runner is absent. The latest sanitized shape evidence is `new_machine=0`, `numeric_entry=0`, `array_cells=0`, `constructor4=1`, `try_finally=14`. This matches [upstream issue #52](https://github.com/chris124567/cfsolve/issues/52): the `/h/g/` generation uses a four-argument VM constructor and wrapped control flow rather than the previous direct runner. The issue has no published fix. No candidate, native clearance/get_cleared acceptance, negative-control sequence, stable promotion or Release has completed on this integrated branch.
- Native `EncodedBody` exposes equivalent base64/raw representations and selects one from the active Profile's measured Content-Type. This path is covered by GitHub unit/loopback tests, but its final native acceptance is blocked by g-generation extraction and is not claimed as live-verified.
- Direct no-proxy/no-CDP Chrome A/B run `49887640008` observed an ordinary ChallengePage after 45 seconds, while Turnstile still showed a human-verification marker. This rules out a blanket “GitHub cannot run Chrome” diagnosis but does not prove Turnstile acceptance or isolate its remaining cause.

## Live / Integration Checks

| Check | Result | Notes |
|-------|--------|-------|
| GitHub Actions CI | **PASS at `19633bd`** | Public run `49790314016` passed Python 3.10–3.13, root/binding Cargo tests, Clippy and CI Gate. Earlier private-repository billing failures are historical, not the current public-runner state. |
| GitHub Release wheel matrix | **PASS — 12/12 BUILD + 12/12 VERIFY; NO PUBLISH** | Public run `49808813083` at `ac3d6b7` finished `completed / success` after rerunning only cancelled macOS jobs. Every OS/Python 3.10–3.13 wheel was installed and verified outside the source tree, including the experimental WebKit JSD Profile and clean-frame. `Publish to PyPI` remained `skipped`; no release or stable promotion occurred. |
| GitHub Actions maintenance | **NOT_RUN** | `maintenance.yml` has not been manually executed; no shared-state mutation is claimed. |
| GitHub Actions ProfileLab | **PASS — OFFLINE ONLY** | Run `49575419324` passed Offline ProfileLab Tests and the promotion/stable rollback gate. Authorized capture and native acceptance were skipped; stable was not modified. |
| GitHub Chrome Clean Candidate | **ATTEMPTED — NO ACCEPTED CANDIDATE** | Public matrix run `49796686026` proved protocol isolation: Turnstile reached native acceptance from a complete clean capture, while the ChallengePage leg returned only incomplete sessions after bounded retries. Turnstile native acceptance failed and its safe error category is the next diagnostic gate. No candidate artifact, raw capture, stable promotion or release was produced. The workflow now builds one shared wheel in a separate successful job and can rerun either protocol independently. |
| Public Turnstile demo | **PASS** | On 2026-12-13, a clean Python 3.12 wheel-only environment solved `https://demo.turnstile.workers.dev/` with the official always-pass sitekey and Safari profile through `CfsolveNativeBackend`; outcome was `token` and `has_token=true`. The token was not printed. Final wheel SHA256: `B9293B0586809EEAAB4396E8D2C0FB5E35AB830B0532D9AE0E36691124C51CFD`. This proves the official native test flow, not universal Cloudflare compatibility. |
| Original upstream control | **PASS** | `chris124567/cfsolve` commit `5f60522fc5411c7dcdfb3f614a3005adbd9dab48` independently returned a nonempty token on the same host and official key. Its second POST completed directly, which localized the local failure to stale probe/reference/timing behavior rather than click handling. |
| Real Edge forced-interaction control | **PASS (browser only)** | Edge 158 completed the official forced-interaction key after a native CDP click, with no Worker source changes or global wrappers. No internal interaction POST plaintext was captured; the dummy token is not treated as a payload reference. |
| Other live Cloudflare solves | **MIXED — see target evidence below** | Real `nlzq.one`, BuyTea and Peet attempts are recorded individually below; this is not a blanket NOT_RUN or universal PASS. |
| ProfileLab native capture | **PARTIAL** | Real Chrome160 captures and offline candidate generation occurred; native replay acceptance was rejected and no candidate was promoted. |
| ProfileLab live browser capture | **ATTEMPTED — NO STABLE PROMOTION** | Authorized Chrome/Edge captures occurred; current native acceptance supports only the documented challenge/Cookie path and unsupported protocols fail closed. |
| ProfileLab local Edge plumbing smoke | **PASS** | `python -m profile_lab.smoke --url https://example.com/ --executable-path "C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe"` exited 0 with `{"challenge_observed": false, "challenge_type": null, "cookie_names": [], "http_status": 200, "status": "PASS", "token_names": []}`. Playwright 1.66.0 was installed only into local `.venv`. This proves start/navigate/observe/close only, not acceptance or Cloudflare solving. |

## Implemented Components

### Cross-Platform CI Task 1: Offline Workflow Implementation

- [x] CI tests Python 3.10–3.13 using pinned `actions/setup-python`, its absolute interpreter path, and `uv run --extra dev`.
- [x] Ubuntu Clippy and Cargo jobs install CMake, Clang, and libclang development files.
- [x] Release builds a three-OS/four-Python matrix with OS-and-Python-qualified artifact names.
- [x] Linux retains manylinux_2_28 and container-local interpreter names; Windows/macOS use the setup-python absolute path.
- [x] Windows/macOS install native prerequisites through conditional shell steps, set `LIBCLANG_PATH`/`GITHUB_PATH`, and validate CMake/Clang discovery.
- [x] Host Maturin builds auto-detect native architecture; Linux alone retains `target: x86_64`.
- [x] Both Maturin paths use `--locked`, Rust `1.98.0`, and explicit libclang development prerequisites.
- [x] Existing Action SHAs, aggregate CI gate, and publish dependency gate are preserved.
- [x] GitHub Actions execution and release-matrix wheel verification: **PASS**. Public Release run `49808813083` completed all 12 builds and all 12 outside-source-tree verification jobs successfully after retrying only cancelled macOS queue entries. Publication remained skipped.

### Task 1: Repository & Upstream Snapshot
- [x] Upstream cfsolve-python source imported
- [x] Python development scaffold with uv/pytest
- [x] `upstream.lock` with source commit and hash

### Task 2: Domain Models & Identity
- [x] Frozen dataclasses for all domain types
- [x] SHA256 request identity with canonical JSON
- [x] Proxy credential exclusion from identity/repr

### Task 3: Cache, Singleflight, Routing
- [x] TTL/LRU clearance cache with full cookie attributes
- [x] Singleflight deduplication with exact-key matching
- [x] Route identity with direct/named/proxy variants

### Task 4: Scheduler & Solver Facade
- [x] Bounded async scheduler with per-host/proxy limits
- [x] Deadline-aware solve with retry budget
- [x] AutoSolver facade with cache/singleflight/scheduler composition
- [x] Graceful shutdown and cancellation

### Task 5: Deterministic Maintenance Pipeline
- [x] Incident model with JSON serialization
- [x] Deterministic classifier (no network I/O)
- [x] Atomic JSON incident store
- [x] CLI with reproduce/classify/export commands

### Task 6: Signed ProfileBundles & Hot-Swap
- [x] Ed25519 sign/verify for profile bundles
- [x] ProfileBundleManifest with compatibility checks
- [x] Atomic hot-swap with drain semantics
- [x] Health check and rollback

### Task 7: Native Integration & Workflows
- [x] `cfsolve_auto_native` namespace with profile resources
- [x] Maturin module path updated to `cfsolve_auto_native._native`
- [x] Rust `browser.rs` imports `cfsolve_auto_native`
- [x] `CfsolveNativeBackend` adapter implementing `NativeBackend`
- [x] Windows bootstrap script (`scripts/bootstrap-windows.ps1`)
- [x] CI workflow with aggregate gate and full-SHA Action pinning
- [x] Maintenance workflow calling shared CLI
- [x] ProfileLab manifest schema and documentation (unvalidated)

### ProfileLab (Tasks 1–4): Offline Implementation Complete

- [x] Authorized-target registry with expiry and target selection
- [x] Deterministic evidence checks (positive/negative oracles, egress evidence)
- [x] Lifecycle-safe capture controller with bounded attempts and cleanup
- [x] Redaction of sensitive values (cookies, tokens, raw HTML, proxy credentials)
- [x] Manifest schema validation (Draft202012Validator)
- [x] Fake native artifact export with digest verification
- [x] CLI with allowlisted JSON output and typed UNAVAILABLE/NOT_RUN results
- [x] GitHub maintenance workflow (manual-only, offline + optional capture)
- [x] Final independent review: **Approved** (no Critical or Important findings)
- [x] Final-review follow-up: `run_acceptance_oracle` no longer disposes the shared
  `BrowserContext.request`; the context owns it and closes it. Regression coverage
  proves a positive acceptance replay leaves the shared request undisposed and a
  second replay on the same request succeeds. Negative-control fresh-context
  request disposal is unchanged. Real Edge plumbing smoke was independently
  repeated and still passes (start/navigate/observe/close only).

**Not implemented / not run:**
- A verified stable live-capture-derived Chrome ProfileBundle (real captures occurred, but native acceptance did not justify promotion)
- Restored generic Chrome/Edge Turnstile acceptance and a complete interstitial flow
- Release-matrix Maturin builds on GitHub
- GitHub Actions execution (workflows created but not triggered)
- Universal production-site compatibility: `nlzq.one` and BuyTea successes are target/Profile/time-specific and do not restore generic Chrome/Edge Turnstile
- Publishing any bundle to a shared release channel

## Extended Local Verification (2026-12-13)

- Official Turnstile matrix: visible/invisible always-pass, visible/invisible
  negative controls, forced-interaction, dummy-secret semantics, cache isolation,
  and local fake proxy plumbing have each passed in at least one corrected run.
  Managed/non-interactive-specific dummy keys are not published and were not
  substituted. Repeated independent solves are not stable: the latest full run
  was **10 PASS / 1 FAIL / 2 NOT_AVAILABLE**, with the repeated request rejected
  after the interaction POST. Raw runs and oracle corrections are retained under
  `.agents/turnstile-matrix`; this is not a claim of a fully green matrix.
- Windows CPython 3.10 and 3.12 wheels were built and imported outside the source
  tree under `python -I` without the upstream `cfsolve` package. Each environment
  passed 52 routing/cache/singleflight/concurrency/retry integration tests.
- A Linux CPython 3.12 `manylinux_2_28_x86_64` wheel was successfully
  cross-built and passed Maturin's auditwheel check (SHA256
  `13078E08A74E973578A9FF7A29BF5979FD9E798FFA442B703FE30AD6EC4EF7AC`).
  Runtime import is **not proven**: the available Alpine VM is musl-based and
  rejected the manylinux tag; direct unpacking also did not load the extension.
  No glibc Linux runtime was available. macOS has no Apple SDK/OSXCross here and
  was neither built nor run. GitHub's 12-wheel matrix remains unexecuted.
- Local signed ProfileBundle lifecycle **PASS** with real native Browser handles:
  Ed25519 verification/promotion, native official-flow token validation, atomic
  hot-swap with lease release, failed-health rollback, and retired-handle
  drain/dispose all passed. Evidence: `.agents/maintenance-e2e/evidence/bundle-lifecycle.json`.
  This used the existing validated Safari profile and an ephemeral test key; it
  was not a live-capture-derived publication or a production release.
- GitHub workflow static verification passed: actionlint 1.7.12 reported zero
  errors across four workflows, YAML 1.2 parsing passed, and all 20 full-SHA
  Action references resolved. CI now explicitly grants only `contents: read`.
  No workflow was dispatched and no branch protection, repository variables, or
  PyPI Trusted Publisher configuration was verified.

## Authorized AO3 Low-Impact Probe (2026-12-13)

The user states that `archiveofourown.org` authorized non-disruptive testing.
Two sequential homepage metadata requests and one native solve were performed,
with no crawling or concurrent requests. The homepage returned HTTP 200 and the
normal `Home | Archive of Our Own` page, with no Turnstile container, challenge
form, or challenge script. Native `Browser.solve` consequently returned
`UnsupportedError: page has no .cf-turnstile container`.

Classification: **NOT_CHALLENGED_ON_CURRENT_ROUTE**. The public page was already
accessible; no clearance was required or issued. This does not prove managed or
interactive challenge solving, cf_clearance replay, other routes, or other IP
regions. No attempt was made to force a challenge through request volume.
Evidence: `.agents/ao3-validation/summary.json`.

A reusable production probe was added under `.agents/production-probe` with 20
passing offline tests. It requires an explicit URL and `--execute`, limits itself
to serial bounded requests, validates Cookie scope before replay, redacts secrets,
and separates challenge clearance from business success.

## Parallel Diagnostics (2026-12-13)

- Two official always-pass solves using the same Browser, 60 seconds apart, both
  completed at the second POST without interaction. This controlled run did not
  reproduce the intermittent rejection and is not a stability fix or proof.
- Chrome zero-POST analysis proved the official dummy keys short-circuit before
  the first `/fo/` XHR. CaptureProxy's separate unbound-POST diagnostics were
  hardened to fail closed with a red-green regression test.
- The glibc Linux runtime attempt reached an Ubuntu QEMU boot environment but did
  not produce a successful wheel import. The VM was stopped; Linux runtime remains
  unverified while the manylinux wheel build/audit result stays valid.

## Native and curl Clearance HTTP (2026-12-13)

- Native `Clearance` now retains the exact `Arc<BrowserClient>` from the solve.
  `Browser.get_cleared(url, clearance)` reuses that client's Cookie jar, TLS/HTTP
  profile, connection pool and route. A loopback regression proves Cookie reuse,
  redirect handling and final-response metadata. On `nlzq.one`, the final wheel
  returned HTTP 200 and a normal 30216-byte page after native solve followed by
  `get_cleared`; no page or Cookie secret was recorded.
- Optional `CurlClearanceClient` supports explicit approximate Profile mappings,
  direct/proxy routes, fresh per-request scoped Cookie jars, response-cookie
  isolation, typed replay/network errors and sanitized diagnostics. curl_cffi is
  lazy and declared as the `curl` extra in both Python distributions.
- Real curl_cffi 0.17.1 replay on `nlzq.one` using `safari260_ios`, the native UA,
  `cf_clearance` and the same direct route returned HTTP 200 and 30216 bytes.
  This is an approximate mapping validated on one target, not universal Profile
  equivalence. Ordinary urllib replay remained rejected and is not supported.
- Independent curl review findings were fixed: duplicate/expired Cookie revival,
  response `Set-Cookie` pollution, raw network-exception retention, path-secret
  diagnostics, constructor cleanup and synchronous Session threading boundaries.
  Offline fake and real localhost contract tests cover these cases.
- Native API review hardening is also included: Rust/Python diagnostic output
  hides bodies, sensitive headers and URL credentials/query/path; cleared GET
  follows only same-origin HTTP(S) redirects, rejects userinfo/downgrades, and
  limits decoded bodies to 16 MiB. Text decoding honors common declared charsets.
  Loopback tests cover cross-origin refusal and secret-free debug output.

## Production Correctness Fixes and BuyTea Validation (2026-12-13)

- High-level native clearance now retains its opaque native handle and actual
  Profile User-Agent; backend exposes `get_cleared`. Proxy path/query participate
  in route identity, unresolved named/system routes fail closed, and clearance
  uses the dedicated native `clear` operation.
- Cache lifetime is bounded by fixed TTL, Cookie `expires` and `max_age` using
  both wall and monotonic clocks. Bundle released candidates cannot be promoted,
  repeated/no-previous rollback is safe, and lease release is atomic.
- Raw native sink output is redacted by default (`raw_sink=True` opts into
  sensitive diagnostics), proxy repr is redacted, CA private keys use atomic
  writes and owner-restricted permissions, and cleared GET requires the initial
  URL to match the clearance origin.
- `https://challenge.buytea.xyz/resources/turnstile`: an earlier native Safari
  attempt returned a token and the page's own form accepted it with HTTP 200.
  A later final-wheel attempt returned UnsupportedError because the new JSD
  detector incorrectly rejected pages containing both JSD and a Turnstile
  container. The detector now rejects JSD-only pages only; mixed Turnstile pages
  remain supported. The final corrected wheel returned a 794-character token in
  8.45 seconds. Token was not recorded.
- `https://challenge.buytea.xyz/resources/interstitial`: native returned a
  clearance Cookie, but the final page remained Cloudflare JSD; `clear` was
  rejected and `get_cleared` still returned JSD. **Not a pass.** A follow-up
  classifier fix now routes that JSD page into the JSD chain instead of falsely
  returning `cleared`; Safari then fails closed because it has no matching
  clean-frame Profile, while Edge still fails earlier at interaction POST.
- `https://challenge.buytea.xyz/` uses Cloudflare JSD (`__CF$cv$params` +
  `/scripts/jsd/`). Native JSD-only support now parses the hidden iframe bootstrap,
  dynamically analyzes the current main.js build, posts the clean-frame report and
  verifies the same-client final page. On 2026-12-14 the packaged
  `edge-158-windows` Profile returned HTTP 200, 17,528 bytes and no JSD/challenge
  markers in about 1.83 seconds. This is one target/Profile/build proof, not
  universal JSD compatibility. `/resources/js-protected` is a different flow:
  an independently built current-source wheel returned `cleared` on its second
  serial attempt after an initial NetworkError; it did not hit the JSD-unsupported
  branch. The final wheel's high-level AutoSolver path also returned clearance
  with a nonempty native UA and retained native handle; `get_cleared` returned
  HTTP 200, 17,327 bytes, and no challenge markers. Do not classify resource
  pages by their path names. Upstream does not provide generic JSD support, and
  no universal feature coverage is claimed.

Final reviewed JSD wheel SHA256:
`8ABBA37ADBC655AA25118E69A7F4E871D2BB19732A0C6921A8BAA1F897F1C081`.
This wheel was built from the current uncommitted worktree after the JSD review fixes;
its packaged `edge-158-windows` Profile was then installed and solved BuyTea `/` with
HTTP 200, 17,528 bytes and no challenge markers in 1.64 seconds. The earlier
production-correctness wheel hash `9CEC1613B07512965B3B882F44D4A53413AB4E468B6253EB49A4E0A4415171D1`
belongs to the pre-JSD build and is not interchangeable with this artifact.

Current audit-final wheel SHA256:
`3E73E851C7C15D8DE20C5347B6112B70C8B9B6E707B9DB038E81349B8871BE8E`.
A clean E:-only CPython 3.12 environment installed this wheel with normal dependency
resolution outside the source tree. `scripts/verify_wheel.py` passed for the high-level
package, `cfsolve_auto.bundle`, native extension, Profile resources, source-aware
Cookie API, `probe_egress`, and absence of browser-driver imports. The final Edge
homepage solve returned `cleared` with HTTP 200, 17,528 bytes and no challenge
markers. The final Safari BuyTea Turnstile solve returned a nonempty 773-byte token
in 6.719 seconds. On the same wheel, `/resources/js-protected` remained unsuccessful:
the direct Safari attempt returned `UnsupportedError` and the high-level attempt
returned `NotChallengedError`. Earlier successes are historical evidence, not a
current stability claim. Stored answers and the reference digest were not changed.

Packaged Edge resource SHA256 (source and wheel copies match):
- `edge-158-windows.json`: `bbf370ab95c5cfa1d34ed8db979d69773d55e689df2401f8c10fc49ea80f5a77`
- `edge-158-windows/answers.json`: `287bc8a619d82766cb953074d4a77d1de0991d2f9181345f2f4162f5a4393175`
- `edge-158-windows/clean-frame.json`: `7e69f0c6e0dd8a941f8eb7d524f486e25887256e320cda0b160d80f6473cc388`

### Experimental WebKit JSD Profile (2026-12-16)

A new opt-in `safari-26-ios-jsd-webkit27-2-headless-experimental` Profile reuses the
existing Safari answers and binds a real Playwright WebKit 27.2 clean-frame. Its
source clean-frame SHA256 is `453fb61440114cc0e166c04d7ba0f5bacf7cf23140938fb566454a1564ceeb25`.
The note explicitly records desktop headless mode, `webdriver=true`, and the
intentional WebKit 27.2 / Safari 26.6.3 iOS version and platform mismatch. It is a
BuyTea protocol experiment, not a stable Safari/Chrome identity.

- Homepage: `cleared`, HTTP 200, 17,528 bytes, no challenge markers, 1.516 seconds.
- Interstitial attempt 1: `cleared`, HTTP 200, 19,006 bytes, no markers, 102.375 seconds.
- Interstitial attempt 2: `cleared`, HTTP 200, 19,006 bytes, no markers, 147.766 seconds.
- Attempt 2's metadata-only artifact sequence proves orchestrator second POST,
  clearance form, a JSD follow-up document, `jsd-payload`/`jsd-response`, and the
  final normal document. Redacted placeholder byte counts are not original sizes.
- `tools.profile_lab.jsd_clean_frame` regenerates a maintenance candidate from
  `about:blank` without reading Cookie values. The production package does not
  import Playwright. These new resources postdate the `3E73…8E` wheel; a rebuilt
  wheel must verify the added Profile before it is considered packaged.

The Chrome160 root-cause investigation also found that every older diagnostic
Chrome donor recorded `n.webdriver` in the true group. `capture::profile::generate`
now requires explicit `n.webdriver` in the false group and rejects true or missing
evidence. A normal non-CDP/non-Playwright Chrome 160 window did reach real Turnstile
success and produced a complete clean two-POST capture. Its candidate has **not**
yet been promoted: the first three native replay attempts failed before navigation
with TCP connect error 10060, while a same-target Safari control returned a token
and the older Chrome160 transport reached the challenge. No Chrome native success
is claimed from that candidate.

## Known Limitations

1. **Official test success is not universal compatibility**: The Windows
   CPython 3.12 Rust/PyO3 wheel obtained a nonempty token from the official
   always-pass Turnstile flow. AO3's current route returned a normal public page
   without a challenge, so no production challenge acceptance or cf_clearance
   replay has been proven there.

2. **Chrome/Edge Turnstile profile still requires a successful recapture**: `chrome-149-linux` still contains
   answers for reference `4909f9e650d082e7`, while the synchronized native
   reference is `f60d35ea941bf6cb`. Loading it fails closed with an instruction
   to recapture through ProfileLab; its digest was not falsified. The default
   Safari profile is synchronized and passed the real solve. A real Edge 158
   recapture attempt completed the official challenge but CaptureProxy recorded
   zero POST/payload sessions, so `build_profile` correctly rejected it with
   `Error: the capture has no POST`. The tested challenge-page host also reset
   connections in both proxied and direct Edge runs. No Chrome answers were
   generated or integrated; see `.agents/chrome-recapture/REPORT.md`.
   Follow-up analysis proved the official dummy keys intentionally return
   `XXXX.DUMMY.TOKEN.XXXX` before the challenge XHR, including after the forced
   interaction click. Those targets cannot produce Profile answers. A separate
   CaptureProxy fail-closed fix now records unbound POSTs and marks their session
   incomplete instead of silently leaving `complete=true`; it does not manufacture
   payloads or make dummy demos suitable for recapture.

   Additional 2026-12-14 evidence: the independent `edge-158-windows` Profile
   passed native JSD homepage solving, but native Turnstile and interstitial still
   return `RejectedError` after interaction POST. A controlled A/B with old
   Chrome149 transport also failed, and a real Edge 159 direct-browser run without
   CaptureProxy produced no token after a real CDP-positioned click. It is not a
   restored Chrome Profile; a successful matching browser capture is still required.

   A later maintenance-only Chrome for Testing 160.0.8195.19 capture on the
   authorized BuyTea Turnstile target produced two real POST payloads and 39 probe
   records. Native `generate_profile` produced a `chrome_capture_160` Profile with
   23 stored probes and reference `f60d35ea941bf6cb`; the generator now supports
   this explicit capture transport. However, the real Chrome interaction run ended
   in `failure_retry` with token length 0 and server outcome `600010`, and native
   replay of the generated Profile also returned `RejectedError`. Therefore these
   are real captured answers but **not a validated/restored Turnstile Profile**;
   they are not integrated as a production Chrome replacement. The same Chrome160
   transport completed the BuyTea JSD homepage with HTTP 200 and no challenge
   markers in a diagnostic run using an explicitly mismatched headless clean-frame;
   that is not a production Chrome identity claim. A separate real Chrome160
   Challenge Page capture produced three complete probe sessions but remained
   HTTP 403; native replay returned `RejectedError` after the second POST. The
   detailed maintenance evidence is retained in `.agents/chrome-160-windows/REPORT.md`.
   Regenerating the Profile from the complete three-POST interaction capture also
   replaced the old geometry with measured Chrome values (577x65 widget, 130x24
   checkbox, DPR 1.5, 922ms loader), but native replay still returned
   `RejectedError`; stale interaction geometry was not the root cause. A native
   Windows non-CDP attempt produced no visible Chrome window or verifiable result.

3. **ProfileLab capture remains incomplete**: Offline registry, evidence,
   lifecycle, redaction, fake-artifact, CLI, and workflow tests are implemented.
   Real Edge official-flow capture was attempted but yielded no probe POSTs, so
   no new Chrome answers could be generated. A local signed hot-swap/rollback
   lifecycle passed using the existing validated Safari profile; no bundle was
   signed from a new live capture or published to a shared channel.

4. **Cancellation is best-effort**: Python can cancel awaiting tasks, but
   strict termination of Rust blocking threads requires native cooperative
   cancellation (not yet implemented).

5. **Core package replacement**: In-process hot-swap manages profile
   bundles only. Core package replacement remains staged/supervised.

6. **Rejected challenges are not retried by production**: Scheduler retries only
   `NetworkError`. The observed intermittent `RejectedError` after interaction
   POST therefore fails the request even when `attempts=3`; maintenance-only
   health-check retries do not change that production behavior.

7. **Direct native transport lacks live validation**: The native `wreq`
   client calls `ClientBuilder::no_proxy()` when no explicit proxy is
   configured, and the offline source-contract regression passes. The extension
   now compiles and imports, but live validation that direct routes bypass
   inherited `HTTP_PROXY`/`HTTPS_PROXY` environment variables has not run.
