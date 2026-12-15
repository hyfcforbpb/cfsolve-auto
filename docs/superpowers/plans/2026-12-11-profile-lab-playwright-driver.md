# ProfileLab Playwright Driver Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Replace ProfileLab's lazy browser placeholder with a real, lifecycle-safe maintenance driver and verify its offline contracts plus real local Edge startup/navigation.

**Architecture:** Implement the existing `BrowserDriver` protocol with Playwright async Chromium. Cookie acceptance uses current-context replay and a fresh-context negative control; generic token acceptance is explicitly unsupported. Browser code and dependencies remain maintenance-only.

**Tech Stack:** Python 3.10+, Playwright async API, pytest/pytest-asyncio, GitHub Actions, local Microsoft Edge.

**Spec:** `docs/superpowers/specs/2026-12-11-profile-lab-playwright-driver-design.md`

## Global Constraints

- No browser dependency/import/fallback enters production `python/cfsolve_auto` or production dependency manifests.
- Positive Cookie acceptance requires the named cookie, a 2xx/3xx replay response, and no challenge markers; HTTP 200 alone is insufficient.
- Negative control uses a fresh context without clearance; unexpected non-challenge success invalidates the capture.
- Generic token acceptance raises `DriverCapabilityError` rather than guessing a receiver or returning a fake pass.
- Raw HTML, cookies, tokens, proxy credentials, and Playwright error details must not leak through repr, manifests, or smoke output.
- Real Edge smoke proves browser plumbing only, never Cloudflare solving or native CaptureProxy behavior.

## Review Focus

- Partial startup or close failures must still release every created resource: Task 1 adds lifecycle tests.
- A solved-looking page with no named cookie or a fresh-context non-challenge response must fail acceptance: Task 1 adds positive/negative oracle tests.
- Proxy credentials or raw challenge content in exceptions must not leak: Task 1 adds sanitized-error/artifact tests.
- Missing Playwright must remain a typed capability error: Task 1 preserves lazy-import tests.
- GitHub offline tests must install their actual JSON Schema dependency, while only authorized capture installs Playwright: Task 2 adds dependency/workflow tests.

---

### Task 1: Real Maintenance Playwright Driver

**Files:**
- Create: `tools/profile_lab/playwright_driver.py`
- Test: `tests/profile_lab/test_playwright_driver.py`
- Modify: `tools/profile_lab/pyproject.toml`

**Interfaces:**
- Produces: `create_driver(*, executable_path: str | None = None, headless: bool = True, proxy_url: str | None = None, navigation_timeout_ms: int = 30000, observe_delay_ms: int = 1000) -> BrowserDriver`.
- Implements: existing `start`, `navigate`, `observe`, `run_acceptance_oracle`, `run_negative_control`, and `close` methods without changing the protocol.

- [ ] **Step 1: Write fake-Playwright contract tests**

Use injected fake async Playwright/browser/context/page/request objects to test startup, navigation, observation, positive/negative oracles, partial-startup failure, complete cleanup, and idempotent close. Cover turnstile/challenge/jsl marker detection, named-cookie requirements, challenge-free replay, unexpected negative-control acceptance, token capability errors, and sanitized summary artifacts. Assert no raw HTML/cookie/token/proxy value appears in repr or raised driver errors.

- [ ] **Step 2: Run tests and verify RED**

Run: `uv run pytest tests/profile_lab/test_playwright_driver.py -v`
Expected: FAIL because `tools.profile_lab.playwright_driver` does not exist.

- [ ] **Step 3: Implement the async Playwright driver**

Launch Chromium with optional executable/proxy configuration, create context/page, record the navigation response, and wait a bounded observation delay. Detect only explicit Cloudflare markers, collect raw secrets solely inside `BrowserObservation`, and emit a sanitized `capture-summary.json` artifact. Implement current-context Cookie replay and fresh-context negative control. Wrap browser errors in safe driver exceptions without raw details, and close all resources even after partial startup.

- [ ] **Step 4: Add the maintenance optional dependency**

Add a `browser` optional dependency on Playwright to `tools/profile_lab/pyproject.toml`. Do not add it to production dependencies or the root runtime dependency set.

- [ ] **Step 5: Verify focused and complete offline tests**

Run: `uv run pytest tests/profile_lab/test_playwright_driver.py tests/profile_lab/test_runner.py -v`
Expected: PASS.
Run: `uv run pytest -v`
Expected: all tests pass.

- [ ] **Step 6: Commit**

```bash
git add tools/profile_lab/playwright_driver.py tools/profile_lab/pyproject.toml tests/profile_lab/test_playwright_driver.py
git commit -m "feat: add real maintenance playwright driver"
```

### Task 2: Reproducible Workflow Dependencies and Real Edge Smoke

**Files:**
- Create: `tools/profile_lab/smoke.py`
- Modify: `pyproject.toml`, `uv.lock`, `.github/workflows/profile-lab.yml`, `docs/STATUS.md`, `tools/profile-lab/README.md`
- Test: `tests/profile_lab/test_browser_smoke.py`, `tests/profile_lab/test_workflow.py`

**Interfaces:**
- Produces: `python -m profile_lab.smoke --url <https-url> [--executable-path <path>]` with allowlisted JSON output, and a GitHub authorized-capture job that explicitly installs its maintenance browser.

- [ ] **Step 1: Write smoke/workflow/dependency regression tests**

Verify smoke output contains only allowlisted fields and closes the driver on success/failure; production manifests exclude Playwright; root development/test dependencies include JSON Schema; the authorized capture job installs Playwright/Chromium while the offline job does not install a browser.

- [ ] **Step 2: Run tests and verify RED**

Run: `uv run pytest tests/profile_lab/test_browser_smoke.py tests/profile_lab/test_workflow.py -v`
Expected: FAIL for the missing smoke command and workflow/dependency gaps.

- [ ] **Step 3: Implement the maintenance smoke command and dependency updates**

Use the real driver with explicit start/navigate/observe/close and sanitized JSON output. Add JSON Schema to root development/test dependencies and refresh `uv.lock`. Update the authorized GitHub job to install Playwright and Chromium explicitly; do not add a browser install to offline tests.

- [ ] **Step 4: Verify offline tests and install the maintenance browser locally**

Run: `uv run pytest tests/profile_lab -v` and `uv run pytest -v`.
Expected: all tests pass.
Install Playwright into the local development environment only, without adding it to production dependencies.

- [ ] **Step 5: Run the real local Edge smoke**

Use the detected Edge executable at `C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe` and the reserved URL `https://example.com/`. Record actual exit status and sanitized observation. This proves only launch/navigation/observation/cleanup; do not run an acceptance oracle or claim Cloudflare success. If the smoke fails, record the exact error and do not mark it PASS.

- [ ] **Step 6: Update status and commit**

Record offline test counts, real Edge smoke outcome, and remaining native/GitHub/Cloudflare NOT_RUN checks in `docs/STATUS.md` and `tools/profile-lab/README.md`. Commit with message `test: verify maintenance edge browser plumbing`.

### Task 3: Independent Browser Driver Review

- [ ] **Step 1: Review lifecycle ownership, oracle correctness, secret confinement, dependency isolation, workflow reproducibility, and smoke-evidence wording.** Require file:line findings.
- [ ] **Step 2: Fix every confirmed Critical/Important finding using RED-GREEN tests, then rerun the owning tests and full suite.**
- [ ] **Step 3: Update `docs/STATUS.md` with only evidence that was actually collected.**
- [ ] **Step 4: Commit any review/status changes with message `docs: record browser driver verification status`.**
