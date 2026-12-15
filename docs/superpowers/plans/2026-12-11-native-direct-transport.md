# Native Direct Transport Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Guarantee that a native request without an explicit proxy cannot inherit system proxy settings, while preserving explicit proxy behavior.

**Architecture:** Make the existing `BrowserClient::try_new` explicitly call wreq's supported `ClientBuilder::no_proxy()` when no proxy is supplied. Validate the branch with a focused source-contract regression test and the complete offline Python suite; native compilation remains separately recorded because MSVC build tools are unavailable.

**Tech Stack:** Rust, wreq, Python/pytest.

**Spec:** `README.md` and `docs/superpowers/plans/2026-12-11-native-direct-transport.md`

## Global Constraints

- Production remains native-only; this change introduces no browser or fallback.
- Explicit proxy routes keep using `Proxy::all(proxy)`; only the no-proxy branch changes.
- Use the already verified `ClientBuilder::no_proxy()` API in `vendor/wreq/src/client.rs`.
- Record actual native test results or blockers accurately; no native success may be inferred from source tests.
- Preserve the complete upstream tree except this targeted transport patch and status evidence.

## Review Focus

- System proxy environment variables must not affect direct routes: Task 1 adds the no-proxy branch contract test.
- Named/explicit proxy routes must retain their existing behavior: Task 1 verifies the original `Proxy::all(proxy)` branch remains.
- Status must not claim this source change was compiled when MSVC linking is unavailable: Task 1 updates the exact evidence.

---

### Task 1: Enforce Native No-Proxy Semantics

**Files:**
- Modify: `src/http/client.rs:110-123`
- Modify: `tests/test_native_backend.py`
- Modify: `docs/STATUS.md`

**Interfaces:**
- Consumes: existing `BrowserClient::try_new` optional proxy and wreq `ClientBuilder::no_proxy()`.
- Produces: direct native clients with automatic system proxy disabled; unchanged explicit proxy construction.

- [ ] **Step 1: Write the failing regression test**

Add `test_native_client_disables_system_proxy_when_no_proxy_is_configured` to `tests/test_native_backend.py`. Read `src/http/client.rs` and assert that the optional-proxy block contains `builder = builder.no_proxy()` in an `else` branch, and that the existing `builder = builder.proxy(Proxy::all(proxy)?)` branch remains.

- [ ] **Step 2: Run the test and verify RED**

Run: `uv run pytest tests/test_native_backend.py::test_native_client_disables_system_proxy_when_no_proxy_is_configured -v`
Expected: FAIL because the no-proxy else branch is missing.

- [ ] **Step 3: Implement the minimal Rust change**

In `src/http/client.rs`, preserve the existing explicit-proxy branch and add exactly the no-proxy branch when `proxy` is `None`, using wreq's supported builder method. Do not change any other transport logic.

- [ ] **Step 4: Verify focused and complete offline checks**

Run: `uv run pytest tests/test_native_backend.py -v`
Expected: PASS.
Run: `uv run pytest -v`
Expected: all tests pass with the new regression included.

- [ ] **Step 5: Record native evidence accurately**

Update `docs/STATUS.md` to describe the no-proxy source patch and its offline regression test while retaining the actual `cargo test` failure caused by missing `link.exe`/MSVC tools and the Visual Studio Build Tools installation failure `0x80070070` caused by insufficient C: disk space. Maturin remains NOT_RUN. Do not claim native compilation or live proxy validation passed.

- [ ] **Step 6: Commit**

```bash
git add src/http/client.rs tests/test_native_backend.py docs/STATUS.md
git commit -m "fix: make direct native routes bypass system proxies"
```

- [ ] **Step 7: Perform scoped independent review**

Generate a review package for this task and verify that the patch is minimal, explicit proxies are unchanged, the test is meaningful, and the native-build status is truthful. No follow-up features belong to this plan.
