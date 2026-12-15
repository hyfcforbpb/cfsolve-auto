# Native Clearance HTTP Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Provide native-first cleared-page access and an optional curl_cffi clearance client with real compatibility evidence.

**Architecture:** Rust owns solving and native HTTP/session semantics. Python optionally exports a validated clearance to curl_cffi without making it a solver dependency.

**Tech Stack:** Rust, PyO3, wreq, Python 3.10+, pytest, optional curl_cffi.

**Spec:** docs/superpowers/specs/2026-12-13-native-clearance-http-design.md

## Global Constraints

Production never imports/starts a browser. curl_cffi is optional and lazy. No urllib clearance replay. All temporary artifacts stay under `.agents`; no push/publication. Target tests are serial and low impact.

## Review Focus

- Cookie scope/expiry and secret redaction: test wrong-domain, insecure and expired cookies.
- Profile mismatch: test unknown or approximate mappings fail explicitly.
- Route mismatch: test direct and proxy routes are preserved.
- Native session reuse: test returned cookies are actually used by native GET.
- Optional dependency absence: test importing `cfsolve_auto` never imports curl_cffi.

### Task 1: Native cleared-page GET

**Files:** Rust HTTP/session API, PyO3 browser/types bindings, native binding tests.

- [ ] Add failing tests for same-client GET with clearance cookies, status/final URL/body, invalid URL and proxy behavior.
- [ ] Implement the smallest native GET and Python response type that preserves existing solve APIs and secret-safe repr.
- [ ] Run focused tests, full native tests, Clippy and rebuild the unified wheel.
- [ ] Validate `nlzq.one` native solve followed by native GET without printing page or Cookie secrets.

### Task 2: Optional curl_cffi adapter

**Files:** `python/cfsolve_auto/curl_client.py`, errors/models as needed, `tests/test_curl_client.py`, optional dependency metadata/docs.

- [ ] Add failing tests for lazy import, profile mapping, cookie scope, direct/proxy route, sanitized response and `ClearanceReplayRejected`.
- [ ] Implement `CurlClearanceClient` with explicit supported profile mappings and no automatic solve/retry/browser behavior.
- [ ] Run Python 3.10/3.12 tests and package isolation checks.
- [ ] Install curl_cffi only into an E-side test environment and run at most three serial `nlzq.one` replay attempts, recording sanitized evidence.

### Task 3: Integration and documentation

**Files:** README, STATUS, binding documentation and final commit.

- [ ] Document native-first as default and curl as optional, including approximate-profile limitations.
- [ ] Review both diffs together and run complete native/Python/workflow suites.
- [ ] Commit locally only; report real native/curl outcomes and remaining limitations.
