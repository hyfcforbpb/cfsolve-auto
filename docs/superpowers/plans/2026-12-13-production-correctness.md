# Production Correctness Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Fix the audited production correctness and security defects before expanding features, then validate a new authorized challenge target.

**Architecture:** Preserve the native session through the high-level backend, use resolved routes and cookie expiry for identity/cache, make bundle leases explicit, and keep sensitive diagnostics opt-in. Independent target validation uses native-first and optional curl replay.

**Tech Stack:** Python 3.10+, Rust/PyO3, pytest, curl_cffi optional, GitHub Actions YAML.

**Spec:** docs/PROJECT-AUDIT-2026-12-13.md

## Global Constraints

No browser production fallback, no push/publication, no blind Rejected retry, no secret/token/Cookie logging. All temporary artifacts under `.agents`. Target requests are serial and low impact.

## Review Focus

- Native clearance handle and actual Profile UA survive `AutoSolver` conversion.
- Different actual proxy URLs never share cache/singleflight; unresolved system/named routes fail closed.
- Cookie expires/max_age bound cache lifetime.
- Repeated rollback/promote/release cannot deadlock or underflow references.
- Raw sink/proxy/CA diagnostics cannot leak secrets by default.

### Task 1: Clearance and route correctness

**Files:** native backend/models/identity/routing, native Profile UA export, tests.

- [ ] Add failing tests for native clearance handle preservation, real UA, backend get_cleared, proxy path identity, unresolved system/named fail-closed, operation/outcome validation.
- [ ] Implement minimal compatible API and actual route resolution.
- [ ] Run Python 3.10/3.12 focused and full tests; native binding tests.

### Task 2: Cookie and bundle lifecycle

**Files:** models/cache, bundle manager, tests.

- [ ] Add failing tests for expires/max_age bounded cache, repeated/no-previous rollback, released/duplicate promote, negative references.
- [ ] Implement wall/monotonic expiry mapping and explicit lease state rules.
- [ ] Run focused and full lifecycle tests.

### Task 3: Sensitive diagnostics and target policy

**Files:** PyO3 Options/sink/capture, CA writers, native GET origin policy, tests/docs.

- [ ] Add failing tests for proxy repr, raw sink opt-in, CA permissions/atomic writes, initial origin mismatch.
- [ ] Implement safe defaults and explicit controlled raw diagnostics.
- [ ] Run native tests, Clippy, format and security regression tests.

### Task 4: Lockfile, coverage matrix and real target

**Files:** uv.lock, README/STATUS/binding docs, upstream comparison and target evidence.

- [ ] Refresh lockfile and document actual upstream coverage rather than claiming all features better.
- [ ] Build final wheel and run all tests.
- [ ] Validate https://challenge.buytea.xyz/ serially with native solve/get_cleared and optional curl replay; record sanitized outcomes and limitations.
- [ ] Independent final review and local commit only.
