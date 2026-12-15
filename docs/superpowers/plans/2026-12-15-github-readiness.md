# GitHub Readiness Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Complete verifiable remaining work, independently audit the whole repository, fix release-blocking findings, and upload the verified source to GitHub without publication or false compatibility claims.

**Architecture:** Keep production native-only and ProfileLab browser maintenance-only. Use independent read-only audits by subsystem, controller-led fixes with regression tests, then a clean wheel and full offline/online verification before pushing.

**Tech Stack:** Rust/PyO3, Python 3.10+, pytest, Cargo/Clippy, Maturin, GitHub Actions, GitHub CLI.

**Spec:** `docs/STATUS.md` and the user's native-only, real-evidence, multi-agent audit and GitHub-upload requirements.

## Global Constraints

- No browser in production solving; no fabricated answers, digest edits, or universal-compatibility claims.
- All local tool/cache/temp writes remain under `E:\code\cfsolve-auto\.agents`.
- No raw cookies, tokens, challenge payloads, proxy credentials, CA keys, or private target authorization data in git/artifacts.
- Do not publish PyPI packages, create release tags, or promote unverified Profiles.
- Upload source only after all Critical/Important audit findings are fixed and full tests pass.

## Review Focus

- Production import graph must never load Playwright/Selenium/browser fallback.
- Candidate evidence must remain target/capture/hash-bound and stable rollback must preserve exact assets.
- Native GET/egress/proxy routes must not leak credentials or silently switch routes.
- Wheel/resource packaging must match source and fail closed for stale Chrome answers.
- Documentation and GitHub status must distinguish live evidence from NOT_RUN or historical results.

---

### Task 1: Repository and Delivery Inventory

- [x] Confirm clean worktree, current HEAD, remote/account state, tracked-file hygiene and final verification baseline.
- [x] Run secret/artifact scans and inspect packaging/workflow entry points.

### Task 2: Independent Multi-Agent Audit

- [x] Audit native solver/JSD/HTTP security and correctness.
- [x] Audit Python runtime/cache/singleflight/bundle/curl behavior.
- [x] Audit ProfileLab/ReleaseGate/Actions self-healing and secret boundaries.
- [x] Audit build/package/cross-platform workflow reproducibility.
- [x] Audit tests, docs and evidence claims for false or misleading readiness.
- [x] Return only reproducible Critical/Important findings with file/line references.

### Task 3: Fix and Reverify

- [x] Add failing regression tests for every confirmed release-blocking finding.
- [x] Implement minimal fixes without expanding scope or changing stored answers.
- [x] Run full Rust, Python 3.10/3.12, Actionlint, packaging and CLI rollback verification.
- [x] Rebuild a clean wheel and recheck authorized real targets without printing secrets.

### Task 4: GitHub Upload and Online Verification

- [x] Review the final diff and commit verified source locally.
- [x] Use the authenticated GitHub account; if `cfsolve-auto` does not exist, create it as a private repository to avoid unintended public exposure.
- [x] Push the verified branch, configure the default branch only if needed, and confirm the remote commit equals local HEAD.
- [ ] Observe automatically triggered CI; manually run only non-publishing workflows that need no unconfigured secrets or registry variables.
- [x] Fix online failures when reproducible and repeat verification.

Status note: main CI and offline ProfileLab passed. Release `49591591369` built 10/12 wheels; the full verify matrix remains blocked after macOS queue cancellations and GitHub's subsequent account-payment/spending-limit error.

### Task 5: Final Report

- [x] Report commit, repository URL, verification evidence, and remaining external blockers separately.
- [x] Do not mark the overall technical goal complete unless real Chrome/Turnstile/ChallengePage and interstitial acceptance are actually restored.
