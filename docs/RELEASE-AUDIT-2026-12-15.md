# Release Audit — 2026-12-15

## Scope and Method

Five independent read-only agents audited the whole project before upload: native solving and security, Python production runtime, ProfileLab/self-healing, build/release workflows, and test/evidence quality. Targeted fix agents worked in disjoint file scopes. Three final reviewers then re-checked the integrated tree; follow-up findings were fixed and re-reviewed again.

Production remains native-only. Browser/Playwright/CDP code is restricted to `tools/profile_lab` maintenance. No answer, reference digest, challenge result, or acceptance evidence was fabricated to make the audit pass.

## Confirmed Findings and Fixes

### Native solver and transport

- Added source-aware `clear_fetched_with_cookie_sources` in Rust and Python. Legacy `FetchedPage.set_cookies` is explicitly final-response-only, preventing redirect host-only Cookie reattribution.
- Clearance form actions and responses are origin-bound; redirects reject cross-origin, userinfo, and HTTPS downgrade. Anonymous script loads use an isolated empty Cookie jar.
- Capture headers use an allowlist plus sensitive denylist. Authorization, Proxy-Authorization, Cookie, and Set-Cookie cannot be persisted or replayed from generated or legacy Profiles.
- Completion analysis requires a structured posted completion message with compatible object, function, and condition history. Disassembly failures and contradictory paths cannot produce a token.
- Encoded and decoded bodies are bounded across navigation, scripts, challenge/JSD responses, PrivateToken, capture traffic, and DEFLATE expansion.
- Top-level JSD calls terminate with an analysis error instead of looping on the Program parent node.
- Public token/page/Profile/proxy Debug and repr output is redacted to origins, lengths, counts, or fixed messages. `SolveTurnstile` on JSD-only pages returns a typed error rather than panicking.

### Python production runtime

- Proxy RouteIdentity is canonicalized from the actual URL; malformed proxy routes fail closed instead of sharing another route's cache/singleflight or silently using direct.
- Keyed host/proxy semaphores are reference-counted and removed only after holders and waiters drain.
- Singleflight and AutoSolver use shared close tasks with shielded cleanup. Each waiter also enforces its own timeout without cancelling the shared factory.
- Bundle retired generations are not reloaded as live leases. Drain tasks are manager-owned, cancellation-safe, recheck references, and preserve exact generation identity. Re-promoting previous A no longer retires/disposes active A.
- No-op promote consumes only the appropriate unreleased lease. Positive Max-Age without a reliable receive timestamp is rejected by the curl adapter; non-positive Max-Age never enters its jar.

### ProfileLab and self-healing

- Native and Playwright acceptance require a final same-origin 2xx, nonempty body, expected challenge type, configured cookie/token acceptance, negative control, and matching egress. Initial challenge 403 is distinguished from final acceptance.
- Cookie acceptance also enforces domain and path. Browser close can resume after cancellation/timeout, and a later successful attempt clears earlier transient errors.
- Native evidence binds target, capture, Profile, answers, and capture-manifest SHA256. Validate, promote, stable persistence, and rollback re-check those bindings.
- Registry paths are canonicalized for `tools/` execution. Unsupported Turnstile/JSL/interstitial native acceptance fails fast instead of running an inevitable INCONCLUSIVE candidate.
- Candidate and stable artifacts use unique `run_id + run_attempt` names. Consumers query exact artifact names by run ID so both re-run-all and re-run-failed-jobs work.

### Build, release, and repository hygiene

- Wheel metadata declares `cryptography`; verification uses normal dependency installation outside the source tree and asserts both Python packages, bundle imports, native extension, resources, and no browser-driver import.
- Root and Python-binding Cargo crates both run tests and Clippy locally and in CI. CI is reusable by Release.
- Manual wheel-matrix verification cannot publish. Publication additionally requires a tag push, main ancestry, wheel-version match, full CI, isolated wheel verification, and the protected production environment.
- Maintenance uses local fixture paths and persistent versioned store artifacts instead of passing URLs to file-only commands.
- Real challenge fixtures were replaced with minimal synthetic JSD/HTML/TLS/H2 data. Token, URL, and repository-hygiene tests cover them. Upload will use a new orphan `main` snapshot, so sensitive historical blobs are not pushed.

## Controller Verification

- Rust: **381 library + 4 capture-proxy + 3 challenge + 1 doctest passed**.
- Python bindings: **8 passed**, with binding Clippy and rustfmt clean.
- Python 3.12: **567 passed, 2 skipped**.
- Python 3.10: **567 passed, 2 skipped**.
- ProfileLab/ReleaseGate/workflow contracts, Actionlint, `uv lock --check --offline`, and `git diff --check` passed.
- Real release-gate CLI smokes verified candidate rejection without stable downgrade and exact state/validation/Profile/answers/manifest rollback binding.
- Final Windows CPython 3.12 wheel: `9D99A1ECC7AB174AF9DC3839CF372B858733E6A1CE20338DF29DA04F4E33E502`. Normal isolated installation and `verify_wheel.py` passed. Final live checks cleared the Edge BuyTea homepage and produced a 773-byte Safari Turnstile token; js-protected remained unsuccessful and is not claimed as a pass.

## Remaining External Blockers

- Real Chrome/Edge Turnstile and interstitial acceptance are not restored. No universal Cloudflare compatibility or stable solve rate is claimed.
- GitHub-hosted CI and the three-OS/four-Python wheel matrix must be observed after upload. Local verification alone cannot prove hosted Linux/macOS runtime behavior.
- Authorized ProfileLab live promotion requires a configured registry, target-specific native acceptance, egress observation, and real artifacts. Unsupported protocols intentionally remain unpromoted.

This audit is a release-readiness record, not a claim that every Cloudflare target or hosted workflow has already passed.
