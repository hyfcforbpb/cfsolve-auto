# ProfileLab

> **Status: offline maintenance components and real local Edge plumbing smoke PASS; native/live capture NOT_RUN.**

ProfileLab contains authorized-target validation, deterministic evidence checks,
a lifecycle-safe capture controller, and a lazy native capability adapter. It is
maintenance-only and is not part of the production `cfsolve_auto` package.

## Offline coverage

The tests under `tests/profile_lab/` use fake drivers and local fixtures to cover:

- authorized registry loading, expiry, and target selection;
- positive/negative acceptance oracles and egress evidence;
- bounded capture attempts, cleanup, redaction, and manifest validation;
- typed native `UNAVAILABLE` and `NOT_RUN` results when no capture has run;
- validated fake artifact export and composition with existing ProfileBundle
  signing models;
- CLI redaction, production dependency isolation, and workflow safety contracts.

Current offline evidence: `uv run pytest tests/profile_lab -v` → **121 passed**;
`uv run pytest -v` → **330 passed**. These tests do **not** compile the native
extension or validate a Cloudflare challenge. They use fake drivers for browser
contracts; the separate real Edge smoke below is not an offline test. Fake capture
output is test evidence only.

## Authorized CLI

From the repository root, with the maintenance tools on `PYTHONPATH`:

```powershell
$env:PYTHONPATH = (Get-Location).Path
python -m profile_lab capture --target <id> --registry <path>
```

On POSIX shells, use `PYTHONPATH="$PWD" python -m profile_lab ...` from `tools/`.
The target ID must exist in the validated registry and have unexpired explicit
authorization. Output is allowlisted JSON with no authorization ticket, oracle
name, cookies, tokens, raw HTML, or proxy credentials. An unknown target is
`REJECTED`; a missing native extension is `UNAVAILABLE`, not success.

The CLI currently stops at `NOT_RUN` when native code is importable but an
explicit browser-driver/live-capture configuration has not been supplied. It
does not implement or claim unattended live Cloudflare capture.

## Real local Edge plumbing smoke

The smoke command performs only `start`, `navigate`, `observe`, and `close`; it
never runs an acceptance oracle. Output is allowlisted JSON containing status,
HTTP status, challenge marker metadata, and cookie/token names only. Errors are
sanitized and cleanup is attempted on success and failure. Playwright is a
maintenance-only dependency, not a production dependency.

From `tools/`, with the repository root on `PYTHONPATH` and Playwright installed
into the local development environment only:

```powershell
python -m profile_lab.smoke --url https://example.com/ --executable-path "C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe"
```

Actual local result with Playwright 1.66.0: exit code **0**, **PASS**:

```json
{"challenge_observed": false, "challenge_type": null, "cookie_names": [], "http_status": 200, "status": "PASS", "token_names": []}
```

This proves only real Edge start/navigation/observation/cleanup against the
reserved page. It is not an authorized live capture, acceptance result, native
validation, or Cloudflare solve. GitHub Actions, native capture, and live
Cloudflare checks remain **NOT_RUN**.

## Native and signing boundaries

`tools/profile_lab/native_capture.py` imports `cfsolve_auto_native` only when a
capability or generation operation is requested. `generate_profile` delegates
validation to the existing native API. Missing native support returns a typed
result and never creates a substitute profile.

Successful validated capture artifacts can be exported with a sanitized
`CaptureManifest`. Artifact names and SHA256 digests are checked before writing.
The existing `ProfileBundleManifest`, `sign_bundle`, and `verify_bundle` models
remain the signing boundary; this task does not sign or publish a bundle.

## GitHub maintenance workflow

`.github/workflows/profile-lab.yml` is manual-only. Its offline job runs
`uv run pytest tests/profile_lab -v` and does not install a browser. Only the
authorized capture job explicitly installs Playwright and Chromium. That job runs only when the
`run_authorized_capture` input is true **and** both `PROFILE_LAB_REGISTRY` and
`PROFILE_LAB_TARGET` repository variables are explicitly configured. The
aggregate gate requires offline success and rejects failed/cancelled capture;
a skipped capture is recorded as skipped, not as a live pass.

The workflow uses the repository's verified full Action SHAs. It has not been
triggered on GitHub, and no native or live Cloudflare validation is claimed.
