# ProfileLab Playwright Driver Design

## Intent

Replace ProfileLab's lazy placeholder with a real maintenance-only browser driver. Production `cfsolve_auto` remains native-only and gains no browser dependency or fallback.

## Selected Approach

Use Playwright's async Chromium driver behind the existing `BrowserDriver` protocol. A positive Cookie-clearance check requires the named cookie, a successful response, and absence of challenge markers when replaying the target through the current context. A negative control uses a fresh context without clearance; a non-challenge success there means the negative control unexpectedly passed and therefore invalidates the capture.

Alternatives considered: a custom CDP client would duplicate lifecycle/navigation work; fake-only testing cannot prove the real driver starts and navigates. Playwright is therefore the smallest maintainable implementation.

## Scope

- Launch a caller-selected Chromium/Edge executable with bounded navigation and observation.
- Record HTTP status, challenge markers/type, cookies/tokens, and sanitized summary artifacts without logging raw values.
- Implement positive Cookie-clearance replay and a fresh-context negative control.
- Return a typed capability error for generic token acceptance, which requires a target-specific token receiver not present in the current model.
- Close context, browser, and Playwright even after partial startup/failure.
- Install Playwright only as a maintenance dependency and in the authorized GitHub capture job.

## Non-Goals

- No production browser path or fallback.
- No claim that a local browser smoke test solves Cloudflare.
- No generic Turnstile token acceptance proof.
- No real native `CaptureProxy` build claim; native compilation remains separately blocked.

## Verification

Offline fake-Playwright tests cover launch/navigation/observation/oracles/cleanup and secret confinement. A local real Edge smoke test may verify start/navigate/observe/close against a reserved non-Cloudflare HTTPS page, clearly labeled as browser plumbing only. GitHub and live Cloudflare execution remain NOT_RUN until actually run.
