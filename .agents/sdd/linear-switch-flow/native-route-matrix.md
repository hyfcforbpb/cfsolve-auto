# Current-source native BuyTea route matrix — corrected

**Date:** 2026-12-20

**Corrected verdict:** **No native protected-route clearance is established by run 50619696272.** Home `/` is an **OPEN_CONTROL**, not the JS Detection target. JS Detection is `/resources/js-protected`. All three protected routes attempted in that run failed at `key_transform`. The earlier JSD-root clearance claim in this report is retracted.

## Route classification

| Route key | URL | Classification | Clearance eligibility |
|---|---|---|---|
| `home` | `https://challenge.buytea.xyz/` | **OPEN_CONTROL** | **Never** counts as protected clearance, even if a `cf_clearance` Cookie or ordinary HTTP 200 is returned |
| `public` | `https://challenge.buytea.xyz/resources/public` | **OPEN_CONTROL** | **Never** counts as protected clearance |
| `turnstile` | `https://challenge.buytea.xyz/resources/turnstile` | **PROTECTED** | Requires current-attempt evidence and acceptance; a token alone is not clearance |
| `interstitial` | `https://challenge.buytea.xyz/resources/interstitial` | **PROTECTED** | Requires current-attempt evidence and acceptance |
| `js-protected` | `https://challenge.buytea.xyz/resources/js-protected` | **PROTECTED — JS Detection** | Requires current-attempt evidence and acceptance |

This correction follows the live Home route links reported by the lead. It does not infer protection from a path name, a Cookie, or a normal response.

## Actual online outcomes — no clearance pass

- Online run: [GitHub Actions 50619696272](https://github.com/hyfcforbpb/cfsolve-auto/actions/runs/50619696272), native job `156194374975`.
- Exact executed source: **`f893e9743480b7362177c120a17ffc2d01d8e62f`**.
- Production source base: `b9db1b11d1d90a1b8b05c7b41f3f50729ed28ef5`.
- Runner: GitHub `ubuntu-latest`; locked release wheel; existing native `edge-158-windows` implementation. No browser fallback, external solver, experimental hybrid replay, or `native_replay` was used.
- Each route ran once with a 120-second solve/GET bound and no retries. The workflow's green status means the diagnostic job and artifact upload completed, not that any protected route cleared.

| Executed key | Correct route meaning | Actual result / stage | Corrected interpretation |
|---|---|---|---|
| `jsd-root` | Home `/`, **OPEN_CONTROL** | Native returned a clearance-shaped outcome; Cookie present; same-origin HTTP 200, 17,528 bytes, no markers; 358 ms | **NOT A PROTECTED CLEARANCE PASS.** The old runner lacked route and current-challenge gates. Its `CLEARED` label is invalid. |
| `turnstile` | Protected Turnstile | `FAILED / key_transform`, `UnsupportedError`; 1,608 ms | No token, no clearance, no `get_cleared` |
| `interstitial` | Protected interstitial | `FAILED / key_transform`, `UnsupportedError`; 1,468 ms | No clearance, no `get_cleared` |
| `js-protected` | **Protected JS Detection** | `FAILED / key_transform`, `UnsupportedError`; 1,355 ms | No clearance, no `get_cleared` |

**Protected-route total: 0 cleared / 3 failed.** There is no easiest cleared protected route in this run. Home's fast open response is not a candidate for that ranking.

The original artifact was emitted by the old, insufficient classifier. It is retained only as a historical diagnostic record, not as clearance evidence:

| Historical file | SHA-256 |
|---|---|
| `matrix-jsd-root.json` | `6eb4d2da554d964a965e276dc065c53c0fb84a27f291c9bb87f08990eea6ee78` |
| `matrix-turnstile.json` | `98bb6b86d1c95f79eb14ef6a64c9fb2719d79383be68704ee3a0575c720905d0` |
| `matrix-interstitial.json` | `fb5c46ce1055a25f7c7740622a4a8073aa1be891987cca36f7e1a5d40ea0eeda` |
| `matrix-js-protected.json` | `665a828d3f43f8b270c80dd2b00faf697f50e0dc0867fbc134222dd191f025a4` |

## Fail-closed correction

The maintenance-only `tools/profile_lab/native_route_matrix.py` now:

1. Classifies Home and `/resources/public` as `OPEN_CONTROL` before any success decision. They return `status=OPEN_CONTROL`, `protected_clearance=false`, and `clearance_claim_valid=false`, and cannot produce the CLI's protected-clearance success exit.
2. Uses a fresh metadata-only sink for each solve with `raw_sink=false`. Artifact bodies and progress messages are discarded; only fixed artifact names are retained.
3. Requires `page.html` from the current solve as `fresh_challenge_observed` and `jsd-payload.json` or `clearance-form.json` from that same solve as `fresh_clearance_observed`. These native artifacts are emitted when the current challenge is received and when its JSD payload or clearance form is submitted.
4. Rejects a protected Cookie/ordinary-page outcome without those events as `NO_CURRENT_CHALLENGE` or `NO_CURRENT_CLEARANCE`, before `get_cleared` can be counted as acceptance.
5. Still requires a nonempty `cf_clearance` and a same-origin, 2xx, nonempty, challenge-marker-free `get_cleared` response after the freshness gates. A Turnstile token remains insufficient.

This is a maintenance-oracle correction, not a production solver change. No new online route attempt was made while applying or testing the correction.

## Regression evidence

`tests/profile_lab/test_native_route_matrix.py` exercises the real runner with an offline native test double:

- Home and public cannot count as clearance even with a Cookie and challenge/JSD artifact names.
- A protected Cookie and ordinary 200 without a current challenge is rejected.
- A current challenge without a current clearance exchange is rejected.
- Protected success requires both current events and an accepted same-origin page.
- A JSD exchange is accepted only on the protected JSD route.
- An open control cannot produce the CLI success exit.

The initial regression run failed against the old implementation (`7 failed`), including missing route/freshness controls. After the runner correction and repair of the offline fixture, the focused result is **`7 passed`**; the focused file together with the existing native-canary contracts is **`80 passed`**. The complete offline Python suite is **`953 passed, 2 skipped`**. The workflow runs the negative controls before any future explicitly authorized matrix execution and labels Home/public as negative controls.

The correction is committed as **`37261887ed54c447f87191d1948bc558871420c6`**. Offline GitHub CI [run 50624804969](https://github.com/hyfcforbpb/cfsolve-auto/actions/runs/50624804969) passed Python Tests 3.10–3.13, Clippy, Cargo Tests, and CI Gate; no new online matrix was dispatched.

## Source and promotion scope

The original matrix commits added only maintenance workflow/runner files; no production Rust, binding, Profile, or Stable-channel code/data was changed. This correction likewise changes only the maintenance runner, its offline tests, workflow, and this report. **Stable was not promoted.**

Base-source CI: [GitHub Actions 50617454777](https://github.com/hyfcforbpb/cfsolve-auto/actions/runs/50617454777), exact SHA `b9db1b11d1d90a1b8b05c7b41f3f50729ed28ef5`: Clippy, Cargo Tests, Python Tests 3.10–3.13, and CI Gate passed. This historical CI result does not validate the old clearance oracle.

No Cookie values, tokens, raw response bodies, or native exception messages were printed or uploaded. The first direct dispatch of the new standalone workflow was rejected with HTTP 404 before any job or target request; the run above was the only online matrix execution.
