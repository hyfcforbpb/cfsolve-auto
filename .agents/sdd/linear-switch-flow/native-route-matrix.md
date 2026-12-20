# Current-source native BuyTea route matrix — corrected

**Date:** 2026-12-21

## Latest protected-only matrix: b77e66f source

**Latest verdict:** **No protected route cleared in run 50652496640.** All three protected routes failed before current challenge or clearance evidence was observed. There is no easiest cleared protected route. Home and public were not contacted and remain ineligible for clearance.

- Required full CI: [50651706671](https://github.com/hyfcforbpb/cfsolve-auto/actions/runs/50651706671), exact source **`b77e66ff02e76108df50f1c1f69468bf496df073`**, passed Python 3.10–3.13, Clippy, Cargo Tests, and CI Gate before dispatch.
- Online run: [50652496640](https://github.com/hyfcforbpb/cfsolve-auto/actions/runs/50652496640), native job `156297079059`, started `2026-12-20T16:47:59Z`, completed `2026-12-20T16:54:11Z`.
- Exact online source: **`848da7377cf76e2472d20a9e4e92786acaddb171`**. Its only delta from `b77e66f` is `.github/workflows/native-route-matrix.yml`, removing Home/public from the execution loop. Production source is unchanged.
- Native `edge-158-windows` release wheel; no browser driver, hybrid replay, or external solver. Offline canary contracts and all seven route-classification controls passed before the attempts.
- Only `turnstile`, `interstitial`, and `js-protected` ran, serially, once each, with a 120-second solve/GET bound and no retries. Home/public remained `OPEN_CONTROL` and were not run.

| Protected route | Actual result / stage | Fixed evidence fields | Elapsed |
|---|---|---|---:|
| `/resources/turnstile` | **FAILED / key_transform**, `UnsupportedError` | `attempts=1`, `fresh_challenge_observed=false`, `fresh_clearance_observed=false`, `cf_clearance=false`, `token_only=false`, `protected_clearance=false`, `clearance_claim_valid=false` | 1,246 ms |
| `/resources/interstitial` | **FAILED / constructor_pc**, `UnsupportedError` | Same false clearance/evidence fields; no token or `get_cleared` | 1,098 ms |
| `/resources/js-protected` | **FAILED / key_transform**, `UnsupportedError` | Same false clearance/evidence fields; no token or `get_cleared` | 1,044 ms |

**Protected total: 0 cleared / 3 failed.** No route reached `get_cleared`. The green workflow status denotes completed diagnostics/artifact upload, not clearance. Shorter failing elapsed times do not make a route easier to clear.

### Fixed-field diagnosis and minimal code boundaries

This analysis uses only the three downloaded JSON artifacts and the matching local source. No additional online request was made. The artifacts contain **no `install_shapes` object**, no `target_rejection`, no raw native error, no PC/key values, and no initializer expression. Therefore narrower causes cannot be claimed from this run.

| Route | What the fixed fields prove | What they do not establish | Next minimal code boundary |
|---|---|---|---|
| Turnstile and JS-protected | `error_stage` maps a message containing `key transform` to `key_transform`; category is `UnsupportedError`. | Cannot distinguish `TargetRejection::UnknownCallee` / `NotFactory`, missing `factory_sources`, callee-resolution failure, or an earlier `Source::machine` / disassembly failure. `factory_sources` exists in this source; absence of the function is not the failure. No `install_shapes` integers were emitted, so fault/opcode/PC/key counts are **unavailable, not zero**. | `src/challenge/installed.rs:420-423`: `read` calls `source.disassemble(program)`, which reaches `Source::machine` at `src/script.rs:48-58`. Only after that succeeds does `read_listing` call `audit::factory_sources` at `src/challenge/installed.rs:425-427`. Callee resolution is `Reader::prove` at `src/challenge/installed.rs:310-355`; unresolved source becomes `TargetRejection::UnknownCallee` at lines 338-344. The fixed fields do not locate which of these sequential boundaries failed. |
| Interstitial | `constructor_pc` maps specifically from the text `sets no program counter register`; category is `UnsupportedError`. | No actual PC/key numeric pair or initializer source was recorded. It does not show which helper, field copy, argument, or assignment shape was unrecognized. | `src/vm/session.rs:552-555`: `recover_state` reads `constructed.pc` and fails before reading `constructed.key` at lines 556-559. `constructed.pc` is assigned only by the recognized three-argument PC/key initializer at lines 391-406 or the register-index assignment at lines 494-506. The helper shape is checked by `pc_key_initializer` at lines 201-250. This is a `Source::machine` → `Machine::try_new` → `Session::try_new` constructor-recognition boundary (`src/script.rs:48-58`, `src/vm/machine.rs:72-84`, `src/vm/session.rs:100-143`), not evidence of a factory/callee failure. |

The smallest additional diagnostic boundary, if a future authorized run is separately requested, is fixed non-sensitive classification at these existing branches: distinguish `Source::machine`/disassembly from `Reader::prove` rejection, and record constructor PC recognizer branch plus safe integer shape counts. This run does not justify changing production code or selecting a factory fix.

Downloaded artifact: `native-route-matrix`, artifact ID `17377350381`. Local copies are in `native-route-matrix-b77e66f-artifact/`.

| Evidence file | SHA-256 |
|---|---|
| `matrix-turnstile.json` | `f79282bf433710180f3610dae7571a0d934616e7810f10a27978a3a33c2f354f` |
| `matrix-interstitial.json` | `d35cba203452f0b9b716ff8d77ed77df365443fb70fbedb624a98915672810ca` |
| `matrix-js-protected.json` | `cb3e4fdc11d1d5c9efd970e2b10270f25c05c5963cc5c419ec785f9f4d961244` |

No Cookie values, tokens, raw response bodies, or native exception messages were printed or uploaded. Stable was not promoted.

## Historical corrected matrix: 2026-12-20

**Historical verdict:** **No native protected-route clearance is established by run 50619696272.** Home `/` is an **OPEN_CONTROL**, not the JS Detection target. JS Detection is `/resources/js-protected`. All three protected routes attempted in that run failed at `key_transform`. The earlier JSD-root clearance claim in this report is retracted.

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
