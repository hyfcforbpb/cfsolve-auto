# Offline Gate 0 fixture gate

**Date:** 2026-12-21
**Workspace:** `E:\code\cfsolve-auto\.agents\worktrees\local-runtime-foundation`
**Result:** **PASS — 13 complete saved fixtures validated; native-live12 is explicitly missing.**
**Scope:** inventory, integrity, provenance, and bounded staleness checks only. This gate does not execute challenge JavaScript, run a native solve, or claim clearance.

## Deliverables

- [Gate 0 manifest](../../../tests/fixtures/gate0/manifest.json) — source identity/length, program artifact and decoded identity, decoded length/FNV-1a64, route/build, expected stage/outcome, and independent oracle references.
- [Bounded validator](../../../tools/profile_lab/offline_fixture_gate.py) — local file reads only; no network, browser, subprocess, or artifact upload.
- [Validator tests](../../../tests/test_offline_fixture_gate.py) — exact live1–live13 coverage, sensitive-field rejection, real saved-artifact validation, stale source/program/oracle mutation, and placeholder/invalid-Base64 rejection.

The manifest contains **no cookies, tokens, secrets, raw source, decoded program bytes, request payloads, or response payloads**. Oracle markers are short ASCII evidence labels, not payload content. Raw saved artifacts remain in their original local roots and were not copied into the repository or uploaded.

## Roots and route/build semantics

- `reference`: `E:\code\cfsolve`, principally the saved samples under `target/issue-52/`.
- `capture`: `E:\code\cfsolve-auto`, principally `.agents/current-buytea/` and `.agents/differential/direct-vm/out/`.
- Every fixture's route is `/resources/js-protected`; `build` is the exact saved build identifier, not a claim about the current executable or current worktree behavior.
- `expected` is the deepest stage supported by the cited **independent saved oracle**. `pass` is an offline reference/browser result, not an online native clearance result. `fail` and `http_400` preserve a proven negative boundary rather than inventing success.

Relevant reference sample drivers include `E:\code\cfsolve\examples\vm_snapshot.rs` for saved listing evidence and `E:\code\cfsolve\examples\solver_profile.rs` for the retained live11 offline deobfuscation. The current BuyTea 32-state Chrome oracle is the same input family used by `g0-prefix-gate.md`; it is not a native `MATCH` claim.

## Exact validated coverage

Full hashes and oracle file hashes are in the manifest. Source SHA-256 values below are the exact deobfuscated-source identities used by validation.

| Build | Source SHA-256 | Decoded program bytes | FNV-1a64 | Expected stage / outcome | Independent oracle |
|---|---|---:|---|---|---|
| buytea-current | `9c1c92258bd54946a081079a7744e62b684077abcabb69ab2b16a311b1bc4554` | 40,877 | `97aa8bacfe79b20e` | `chrome_prefix_32` / pass | Sanitized 32-state Chrome sequence; PC/key chains complete |
| native-live1 | `332542c7d63f0af941c57c4afe275d7b1c04abbe2306e5e4d798a6fba3079c78` | 40,772 | `acb0c4ef1eca5545` | `prepared_session` / pass | Final reference report records live1 key-transform test OK |
| native-live2 | `c0291844bb4e7ba56adeefc343b9ba5fe0ca049f509680f93a1bf452958e9373` | 40,885 | `5e10f6f24023add6` | `prepared_session` / pass | live2 key-transform integration 1/1 GREEN |
| native-live3 | `c624ee9daa8c913419fa6351fa8e74bdb25c78ce5792113ae2fcdba4c2e88af6` | 40,885 | `58a97d307fe04d87` | `machine_constructor` / pass | Constructor regression recovers realm indices, PC=30, key=50 |
| native-live4 | `b72a586f078534041141f2a8436c1630114ab9159707d6f036d84f7d9aba4557` | 40,885 | `570268ea2ae1b167` | `key_transform` / fail | Reference report retains 1,244 instructions / 19 failures and missing key transform |
| native-live5 | `4e9f84f3c6ff0c6cc92d1de0f40b1489477ce349350efd5e213ad3b38520e6a4` | 40,893 | `4315befe50fd791d` | `prepared_session` / pass | 3,074-instruction zero-failure listing and PreparedSession recovery |
| native-live6 | `746d1015aa7ce5e181d1ffca07a6e4f3a49c5bed6e59764eff126051a98eb553` | 40,748 | `efa8ca620d515413` | `prepared_session` / pass | 3,080-instruction zero-failure listing and PreparedSession recovery |
| native-live7 | `1022218dd82a49340487cc9a74102742828ffff72059da56b737bda09e5d165f` | 40,897 | `b7650dd719c760b5` | `prepared_session` / pass | 3,084-instruction zero-failure listing and PreparedSession recovery |
| native-live8 | `02d309f5cbb35653e98e5d3af601a72025455bb657405be4e5fdb25d6091e018` | 40,727 | `08ef4937ec70e2e4` | `prepared_session` / pass | Saved live8 PreparedSession 1/1 GREEN |
| native-live9 | `bf69ba85900cff2e27a9d949efae690c5ea1dee7c0354584a2c671d60732e3e2` | 40,833 | `216aa1ec133c242d` | `prepared_session` / pass | 3,074-instruction zero-failure listing and PreparedSession 1/1 GREEN |
| native-live10 | `2013c6bc304f881f1ae71a5775d0964ff8c32f093240aa0e9df5c36f606e8965` | 40,869 | `762b27c5c02945bc` | `first_payload` / pass | Independent first-payload sender-field validation 1/1 GREEN |
| native-live11 | `27927ccddd0a9b162678103e3b170d5104bfcf70c6ba1ff1eecd9047a253d5ef` | 40,874 | `c70772139dc66454` | `prepared_session` / pass | Target/codec/zero-probe session validation 1/1 GREEN |
| native-live13 | `9a62927e38c73689591ea8b53f9b6eb25a0926b88880d8a2db1fef6e14e513cf` | 40,794 | `4c2a2f8a10d21e60` | `first_post` / HTTP 400 | Saved run report plus independent first-post analysis |

### Special provenance notes

- **buytea-current:** the program is decoded from the saved `opcode43-snapshot.json` field. Its independent oracle is the separate sanitized Chrome sequence, not the snapshot itself.
- **native-live11:** the original online run timed out before saving deobfuscated source. The manifest uses the later retained offline products `native-live11-deobfuscation/profile.deobfuscated.js` and `initial-program.txt`; it does not relabel the online timeout as a VM result.
- **native-live13:** no separate `initial-program.txt` was retained. The validator therefore statically reads the three long Base64 template literals in the saved deobfuscated source, requires exactly three candidates and one unique literal, and verifies literal length/SHA-256 plus decoded length/SHA-256/FNV. No new raw program file was created.
- **native-live4:** this is intentionally a negative expected boundary. It must not be counted as PreparedSession coverage.
- **native-live13:** HTTP 400 is the proven first-POST boundary. There is no stage2, second orchestrator, clearance form, or native `get_cleared` coverage.

## Missing held-out builds and coverage gaps

### native-live12 — missing complete fixture

The saved live12 run and bounded retry failed while downloading the orchestrator. Only `page.html` was retained. The following are required to be absent and are checked by the validator:

- `target/issue-52/native-live12/orchestrator.js`
- `target/issue-52/native-live12/orchestrator.deobfuscated.js`
- `target/issue-52/native-live12/initial-program.txt`

The missing entry is pinned to `native-live12-report.md` and its `operation timed out` evidence. If any required-absent artifact appears later, validation fails and forces reclassification instead of silently leaving a stale “missing” claim.

### Other held-out gaps

- No post-live13 numbered build is represented; no unknown build is inferred or synthesized.
- `buytea-current` is an additional saved build/oracle pair, not a substitute for live12 and not evidence of a different protected route.
- This manifest has **no complete turnstile, interstitial, or jsd-root source + initial-program + independent-oracle fixture**. Existing route-matrix JSON files record route outcomes only and are not promoted to VM fixtures.
- The reference PreparedSession/first-payload results do not establish that this worktree's current VM reaches those stages. In particular, `g0-prefix-gate.md` records the current BuyTea native attempt stopping at `NATIVE_FAILURE:machine`; the Chrome 32-state oracle is not native prefix compatibility.
- No entry proves native `cf_clearance`, native `get_cleared`, stage2, or second-orchestrator success.

## Bounded validation and staleness controls

For every present fixture the validator checks:

1. exact live1–live13 coverage: each build appears exactly once as present or missing;
2. safe relative paths and allowlisted roots;
3. source byte length and SHA-256;
4. program artifact SHA-256, strict canonical Base64, decoded SHA-256, decoded length, and FNV-1a64;
5. nonempty/nonconstant decoded programs, rejection of missing/ambiguous source literals, and unique source/decoded-program identities across builds;
6. expected stage/outcome syntax and placeholder/sensitive-field rejection;
7. independent oracle SHA-256 and marker presence, with oracle/source/program path separation;
8. live12 required-absent paths and its independent missing-build oracle.

Bounds: 32 fixtures, four oracles per fixture, 1 MiB manifest, 2 MiB source, 4 MiB program container, 1 MiB decoded program, 4 MiB per oracle, and 64 MiB aggregate reads. Errors contain labels and paths only, never artifact contents.

## Reproduction and observed evidence

```powershell
.\.venv\Scripts\python.exe -m tools.profile_lab.offline_fixture_gate tests/fixtures/gate0/manifest.json
.\.venv\Scripts\python.exe -m pytest tests/test_offline_fixture_gate.py -q
.\.venv\Scripts\python.exe -m pytest -q
```

Observed validator summary:

```json
{"status":"ok","validated_fixtures":13,"total_bytes_read":10866908,"error_count":0}
```

Observed targeted result: **5 passed**, with no warnings in the project virtualenv. Observed final complete Python suite: **981 passed, 2 skipped in 23.87s**. The system Python lacked the optional `jsonschema` test dependency during an initial full-suite collection attempt; the project virtualenv supplied the declared dependencies and completed cleanly. No online command, browser session, raw-artifact upload, or production VM execution was performed.
