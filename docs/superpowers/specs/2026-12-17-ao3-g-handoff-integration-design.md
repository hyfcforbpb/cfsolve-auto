# AO3 g-generation Handoff Integration Design

**Date:** 2026-12-17

**Status:** Selected under the user's standing autonomous-continuation instruction. The handoff is experimental evidence, not a successful solver or an accepted Profile.

## Intent

Use the other agent's AO3 handoff to add the g-generation VM path without discarding this branch's verified binary-envelope/native-body work or repeating the VM research. The handoff's real `canary-35` is a current `/h/g/` page and reaches key-transform recovery; its overlay is a reference implementation that still needs correctness review, tests and completion.

## Evidence and Constraints

- Baseline claimed by the handoff: `chris124567/cfsolve` `044267b64ebf52c35fd0e8d1779e701b4d8a45cc`.
- Real handoff artifacts remain only at `E:\code\test\ao3-cfsolve-handoff-v1`; no raw HTML, orchestrator, program, logs, cookies, URLs or challenge bodies are copied into Git or public artifacts.
- `page.html` contains `/h/g/` and `cFPWv='g'`; the deobfuscated orchestrator is 731,906 bytes and the initial-program base64 is 54,384 bytes. Their hashes are recorded locally.
- The real canary uses switch dispatch (`array false switch true`). Array dispatch and arrow handler conversion were not proven by this canary.
- The handoff still ends with `installed built {}` and a missing key transform. It must not be described as a cleared canary.
- All builds/tests/live runs occur on GitHub Actions. Production remains native and browser-free.
- Online validation uses only `https://challenge.buytea.xyz/resources/turnstile`, `https://challenge.buytea.xyz/resources/js-protected` and `https://challenge.buytea.xyz/resources/interstitial`. AO3 is offline handoff/provenance evidence only; no AO3 live canary is scheduled.

## Approaches

1. **Copy the whole overlay.** Rejected: it reverts `EncodedBody` to `String`, discards arrow-runner/diagnostic code, introduces incomplete `Traces`/arithmetic references and includes debug logs, `/tmp` writes, setup skips and an initialization-reachability bypass.
2. **Rewrite g support independently from raw evidence.** Rejected for this integration: duplicates the other agent's substantial completed research and slows convergence.
3. **Selectively integrate the real canary path.** Chosen: preserve current APIs, port only structures proven necessary by the handoff, add synthetic structure-based tests, then resolve key transform/payload template from actual evidence. Unproven array/arrow/performance experiments stay out.

## Integration Scope

### Include as one coherent VM change

- Factory-wrapped runner recognition and delegated run resolution, while retaining the existing direct function/arrow runner and sanitized shape diagnostics.
- Four-argument VM construction and the handoff's actual switch-dispatch extraction.
- Switch handlers with additional numeric arguments and case fall-through. Handler metadata and arguments must be carried consistently through `Session`, `Machine::ways` and `Invocation` without introducing `Traces`.
- Constructor PC/key helper initialization and the field aliases required by the canary, with role-based tests rather than global assumptions. The helper matcher proves the exact PC/key parameter positions; swapped parameter order is explicitly rejected. Its return value is a structured/boolean match, not the overlay's unused `(usize, usize)` pair.
- Key-transform recovery only after a real listing evidence gate, always preserving `initialization(&listing)` reachability. The current empty `built` map is not sufficient to choose between value resolution, reachability and missing global effects.
- Payload-template recovery is not part of the initial VM integration. It becomes a separate follow-up task only if a real canary passes key transform and then demonstrates that boundary; it must use structural equivalence and uniqueness rather than the handoff's largest-field-count heuristic.

### Exclude unless new real evidence separately requires them

- Array dispatch and all associated `dispatch.rs` array decoding. This design intentionally overrides the audit's broader P1 list because the actual canary is switch-based; array work requires separate real evidence.
- Arrow handler execution, arrow-to-function AST cloning and allocator exposure. Until separate evidence requires it, an arrow handler is an explicit extraction error, never a silent `continue`; no `Callable::Arrow` handler refactor is included.
- `/tmp` program writes, raw script/name/map logging, setup skips and handler `continue` statements.
- `Traces` caching/probe refactor, spare-map recycling and unrelated performance changes.
- Whole-instruction initialization traversal, text-based bind skipping and arbitrary call-template selection.
- Any changes to stable Profiles, answers, production browser dependencies or Release state.

## Interface Preservation

- `SessionEncoder::encode` continues to return `EncodedBody`; raw/text selection remains Profile-driven and one envelope is built once.
- Current `Machine::decode/ways` signatures and `Way.fields` behavior remain; only handler function/argument metadata is added.
- Current `Components` reachable-function traversal, direct arrow runner and `runner_shape_summary` remain.
- Old single-argument switch VMs must produce unchanged extraction/disassembly results.

## Key-transform Evidence Gate

The handoff log was produced while the overlay scanned every instruction PC, so it cannot prove that normal reachability filtering caused the empty map. The existing evaluator also accepts any callee shape for a one-string-argument call. No callee, initialization, global-effect or `g` special-case patch is authorized before the integrated VM produces a real listing.

A bounded maintenance diagnostic must compare full-listing and initialization counts and classify installation paths without names, secrets, source text or URLs: window/alias objects, static/dynamic keys, direct/stored calls, known/unknown string arguments, SetProperty/global-assignment/helper effects and unresolved values. If the target write exists only outside initialization, fix that exact closure/call shape; if its value is a direct call, evaluate that value; if the object/effect is missing, fix the corresponding VM semantics. Each branch has its own failing synthetic test and negative controls.

## Test Strategy

Create small synthetic JavaScript/Listing fixtures that reproduce only the real structures, with renamed identifiers and no raw canary text:

- Direct function/arrow, IIFE factory, nested factory and delegated runner; reject ambiguous and incorrect candidates.
- Four-argument construction, switch numeric handler arguments and fall-through; verify slot-plan and fallback receive identical argument order.
- Constructor helper initialization and field roles; reject incorrect helpers and unrelated same-name fields.
- Initialization ignores uncalled callbacks, includes the evidenced returned/called closure and recovers only the target factory-built global.
- Setter-built payload template, if reached, equals the corresponding object template and rejects ambiguity.
- Existing binary envelope, native bytes, runner diagnostics and old VM tests remain unchanged and green.

Full GitHub Cargo tests, Clippy and Python 3.10–3.13 are mandatory before live acceptance.

## Acceptance and Truthful Status

1. One GitHub native canary against `https://challenge.buytea.xyz/resources/js-protected`, using only public source changes, must progress beyond key transform and produce clearance plus a normal `get_cleared` response, or report the next exact structural boundary.
2. The integrated Ubuntu wheel must then run the authorized normal-Chrome ChallengePage candidate pipeline: complete payload, clean donor, native clearance/get_cleared, 2xx nonempty ordinary page and failing fresh negative control.
3. No success is claimed from overlay provenance, synthetic tests, runner progression or key-transform recovery alone. No stable promotion or Release occurs without real acceptance and explicit authorization.
