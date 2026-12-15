# Stack Probe Dataflow Adaptation Design

## Intent and success criterion

Make the native-only solver handle the currently observed Cloudflare Error-stack probe so the public Cloudflare Turnstile dummy demo can return a real token. A successful unit/build test is not a substitute for the live result; record any subsequent failure exactly.

## Evidence and root causes

The captured live program has 39 probes. Probe 30 is structurally an Error-stack probe, not PerformanceEntries despite the shared numeric index. It is not paired with reference 28 because the distinctive-string Jaccard score is 1/3, below the global 0.35 threshold. Lowering that threshold or forcing reference 28 would risk false pairings and computed stack answers have no stored replay record.

Output recovery currently expects one non-header hexadecimal field. The live probe writes both the actual stack result and a separate window/globalThis output. The VM dataflow proves `Reflect.construct(Error, [])` → `.stack` → record field `_0ba0…`; `_dcae…` is unrelated output and `_1ea…` is header data. The fix must recover that dataflow, not a field name or index.

After output recognition, stack reconstruction also fails on an IIFE-wrapped two-argument forwarding helper used to call `Reflect.construct`. The existing alias tracker handles direct bindings and array slots but misses this forwarding shape. Recovery must follow the exact argument mapping and include the anonymous forwarding frame, preserving the reflected JavaScriptCore stack semantics.

## Approaches

1. **Lower the similarity threshold or force replay:** rejected because it can misclassify PerformanceEntries and cannot supply computed stack data.
2. **Hardcode probe 30 or the observed field:** rejected because names, indices, and programs change between sessions.
3. **Structural dataflow and exact forwarder recovery:** selected. Identify the stack output from construction/read/store relationships and support the proven forwarding function shape with ambiguity rejection.

## Implementation constraints

- No hardcoded probe indices, session-specific field names, fabricated stacks, or token shortcuts.
- Preserve existing legacy string-table/XOR recognition and all current probe families.
- Add focused unit fixtures for multiple output fields and the forwarding IIFE. Use the captured live artifacts for local integration diagnosis without committing multi-megabyte session data.
- Keep all builds/caches/temp files under the main `.agents` directory.
- Production remains native-only; no browser fallback.

## Verification

Run focused tests, all Rust tests, Clippy, and the Python suite; rebuild the unified wheel. Then run the native-only public Turnstile demo and record either a nonempty token (without printing it) or the exact next failure. One demo success is scoped evidence, not universal Cloudflare compatibility.
