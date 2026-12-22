# Strict tally builder recovery

## Scope

- Target worktree: `E:\code\cfsolve-auto\.agents\worktrees\local-runtime-foundation`.
- Reference inspected: `E:\code\cfsolve\src\challenge\tally.rs`.
- Saved first-payload evidence inspected:
  - `E:\code\cfsolve\src\session\tests\challenge_page.rs` (`native-live13` and `native-live17` branches).
  - `E:\code\cfsolve\target\issue-52\live13-first-payload-green.log.utf8`: 1 passed, 0 failed.
  - `E:\code\cfsolve\target\issue-52\live17-first-payload-green.log`: 1 passed, 0 failed.
  - `E:\code\cfsolve\target\issue-52\live13-counter-fix.md` and `live17-tally-fix.md`.
- No challenge was run online. Cargo commands use `CARGO_NET_OFFLINE=true` and the E: target directory; no D: target is used for verification.

## Implementation

`src/challenge/tally.rs` now recognizes a published call only when it resolves to a synchronous, non-generator function declaration with zero call arguments and zero declared parameters. The builder must declare its returned local, create it with an argument-free computed `[1]()` factory, apply only direct computed `[6](local, static_name, 0)` setters, and return that same local. Side-effecting callee expressions, extra statements, subsequent assignment, another factory, nonzero values, incorrect forwarding, and incorrect returns fail closed.

The live17 prefix recovery accepts only builder-local empty helper objects, non-async/non-generator relay function properties that return their first parameter called with the remaining parameters in order, and aliases of known relay properties. Aliased helpers are sealed against later writes; `__proto__` writes are rejected. At the factory, all helper and alias bindings are collected and any read in the factory or subsequent tally/return data flow rejects the builder.

The target lacks the reference tree's `expression::property_setter`. To avoid porting unrelated expression/state behavior, the direct-only three-argument setter parser lives in `tally.rs`; it rejects helper calls and spread arguments and is guarded by the strict computed `[6]` callee check.

## Tests added

All four tests are in `src/challenge/tally.rs`:

1. `recovers_an_indexed_setter_built_tally_published_by_a_caller`: saved-live13-shaped eight-counter builder; checks the global and ordered zero counter names.
2. `ignores_setter_builders_with_unproven_data_flow`: rejects call/declaration arguments, async/generator builders, extra side effects, nonzero factory arguments, external/side-effecting callees, missing local declaration, nonzero setters, wrong return, second factory, and incorrect forwarding.
3. `recovers_an_inert_prefixed_tally_published_by_a_caller`: saved-live17-shaped `IN`/`G0` helper and `Iv_0`/`Ga` alias prefix; checks the global and ordered eight zero counters.
4. `ignores_prefixes_that_affect_the_returned_tally`: rejects dynamic helpers, helper side effects, aliases used as factory/setter/return, returned-object assignment, nonzero factory arguments, and wrong return.

## Verification

### RED before production recovery

Command:

```text
set CARGO_BUILD_JOBS=1
set CARGO_NET_OFFLINE=true
.agents\run-cargo.bat test --release --all-features --locked --lib challenge::tally::tests -- --nocapture
```

Result: **2 passed, 2 failed, 680 filtered out**. Both positive tests failed with `left: None`; both rejection tests passed. The release build completed in 19m23s.

### GREEN after production recovery

The same focused command, with proper exit-status propagation, produced **4 passed, 0 failed, 681 filtered out**. All four tests listed above passed. The optimized rebuild finished in 15m10s.

`rustfmt --edition 2024 --check src/challenge/tally.rs` passed (only the repository's existing nightly-option warnings), and `git diff --check -- src/challenge/tally.rs` passed.

### Full-suite attempts

1. Debug `cargo test --all-features --locked` initially stopped on an unrelated, concurrently edited `src/vm/extract.rs:337` use of removed `ForStatementInit::Expression`. The file changed externally to `as_expression()`; no tally edit was made to address it.
2. The next debug attempt compiled past that error but failed while linking the existing `write_order_check` example: `btls_sys` objects were built with `MD_DynamicRelease` / `_ITERATOR_DEBUG_LEVEL=0` while the debug example expected `MDd_DynamicDebug` / level 2, followed by unresolved `__imp__CrtDbgReport`. No E: artifacts were deleted to work around this local CRT mismatch.
3. Complete `cargo test --release --all-features --locked` with `CARGO_NET_OFFLINE=true`: **passed**. Results were 684 passed / 0 failed for the library, 4 / 0 for `capture-proxy`, 0 / 0 for the root binary, 3 / 0 for the `challenge` binary, and 1 / 0 for doctests. The optimized build finished in 15m25s and the library tests finished in 31.03s.

The only source file changed by this task is `src/challenge/tally.rs`; this report is the only other task file.
