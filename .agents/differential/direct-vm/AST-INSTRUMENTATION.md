# AST / structural VM instrumentation

Name-independent replacement for the string-anchor instrumenters
(`state-instrument.cjs`, `browser-instrument.cjs`). The live differential failed
with `anchor pV-args expected 1 found 0` because runner variants rename
functions/registers/the handler table. This path discovers the same structures
from the AST and instruments the **actual** identifier names.

## Files

- `discover.cjs` — structural discovery (Acorn AST). No identifier-name matching.
- `ast-instrument.cjs` — span-edit instrumentation using discovered names.
- `recorder.cjs` — shared `window.__vmState` serializer (extracted from
  `state-instrument.cjs`).
- `test_ast_instrument.cjs` — offline tests (`node --test`), 10/10 passing.
- `test-fixtures/renamed-real.js` — identifier-renamed copy of the real artifact.
- `test-fixtures/renamed-vm.js` — synthetic renamed-functions fixture.
- `package.json` — pins `acorn@8.15.0`.

## What discovery finds (by structure, not name)

| Structure | Predicate |
|---|---|
| handler table | 200–256-element array assignment that is the object of a detached-sequence computed call whose index is a register read |
| `pR` dispatch | function containing `(0, TABLE[reg])(m)` (literal-0 sequence prefix) |
| `pi` dispatch | function containing `(loc, TABLE[reg])(m)` (identifier sequence prefix) |
| caller (`gbb`) | calls `pi` with the same arity as the dispatch `pi` params + references `pR`; has the `length===0` selection guard |
| entry (`pV`) | contains `new <MachineClass>(...)` and references the caller |

Missing/ambiguous structure throws `UnsupportedAnchor` (`code:
"unsupported_anchor"`) with a bounded, source-free detail object (counts/kinds
only — never raw source text).

## Usage

```powershell
# install the pinned dependency first (offline-friendly)
npm install --prefer-offline --no-audit --no-fund acorn@8.15.0

# instrument the fixed decoded script
node ast-instrument.cjs ../mirror/record/buytea/script.js -o out/script.aststate.js

# instrument a LIVE variant (capture the served orchestrator, then):
node ast-instrument.cjs <variant.js> -o out/script.aststate.js

# run the offline tests
node --test test_ast_instrument.cjs
```

The output is `RECORDER + edited source`. The recorder (everything before
`window._cf_chl_opt`) is name-independent and is injected early via
`Page.addScriptToEvaluateOnNewDocument`; `cdp_state.py` already points at the AST
output.

## Injected hooks (using discovered names)

- entry: `window.__vmState.recordPV(arguments)` at function-body start
- caller: `recordGBB(<params...>)` at body start
- `pi`: `recordPiEntry(<params...>)` at body start; index wrapped
  `(loc, TABLE[(recordPiDispatch(reg,keyReg),reg)])(m)`
- `pR`: `recordPrEntry(<params...>)` at body start; index wrapped
  `(0, TABLE[(recordPrDispatch(reg,keyReg),reg)])(m)`

The key-register argument is the dispatch function's second parameter, discovered
from its params. Detached receiver and index value are always preserved.
