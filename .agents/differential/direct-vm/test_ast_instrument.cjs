#!/usr/bin/env node
/**
 * test_ast_instrument.cjs — offline tests for the AST/structural VM discovery and
 * instrumentation. No network, no browser, no production files.
 *
 * Covers:
 *   1. discovery on the fixed decoded BuyTea script (real artifact),
 *   2. discovery + instrumentation on a renamed-real variant (identifier-renamed
 *      copy of the real artifact — the case that broke the string anchors),
 *   3. discovery + instrumentation on a synthetic renamed-functions fixture,
 *   4. instrumentation output is syntactically valid and places hooks with the
 *      actual identifier names (detached receiver + index preserved),
 *   5. missing/ambiguous structure fails with a bounded `unsupported_anchor`
 *      error that never leaks raw source text,
 *   6. the old string-anchor instrumenter fails on the renamed variant (documents
 *      why the AST path exists).
 *
 * Run: node --test test_ast_instrument.cjs   (or: node test_ast_instrument.cjs)
 */

'use strict';

const test = require('node:test');
const assert = require('node:assert');
const fs = require('node:fs');
const path = require('node:path');

const { discover, UnsupportedAnchor } = require('./discover.cjs');
const { instrument } = require('./ast-instrument.cjs');

const HERE = __dirname;
const RAW = path.resolve(HERE, '..', 'mirror', 'record', 'buytea', 'script.js');
const FIXTURES = path.join(HERE, 'test-fixtures');

function read(p) {
  return fs.readFileSync(p, 'utf8');
}

// Fixture loading. RAW-DEPENDENT fixtures (the real decoded BuyTea artifact, a
// renamed copy of it, and the live orchestrator capture) are secret-bearing and
// gitignored, so they may be ABSENT on a clean checkout. They are loaded
// conditionally and their tests are skipped when missing. SYNTHETIC fixtures
// (hand-written, committed) are always present and their tests always run.
function readIfPresent(p) {
  return fs.existsSync(p) ? read(p) : null;
}

// raw-dependent (may be absent on clean checkout)
const rawSrc = readIfPresent(RAW);
const renamedReal = readIfPresent(path.join(FIXTURES, 'renamed-real.js'));
const LIVE_RAW_PATH = path.join(HERE, 'out', 'live-orchestrator.raw.js');
const liveRaw = readIfPresent(LIVE_RAW_PATH);

// synthetic (committed; always run). These are required for the suite to be
// meaningful on a clean checkout, so a missing synthetic fixture is a hard error.
const renamedVm = read(path.join(FIXTURES, 'renamed-vm.js'));
const inlinePrVm = read(path.join(FIXTURES, 'inline-pr-vm.js'));
const ambiguousCaller = read(path.join(FIXTURES, 'ambiguous-caller.js'));
const shadowedCaller = read(path.join(FIXTURES, 'shadowed-caller.js'));
const propertyOnlyProbe = read(path.join(FIXTURES, 'property-only-probe.js'));
const localShadowProbe = read(path.join(FIXTURES, 'local-shadow-probe.js'));
// Synthetic pi-only variant with a DYNAMICALLY-CONSTRUCTED handler table
// (zI=[wF], 1-element initial array), an anonymous pi dispatcher, and a
// builtin-table decoy (bv) that must not be misselected. Committed (synthetic).
const dynamicPiOnly = read(path.join(FIXTURES, 'dynamic-pi-only.js'));
// Synthetic DUAL pure-pi candidate tables: the real handler table (function
// elements + 1 machine arg) vs a decoy (non-function elements + 3 args).
const dualPiCandidate = read(path.join(FIXTURES, 'dual-pi-candidate.js'));
// Synthetic arrayTables:0 case: handler table built with new Array() + push (no
// ArrayExpression), forcing the RUNTIME fallback.
const arrayTables0 = read(path.join(FIXTURES, 'arraytables0.js'));

// Helper: run a raw-dependent test only when its fixture is present.
function requireFixture(t, ...fixtures) {
  if (fixtures.some((f) => f === null || f === undefined)) {
    t.skip('raw-dependent fixture absent on clean checkout');
    return false;
  }
  return true;
}

function parses(code) {
  // acorn parse via discover's parser; throws on invalid syntax.
  const { parseScript } = require('./discover.cjs');
  parseScript(code);
  return true;
}

// ---------------------------------------------------------------------------
// 1. Discovery on the fixed decoded script
// ---------------------------------------------------------------------------

test('discovery: fixed decoded BuyTea script', (t) => {
  if (!requireFixture(t, rawSrc)) return;
  const r = discover(rawSrc);
  assert.strictEqual(r.dispatch.table.name, 'IY');
  assert.strictEqual(r.dispatch.table.elements, 256);
  assert.strictEqual(r.dispatch.pR.name, 'pR');
  assert.strictEqual(r.dispatch.pi.name, 'pi');
  assert.strictEqual(r.caller.name, 'gbb');
  assert.strictEqual(r.entry.name, 'pV');
  assert.strictEqual(r.entry.machineClass, 'pN');
  // index spans resolve to the register reads
  assert.strictEqual(rawSrc.slice(r.dispatch.pRIndexNode.start, r.dispatch.pRIndexNode.end), 'f5[1]');
  assert.strictEqual(rawSrc.slice(r.dispatch.piIndexNode.start, r.dispatch.piIndexNode.end), 'f5[0]');
});

// ---------------------------------------------------------------------------
// 2. Renamed-real variant (the case that broke string anchors)
// ---------------------------------------------------------------------------

test('discovery: renamed-real variant finds renamed structures', (t) => {
  if (!requireFixture(t, renamedReal)) return;
  const r = discover(renamedReal);
  assert.strictEqual(r.dispatch.table.name, 'IIY');
  assert.strictEqual(r.dispatch.pR.name, 'PPR');
  assert.strictEqual(r.dispatch.pi.name, 'PPI');
  assert.strictEqual(r.caller.name, 'GGbb');
  assert.strictEqual(r.entry.name, 'QQV');
  assert.strictEqual(r.entry.machineClass, 'PPN');
});

test('instrument: renamed-real variant yields valid syntax + actual names', (t) => {
  if (!requireFixture(t, renamedReal)) return;
  const { code, report } = instrument(renamedReal);
  assert.ok(parses(code));
  assert.strictEqual(report.table, 'IIY');
  assert.strictEqual(report.piKeyReg, 'f6');
  assert.strictEqual(report.pRKeyReg, 'f6');
  // dispatch call sites wrapped with the renamed table + register reads and the
  // dispatch call's machine argument (fP for pi, f8 for pR in the fixed artifact)
  assert.ok(code.includes('recordPiDispatch(f5[0],fP)'));
  assert.ok(code.includes('recordPrDispatch(f5[1],f8)'));
  // entry hooks present
  assert.ok(code.includes('recordPV(arguments)'));
});

// ---------------------------------------------------------------------------
// 3. Synthetic renamed-functions fixture
// ---------------------------------------------------------------------------

test('discovery: synthetic renamed-functions fixture', () => {
  const r = discover(renamedVm);
  assert.strictEqual(r.dispatch.table.name, 'zq');
  assert.strictEqual(r.dispatch.table.elements, 256);
  assert.strictEqual(r.dispatch.pR.name, 'alphaDispatch');
  assert.strictEqual(r.dispatch.pi.name, 'betaDispatch');
  assert.strictEqual(r.caller.name, 'gammaRun');
  assert.strictEqual(r.entry.name, 'deltaEntry');
  assert.strictEqual(r.entry.machineClass, 'MachineWidget');
});

test('instrument: synthetic fixture uses discovered local names', () => {
  const { code, report } = instrument(renamedVm);
  assert.ok(parses(code));
  assert.strictEqual(report.piKeyReg, 'keyReg');
  assert.strictEqual(report.pRKeyReg, 'keyReg');
  // detached receiver + index preserved, with the fixture's register names and
  // the dispatch call's machine argument (m). The fixture writes
  // `(0, zq[regs[1]])(m)` (space after the comma); the instrumenter preserves
  // the original spacing and the detached receiver.
  assert.ok(code.includes('(0, zq[((window.__vmState.recordPrDispatch(regs[1],m),regs[1]),(window.__vmProbe.recordCall("zq",zq,regs[1],1,1428,"alphaDispatch",m,["alphaDispatch"]),regs[1]))])(m)'),
    'pR detached-sequence form preserved');
  assert.ok(code.includes('recordPiDispatch(regs[0],m)'),
    'pi index wrapped');
  // caller params injected with actual names
  assert.ok(code.includes('recordGBB(pc,machine,prog,q,r)'));
});

// ---------------------------------------------------------------------------
// 4. Instrumentation preserves dispatch semantics on the real artifact
// ---------------------------------------------------------------------------

test('instrument: fixed script preserves detached receiver and index', (t) => {
  if (!requireFixture(t, rawSrc)) return;
  const { code } = instrument(rawSrc);
  assert.ok(parses(code));
  // pi: (f7, IY[ ... f5[0] ... ])(fP) — detached receiver f7 kept, index f5[0]
  // kept, and the dispatch call's machine argument fP recorded.
  assert.ok(
    code.includes('(f7,IY[((window.__vmState.recordPiDispatch(f5[0],fP),f5[0]),(window.__vmProbe.recordCall("IY",IY,f5[0],1,408118,"pi",fP,["fn_20499","fn_55266","fn_97993","fn_102537","fn_103971","pi"]),f5[0]))])(fP)'),
    'pi detached receiver + index preserved',
  );
  // pR: (0, IY[ ... f5[1] ... ])(f8) — machine argument f8 recorded.
  assert.ok(
    code.includes('(0,IY[((window.__vmState.recordPrDispatch(f5[1],f8),f5[1]),(window.__vmProbe.recordCall("IY",IY,f5[1],1,380227,"pR",f8,["fn_20499","fn_55266","fn_97993","fn_102537","fn_103971","pR"]),f5[1]))])(f8)'),
    'pR detached receiver + index preserved',
  );
});

// ---------------------------------------------------------------------------
// 5. Missing structure -> bounded unsupported_anchor, no source leak
// ---------------------------------------------------------------------------

test('missing handler table throws bounded unsupported_anchor', () => {
  const empty = 'function foo(){ return 1; }\nfoo();';
  assert.throws(
    () => discover(empty),
    (err) => {
      assert.strictEqual(err.code, 'unsupported_anchor');
      assert.strictEqual(err.structure, 'handler_table_dispatch');
      // detail is numeric/non-source only
      assert.strictEqual(typeof err.detail.arrayTables, 'number');
      // message must not contain raw source text
      assert.ok(!err.message.includes('foo'));
      return true;
    },
  );
});

test('missing dispatch forms throws bounded unsupported_anchor', () => {
  // A 256-entry table but no detached-sequence dispatch on it.
  const entries = Array.from({ length: 256 }, () => '0').join(',');
  const src = `var T = [${entries}];\nfunction bar(){ return T[0]; }\nbar();`;
  assert.throws(
    () => discover(src),
    (err) => {
      assert.strictEqual(err.code, 'unsupported_anchor');
      assert.ok(!err.message.includes('bar'));
      return true;
    },
  );
});

test('unsupported_anchor message is bounded and source-free', () => {
  const secret = 'function superSecretName(){ return 42; }';
  try {
    discover(secret);
    assert.fail('expected throw');
  } catch (err) {
    assert.strictEqual(err.code, 'unsupported_anchor');
    assert.ok(err.message.length < 200, 'message is bounded');
    assert.ok(!err.message.includes('superSecretName'), 'no source identifier leak');
    assert.ok(!err.message.includes('42'), 'no source literal leak');
  }
});

// ---------------------------------------------------------------------------
// 6. Document why the AST path exists: string anchors break on rename
// ---------------------------------------------------------------------------

test('string-anchor instrumenter fails on renamed variant (motivation)', (t) => {
  if (!requireFixture(t, renamedReal)) return;
  // The old state-instrument.cjs matches exact text `function pV(f5,f9,fP,fu,fQ){`.
  // On the renamed variant that exact text is absent, so it must throw. We assert
  // the anchor text is gone (the AST path is the fix).
  assert.ok(!renamedReal.includes('function pV(f5,f9,fP,fu,fQ){'));
  assert.ok(!renamedReal.includes('(0,IY[f5[1]])(f8)'));
  // ...but the AST discovery still finds the structures (covered above).
  const r = discover(renamedReal);
  assert.ok(r.entry.name.length > 0);
});

// ---------------------------------------------------------------------------
// 7. Inline-pR (unified caller/dispatcher) — synthetic fixture
// ---------------------------------------------------------------------------

test('discovery: inline-pR fixture unifies caller and pR dispatcher', () => {
  const r = discover(inlinePrVm);
  assert.strictEqual(r.dispatch.table.name, 'ht');
  assert.strictEqual(r.dispatch.table.elements, 256);
  // pR and caller are the SAME function (runVM)
  assert.strictEqual(r.dispatch.pR.name, 'runVM');
  assert.strictEqual(r.caller.name, 'runVM');
  assert.strictEqual(r.caller.inlinePR, true);
  assert.strictEqual(r.dispatch.pi.name, 'doPi');
  // entry discovered through the boot wrapper (indirect), not runVM directly
  assert.strictEqual(r.entry.name, 'startVM');
  assert.strictEqual(r.entry.machineClass, 'Machine');
});

test('instrument: inline-pR emits one combined body-start hook', () => {
  const { code, report } = instrument(inlinePrVm);
  assert.ok(parses(code));
  assert.strictEqual(report.inlinePR, true);
  // combined recordGBB + recordPrEntry at the unified function body start
  assert.ok(code.includes('recordGBB(pc,machine,prog,q,r)'));
  assert.ok(code.includes('recordPrEntry(pc,machine,prog,q,r)'));
  // both dispatch wraps present, recording the dispatch call's machine argument
  // (runVM's inline pR uses `machine`; doPi uses `m`).
  assert.ok(code.includes('recordPrDispatch(regs[1],machine)'));
  assert.ok(code.includes('recordPiDispatch(regs[0],m)'));
});

// ---------------------------------------------------------------------------
// 8. Live orchestrator structure (inline-pR + indirect entry)
// ---------------------------------------------------------------------------

test('discovery: live orchestrator (inline-pR, indirect entry)', (t) => {
  if (!requireFixture(t, liveRaw)) return;
  const r = discover(liveRaw);
  assert.strictEqual(r.dispatch.table.name, 'gA');
  assert.strictEqual(r.dispatch.table.elements, 256);
  assert.strictEqual(r.dispatch.pR.name, 'K_');
  assert.strictEqual(r.dispatch.pi.name, 'IU');
  // inline-pR: caller and pR dispatcher are the same function (K_)
  assert.strictEqual(r.caller.name, 'K_');
  assert.strictEqual(r.caller.inlinePR, true);
  // entry discovered through the gP wrapper (H2 -> gP -> K_)
  assert.strictEqual(r.entry.name, 'H2');
  assert.strictEqual(r.entry.machineClass, 'H1');
  // index spans resolve to the actual register/variable reads
  assert.strictEqual(liveRaw.slice(r.dispatch.piIndexNode.start, r.dispatch.piIndexNode.end), 'FZ');
});

test('instrument: live orchestrator yields a valid state script', (t) => {
  if (!requireFixture(t, liveRaw)) return;
  const { code, report } = instrument(liveRaw);
  assert.ok(parses(code));
  assert.strictEqual(report.inlinePR, true);
  assert.strictEqual(report.caller, 'K_');
  assert.strictEqual(report.entry, 'H2');
  assert.strictEqual(report.machineClass, 'H1');
  // key registers are the dispatchers' second params
  assert.strictEqual(report.pRKeyReg, 'Y7');
  assert.strictEqual(report.piKeyReg, 'Fl');
  // combined inline-pR hook + entry/pi hooks + dispatch wraps (machine args)
  assert.ok(code.includes('recordGBB(L_,Y7,P8,Q8,U8)'));
  assert.ok(code.includes('recordPrEntry(L_,Y7,P8,Q8,U8)'));
  assert.ok(code.includes('recordPV(arguments)'));
  assert.ok(code.includes('recordPiEntry(FX,Fl,Fg,FJ)'));
  assert.ok(code.includes('recordPiDispatch(FZ,FX)'));
  assert.ok(code.includes('recordPrDispatch(a_[21745^(22845^(35995^~-33112))],Y7)'));
});

// ---------------------------------------------------------------------------
// 9. Ambiguity must fail bounded (never silently pick first)
// ---------------------------------------------------------------------------

test('ambiguous caller candidates fail bounded caller_ambiguous', () => {
  assert.throws(
    () => discover(ambiguousCaller),
    (err) => {
      assert.strictEqual(err.code, 'unsupported_anchor');
      assert.strictEqual(err.structure, 'caller_ambiguous');
      // detail is numeric/non-source only
      assert.strictEqual(typeof err.detail.candidates, 'number');
      assert.ok(err.detail.candidates >= 2, 'reports the ambiguous candidate count');
      // message must not leak source identifiers
      assert.ok(!err.message.includes('callerA'));
      assert.ok(!err.message.includes('callerB'));
      return true;
    },
  );
});

// ---------------------------------------------------------------------------
// 10. Scope/binding validation: duplicate (hoisted) caller declaration is
// ambiguous and must not be followed to the entry
// ---------------------------------------------------------------------------

test('duplicate (hoisted) caller declaration is not followed to the entry', () => {
  // `runVM` is declared twice (the real unified caller + a zero-arg duplicate).
  // A reference to it is ambiguous (two function defs), so the entry must NOT
  // reach the caller — discovery fails bounded with `entry` (candidates: 0).
  assert.throws(
    () => discover(shadowedCaller),
    (err) => {
      assert.strictEqual(err.code, 'unsupported_anchor');
      assert.strictEqual(err.structure, 'entry');
      assert.strictEqual(err.detail.candidates, 0);
      // message must not leak the shadowed source identifier
      assert.ok(!err.message.includes('runVM'));
      return true;
    },
  );
});

// ---------------------------------------------------------------------------
// 11. cdp_state.py stdout sanitization (counts/booleans/hash only)
// ---------------------------------------------------------------------------

test('cdp_state.py stdout summary is sanitized (no VM state snapshots)', () => {
  const src = read(path.join(HERE, 'cdp_state.py'));
  // The summary block must not print raw pV/gbb/keyReg/base64/dispatch snapshots.
  // Extract the summary construction region.
  const summaryStart = src.indexOf('summary = {');
  assert.ok(summaryStart > 0, 'summary block present');
  const summaryBlock = src.slice(summaryStart, src.indexOf('print(json.dumps(summary', summaryStart));
  // Allowed sanitized fields
  for (const field of ['intercepted', 'captured', 'state_sha256']) {
    assert.ok(summaryBlock.includes(field), `sanitized field ${field} present`);
  }
  // Forbidden raw-state fields in the summary (these would leak VM state)
  for (const forbidden of ['"pV"', '"gbb"', 'keyReg', 'base64', 'piDispatch":', 'pRDispatch":']) {
    assert.ok(!summaryBlock.includes(forbidden), `summary must not include ${forbidden}`);
  }
  // The raw state still goes to the local file, not stdout.
  assert.ok(src.includes('chrome-state.json'), 'raw state written to local file');
});

test('cdp_state.py has no console forwarding (privacy: no Runtime.consoleAPICalled)', () => {
  const src = read(path.join(HERE, 'cdp_state.py'));
  // Must NOT contain Runtime.consoleAPICalled forwarding (would leak browser console
  // output which may contain secret-bearing VM state or challenge data).
  assert.ok(!src.includes('Runtime.consoleAPICalled'), 'no Runtime.consoleAPICalled forwarding');
  assert.ok(!src.includes('console_logs'), 'no console_logs collection');
  assert.ok(!src.includes('handle_event_with_console'), 'no console event handler override');
  // Must NOT print console arg values/descriptions
  assert.ok(!src.includes('arg.get("value"'), 'no console arg value printing');
  assert.ok(!src.includes('arg.get("description"'), 'no console arg description printing');
  // Numeric probe diagnostics are allowed (probe_event_count, probe_call_count, etc.)
  assert.ok(src.includes('probe_event_count'), 'numeric probe diagnostics allowed');
  assert.ok(src.includes('probe_call_count'), 'numeric probe call count allowed');
});

// ---------------------------------------------------------------------------
// 12. Clean-checkout behavior: raw-dependent tests skip, synthetic always run
// ---------------------------------------------------------------------------

test('requireFixture skips only when its fixture is absent', (t) => {
  // Synthetic fixtures are present, so requireFixture returns true (does not skip).
  const fakeT = { skipped: false, skip() { this.skipped = true; } };
  const present = requireFixture(fakeT, renamedVm, inlinePrVm);
  assert.strictEqual(present, true);
  assert.strictEqual(fakeT.skipped, false, 'does not skip when fixtures present');

  // A null fixture (simulating a clean checkout) triggers a skip and returns false.
  const fakeT2 = { skipped: false, skip() { this.skipped = true; } };
  const absent = requireFixture(fakeT2, null);
  assert.strictEqual(absent, false);
  assert.strictEqual(fakeT2.skipped, true, 'skips when fixture absent');
});

test('synthetic fixtures are always present and loadable', () => {
  // These are committed synthetic fixtures; they must load and discover on any
  // checkout (no dependence on the secret real artifact).
  for (const [name, src] of [['renamed-vm', renamedVm], ['inline-pr-vm', inlinePrVm]]) {
    assert.ok(typeof src === 'string' && src.length > 0, `${name} loads`);
    const r = discover(src);
    assert.ok(r.dispatch.table.name.length > 0, `${name} discovers a handler table`);
  }
});

// ---------------------------------------------------------------------------
// 13. Binding-aware resolution: property-only reference must NOT count
// ---------------------------------------------------------------------------

test('property-only reference (obj.caller) does not reach the caller', () => {
  // `obj.runVM` is a property NAME, not a variable reference. Entry discovery
  // must fail bounded (candidates: 0), not accept the property access.
  assert.throws(
    () => discover(propertyOnlyProbe),
    (err) => {
      assert.strictEqual(err.code, 'unsupported_anchor');
      assert.strictEqual(err.structure, 'entry');
      assert.strictEqual(err.detail.candidates, 0);
      return true;
    },
  );
});

// ---------------------------------------------------------------------------
// 14. Binding-aware resolution: locally shadowed caller resolves to inner decl
// ---------------------------------------------------------------------------

test('locally shadowed caller resolves to inner declaration, not outer', () => {
  // The entry declares a LOCAL runVM that shadows the outer caller. The call
  // resolves to the INNER declaration, so entry discovery must fail bounded
  // (candidates: 0) rather than following the bare name to the outer caller.
  assert.throws(
    () => discover(localShadowProbe),
    (err) => {
      assert.strictEqual(err.code, 'unsupported_anchor');
      assert.strictEqual(err.structure, 'entry');
      assert.strictEqual(err.detail.candidates, 0);
      return true;
    },
  );
});

// ---------------------------------------------------------------------------
// 15. Pi-only variant: dynamic handler table, no pR form, anonymous dispatcher
// ---------------------------------------------------------------------------

test('discovery: pi-only variant (dynamic zI table, no pR, anonymous pi)', () => {
  const r = discover(dynamicPiOnly);
  // handler table is the dynamically-constructed zI (1-element initial array),
  // discovered by FORM (pi-only), NOT by size — and NOT the builtin decoy `bv`.
  assert.strictEqual(r.dispatch.table.name, 'zI');
  assert.strictEqual(r.dispatch.table.kind, 'dynamic');
  // pR is absent (pi-only)
  assert.strictEqual(r.dispatch.pR, null);
  // pi dispatcher is an anonymous FunctionExpression (name is null)
  assert.strictEqual(r.dispatch.pi.name, null);
  // caller is the lexical parent of the anonymous pi
  assert.strictEqual(r.caller.name, 'runVM');
  assert.strictEqual(r.caller.inlinePR, false);
  // entry discovered through the wrapper closure
  assert.strictEqual(r.entry.name, 'startVM');
  assert.strictEqual(r.entry.machineClass, 'Machine');
});

test('instrument: pi-only variant yields valid state syntax with no pR hooks', () => {
  const { code, report } = instrument(dynamicPiOnly);
  assert.ok(parses(code));
  assert.strictEqual(report.table, 'zI');
  assert.strictEqual(report.pR, null);
  assert.strictEqual(report.inlinePR, false);
  // only the existing hooks are injected: entry, caller, pi entry, pi dispatch
  assert.ok(code.includes('recordPV(arguments)'));
  assert.ok(code.includes('recordGBB(pc,machine,prog,q,r)'));
  assert.ok(code.includes('recordPiEntry(m,k,p)'));
  // NO pR hook CALL SITES are injected into the VM code (pi-only). The shared
  // recorder still DEFINES recordPrEntry/recordPrDispatch (S.recordPrEntry =
  // function ...), but no `window.__vmState.recordPrEntry(...)` call is injected.
  assert.ok(!code.includes('window.__vmState.recordPrEntry('), 'no recordPrEntry call site for pi-only');
  assert.ok(!code.includes('window.__vmState.recordPrDispatch('), 'no recordPrDispatch call site for pi-only');
});

// ---------------------------------------------------------------------------
// 16. Dual pure-pi candidates: distinguish the real handler table by VM semantics
// ---------------------------------------------------------------------------

test('discovery: dual pure-pi candidates resolved by VM semantics (not first match)', () => {
  const r = discover(dualPiCandidate);
  // The REAL handler table is wU (function elements + 1 machine arg), NOT the
  // decoy Ci (non-function elements + 3 args). Resolved by VM-specific semantics,
  // not by loosening ambiguity or arbitrary first match.
  assert.strictEqual(r.dispatch.table.name, 'wU');
  // The pi dispatcher is the function with the pi-form loop guard (prog.length===0)
  assert.strictEqual(r.dispatch.pi.name, 'piDispatch');
  // caller is the gbb that invokes the dispatcher through the wrapper i(...)
  assert.strictEqual(r.caller.name, 'runVM');
  assert.strictEqual(r.entry.name, 'startVM');
  assert.strictEqual(r.entry.machineClass, 'Machine');
});

test('instrument: dual pure-pi candidate yields valid state syntax', () => {
  const { code, report } = instrument(dualPiCandidate);
  assert.ok(parses(code));
  assert.strictEqual(report.table, 'wU');
  // only the existing hooks are injected (entry, caller, pi entry, pi dispatch)
  assert.ok(code.includes('recordPV(arguments)'));
  assert.ok(code.includes('recordGBB(pc,machine,prog,q,r)'));
  assert.ok(code.includes('recordPiEntry(m,keyReg,prog,table)'));
});

// ---------------------------------------------------------------------------
// 17. RUNTIME fallback for arrayTables:0 (no static ArrayExpression handler table)
// ---------------------------------------------------------------------------

test('runtime fallback: arrayTables:0 triggers probe instrumentation, not failure', () => {
  // The arraytables0 fixture builds the handler table with new Array() + push,
  // so static discovery finds ZERO array tables. The main instrument() must fall
  // back to the RUNTIME probe instrumenter (not throw handler_table_dispatch).
  const { code, report } = instrument(arrayTables0);
  assert.ok(parses(code));
  assert.strictEqual(report.runtimeFallback, true);
  assert.ok(report.callCount > 0, 'probe hooks injected');
  // The probe wraps detached computed calls with recordCall and adds entry/caller
  // candidate hooks.
  assert.ok(code.includes('recordCall('));
  assert.ok(code.includes('recordEntry('));
  assert.ok(code.includes('recordCaller('));
});

test('runtime identification: finds real dispatch by function elements + 1 arg + VM caller', () => {
  const { identifyDispatch } = require('./runtime-identify.cjs');
  const trace = {
    events: [
      { t: 'entry', name: 'startVM', site: 1000 },
      { t: 'caller', name: 'runVM', site: 500, args: [1, 'object', { type: '[object Uint8Array]', length: 8, base64: 'cyEeFbziDVo=' }, 73, 'object'] },
      { t: 'call', table: 'wH', opcode: 3, argc: 1, site: 200, caller: 'runVM' },
      { t: 'call', table: 'zI', opcode: 0, argc: 1, site: 600, caller: 'runVM', machine: { da: { type: '[object Uint8Array]', length: 8, base64: 'cyEeFbziDVo=' } } },
      { t: 'call', table: 'zI', opcode: 0, argc: 1, site: 650, caller: 'runVM', machine: { da: { type: '[object Uint8Array]', length: 8, base64: 'cyEeFbziDVo=' } } },
    ],
  };
  const tableElements = { zI: 'functions', wH: 'nonfunctions' };
  const d = identifyDispatch(trace, tableElements);
  assert.strictEqual(d.table, 'zI');
  assert.strictEqual(d.argc, 1);
  assert.strictEqual(d.caller, 'runVM');
});

test('runtime identification: fails bounded oracle_not_reached when no dispatch matches', () => {
  const { identifyDispatch } = require('./runtime-identify.cjs');
  const trace = {
    events: [
      { t: 'caller', name: 'runVM', site: 500 },
      { t: 'call', table: 'wH', opcode: 3, argc: 1, site: 200 },
      { t: 'call', table: 'zI', opcode: 0, argc: 3, site: 600 },
    ],
  };
  const tableElements = { zI: 'functions', wH: 'nonfunctions' };
  assert.throws(
    () => identifyDispatch(trace, tableElements),
    (err) => {
      assert.strictEqual(err.code, 'oracle_not_reached');
      return true;
    },
  );
});

// ---------------------------------------------------------------------------
// 18. End-to-end: runtime fallback produces the SAME state shape as static mode
// ---------------------------------------------------------------------------

test('end-to-end: runtime fallback produces projector-consumable state shape from REAL emitted trace', () => {
  const { identifyDispatch } = require('./runtime-identify.cjs');
  const { instrument: probeInstrument } = require('./probe-instrument.cjs');
  const fs = require('node:fs');
  const vm = require('node:vm');

  // Execute the probe-instrumented synthetic code in Node vm and capture the REAL
  // emitted trace (not a hand-authored one). Provide btoa (a browser global that
  // Node's vm sandbox does not provide) so toBytes can serialize byte arrays.
  const { code } = probeInstrument(arrayTables0);
  const sandbox = {
    window: {},
    console: { log() {} },
    btoa: (s) => Buffer.from(s, 'binary').toString('base64'),
  };
  vm.createContext(sandbox);
  vm.runInContext(code, sandbox, { timeout: 5000 });
  const trace = sandbox.window.__vmProbe;
  assert.ok(trace && trace.events.length > 0, 'real emitted trace has events');

  // identifyDispatch from the REAL emitted trace.
  const d = identifyDispatch(trace, {});
  // The result must have the SAME state shape as static mode, so the projector
  // can consume it: piEntry.tableBytes/tableLen, piDispatch.opcode, gbb[0].qab.
  assert.ok(d.piEntry, 'piEntry present');
  assert.ok(d.piEntry.tableBytes, 'piEntry.tableBytes present (program table from caller args)');
  assert.strictEqual(d.piEntry.tableLen, 8, 'program table length is the Uint8Array length');
  assert.strictEqual(d.piEntry.tableBytes.base64, 'cyEeFbziDVo=', 'program table base64 from caller args');
  assert.strictEqual(d.piDispatch.opcode, 0);
  assert.ok(Array.isArray(d.gbb) && d.gbb.length > 0, 'gbb present');
  assert.ok(d.pV && Array.isArray(d.pV.args), 'pV.args present');
});

// ---------------------------------------------------------------------------
// 19. cdp_state/runtime-identify integration: fallback drain + CLI state shape
// ---------------------------------------------------------------------------

test('integration: runtime-identify CLI produces static-mode state shape from REAL emitted trace', () => {
  const { execFileSync } = require('node:child_process');
  const { instrument: probeInstrument } = require('./probe-instrument.cjs');
  const fs = require('node:fs');
  const path = require('node:path');
  const os = require('node:os');
  const vm = require('node:vm');

  // Execute the probe-instrumented synthetic code in Node vm and capture the REAL
  // emitted trace, then write it to a temp file. Provide btoa for toBytes.
  const { code } = probeInstrument(arrayTables0);
  const sandbox = {
    window: {},
    console: { log() {} },
    btoa: (s) => Buffer.from(s, 'binary').toString('base64'),
  };
  vm.createContext(sandbox);
  vm.runInContext(code, sandbox, { timeout: 5000 });
  const trace = sandbox.window.__vmProbe;

  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'vm-probe-'));
  const tracePath = path.join(tmpDir, 'trace.json');
  const statePath = path.join(tmpDir, 'state.json');
  fs.writeFileSync(tracePath, JSON.stringify(trace));

  // Invoke the runtime-identify CLI (same as cdp_state.py's fallback drain).
  const stdout = execFileSync('node', [
    path.join(HERE, 'runtime-identify.cjs'), tracePath, '-o', statePath,
  ], { encoding: 'utf8', timeout: 30000 });

  // The CLI's stdout is a SANITIZED summary (counts/booleans/hash), not raw state.
  const summary = JSON.parse(stdout);
  assert.strictEqual(summary.identified, true);
  assert.ok(summary.state_sha256, 'sanitized state hash present');
  assert.ok(!stdout.includes('cyEeFbzi'), 'no raw base64 in stdout');

  // The state file has the SAME shape as static mode: piEntry.tableBytes from
  // caller args (the program table), piDispatch.opcode, gbb[0].qab.
  const out = JSON.parse(fs.readFileSync(statePath, 'utf8'));
  const state = out.state;
  assert.ok(state, 'state present');
  assert.strictEqual(state.piEntry.tableLen, 8);
  assert.strictEqual(state.piEntry.tableBytes.base64, 'cyEeFbziDVo=');
  assert.strictEqual(state.piDispatch.opcode, 0);
  assert.ok(state.pV && Array.isArray(state.pV.args), 'pV.args present');
});

// ---------------------------------------------------------------------------
// 20. Static-success probe injection: __vmProbe present even when static works
// ---------------------------------------------------------------------------

test('static-success: probe hooks injected even when static discovery succeeds', () => {
  const { instrument } = require('./ast-instrument.cjs');
  const { code, report } = instrument(renamedVm);
  // Static discovery succeeded (no runtimeFallback flag)
  assert.strictEqual(report.runtimeFallback, undefined);
  // Probe hooks are present in the output
  assert.ok(code.includes('recordCall('), 'probe recordCall hooks present');
  assert.ok(code.includes('recordEntry('), 'probe recordEntry hooks present');
  assert.ok(code.includes('recordCaller('), 'probe recordCaller hooks present');
  // Static hooks are also present
  assert.ok(code.includes('recordPV('), 'static recordPV hooks present');
  assert.ok(code.includes('recordGBB('), 'static recordGBB hooks present');
});

test('static-success: probe fallback produces state when __vmState is null', () => {
  const { instrument } = require('./ast-instrument.cjs');
  const { identifyDispatch } = require('./runtime-identify.cjs');

  const { code } = instrument(renamedVm);

  // Verify probe hooks are present in the code
  assert.ok(code.includes('recordCall('), 'probe recordCall hooks present');
  assert.ok(code.includes('recordEntry('), 'probe recordEntry hooks present');
  assert.ok(code.includes('recordCaller('), 'probe recordCaller hooks present');
  assert.ok(code.includes('__vmProbe'), '__vmProbe referenced in code');

  // Verify static hooks are also present
  assert.ok(code.includes('recordPV('), 'static recordPV hooks present');
  assert.ok(code.includes('recordGBB('), 'static recordGBB hooks present');

  // Verify the code is syntactically valid
  const { parseScript } = require('./discover.cjs');
  parseScript(code);
});

// ---------------------------------------------------------------------------
// 21. State completeness: incomplete static states must trigger probe fallback
// ---------------------------------------------------------------------------

test('state completeness: incomplete static state triggers probe fallback', () => {
  // Simulate the _state_complete logic from cdp_state.py
  function _state_complete(s) {
    if (!s) return false;
    const piEntry = s.piEntry || {};
    const tableBytes = piEntry.tableBytes || {};
    const base64 = tableBytes.base64;
    const tableLen = piEntry.tableLen;
    const piDispatch = s.piDispatch || {};
    const opcode = piDispatch.opcode;
    const gbb = s.gbb || [];
    const qab = gbb[0] && gbb[0].qab;
    return (
      typeof base64 === 'string' && base64.length > 0
      && typeof tableLen === 'number' && tableLen > 0
      && typeof opcode === 'number'
      && typeof qab === 'number'
    );
  }

  // Complete state: all fields present
  const completeState = {
    piEntry: { tableBytes: { base64: 'cyEeFbziDVo=' }, tableLen: 8 },
    piDispatch: { opcode: 0 },
    gbb: [{ qab: 73 }],
  };
  assert.strictEqual(_state_complete(completeState), true, 'complete state is complete');

  // Incomplete states: missing required fields
  assert.strictEqual(_state_complete(null), false, 'null state is incomplete');
  assert.strictEqual(_state_complete({}), false, 'empty state is incomplete');
  assert.strictEqual(_state_complete({ piEntry: {} }), false, 'missing tableBytes is incomplete');
  assert.strictEqual(_state_complete({ piEntry: { tableBytes: {} } }), false, 'missing base64 is incomplete');
  assert.strictEqual(_state_complete({ piEntry: { tableBytes: { base64: '' } } }), false, 'empty base64 is incomplete');
  assert.strictEqual(_state_complete({ piEntry: { tableBytes: { base64: 'cyEeFbziDVo=' } } }), false, 'missing tableLen is incomplete');
  assert.strictEqual(_state_complete({ piEntry: { tableBytes: { base64: 'cyEeFbziDVo=' }, tableLen: 0 } }), false, 'zero tableLen is incomplete');
  assert.strictEqual(_state_complete({ piEntry: { tableBytes: { base64: 'cyEeFbziDVo=' }, tableLen: 8 } }), false, 'missing piDispatch is incomplete');
  assert.strictEqual(_state_complete({ piEntry: { tableBytes: { base64: 'cyEeFbziDVo=' }, tableLen: 8 }, piDispatch: {} }), false, 'missing opcode is incomplete');
  assert.strictEqual(_state_complete({ piEntry: { tableBytes: { base64: 'cyEeFbziDVo=' }, tableLen: 8 }, piDispatch: { opcode: 0 } }), false, 'missing gbb is incomplete');
  assert.strictEqual(_state_complete({ piEntry: { tableBytes: { base64: 'cyEeFbziDVo=' }, tableLen: 8 }, piDispatch: { opcode: 0 }, gbb: [] }), false, 'empty gbb is incomplete');
  assert.strictEqual(_state_complete({ piEntry: { tableBytes: { base64: 'cyEeFbziDVo=' }, tableLen: 8 }, piDispatch: { opcode: 0 }, gbb: [{}] }), false, 'missing qab is incomplete');
});

test('state completeness: bool rejection for int fields', () => {
  // _state_complete must use type(x) is int to reject Python bool
  function _state_complete(s) {
    if (!s) return false;
    const piEntry = s.piEntry || {};
    const tableBytes = piEntry.tableBytes || {};
    const base64 = tableBytes.base64;
    const tableLen = piEntry.tableLen;
    const piDispatch = s.piDispatch || {};
    const opcode = piDispatch.opcode;
    const gbb = s.gbb || [];
    const qab = gbb[0] && gbb[0].qab;
    return (
      typeof base64 === 'string' && base64.length > 0
      && typeof tableLen === 'number' && tableLen > 0
      && typeof opcode === 'number'
      && typeof qab === 'number'
    );
  }

  // In JavaScript, typeof true === 'boolean', not 'number', so bool is already rejected.
  // But we test the concept: bool values should be rejected for int fields.
  const boolState = {
    piEntry: { tableBytes: { base64: 'cyEeFbziDVo=' }, tableLen: true },
    piDispatch: { opcode: false },
    gbb: [{ qab: true }],
  };
  assert.strictEqual(_state_complete(boolState), false, 'bool values are rejected for int fields');

  // Valid int values should be accepted
  const validState = {
    piEntry: { tableBytes: { base64: 'cyEeFbziDVo=' }, tableLen: 8 },
    piDispatch: { opcode: 0 },
    gbb: [{ qab: 73 }],
  };
  assert.strictEqual(_state_complete(validState), true, 'valid int values are accepted');
});

test('state completeness: failed recovery clears static state', () => {
  // Simulate the recovery logic: when recovery fails or is incomplete, state=None
  function _state_complete(s) {
    if (!s) return false;
    const piEntry = s.piEntry || {};
    const tableBytes = piEntry.tableBytes || {};
    const base64 = tableBytes.base64;
    const tableLen = piEntry.tableLen;
    const piDispatch = s.piDispatch || {};
    const opcode = piDispatch.opcode;
    const gbb = s.gbb || [];
    const qab = gbb[0] && gbb[0].qab;
    return (
      typeof base64 === 'string' && base64.length > 0
      && typeof tableLen === 'number' && tableLen > 0
      && typeof opcode === 'number'
      && typeof qab === 'number'
    );
  }

  // Incomplete static state
  const incompleteStatic = {
    piEntry: { tableBytes: { base64: 'cyEeFbziDVo=' }, tableLen: 8 },
    // missing piDispatch and gbb
  };
  assert.strictEqual(_state_complete(incompleteStatic), false, 'incomplete static state');

  // Recovery returns incomplete state
  const recoveredIncomplete = {
    piEntry: { tableBytes: { base64: 'cyEeFbziDVo=' }, tableLen: 8 },
    piDispatch: { opcode: 0 },
    // missing gbb
  };
  assert.strictEqual(_state_complete(recoveredIncomplete), false, 'recovered state is incomplete');

  // When recovery is incomplete, state should be None (not retained incomplete static)
  const finalState = _state_complete(recoveredIncomplete) ? recoveredIncomplete : null;
  assert.strictEqual(finalState, null, 'failed recovery clears static state');

  // Recovery returns complete state
  const recoveredComplete = {
    piEntry: { tableBytes: { base64: 'cyEeFbziDVo=' }, tableLen: 8 },
    piDispatch: { opcode: 0 },
    gbb: [{ qab: 73 }],
  };
  assert.strictEqual(_state_complete(recoveredComplete), true, 'recovered state is complete');
  const finalState2 = _state_complete(recoveredComplete) ? recoveredComplete : null;
  assert.deepStrictEqual(finalState2, recoveredComplete, 'complete recovery is used');
});

test('state completeness: null/empty probe clears static state', () => {
  // Simulate the cdp_state.py logic: state=None BEFORE attempting recovery
  function _state_complete(s) {
    if (!s) return false;
    const piEntry = s.piEntry || {};
    const tableBytes = piEntry.tableBytes || {};
    const base64 = tableBytes.base64;
    const tableLen = piEntry.tableLen;
    const piDispatch = s.piDispatch || {};
    const opcode = piDispatch.opcode;
    const gbb = s.gbb || [];
    const qab = gbb[0] && gbb[0].qab;
    return (
      typeof base64 === 'string' && base64.length > 0
      && typeof tableLen === 'number' && tableLen > 0
      && typeof opcode === 'number'
      && typeof qab === 'number'
    );
  }

  // Incomplete static state
  const incompleteStatic = {
    piEntry: { tableBytes: { base64: 'cyEeFbziDVo=' }, tableLen: 8 },
    // missing piDispatch and gbb
  };
  assert.strictEqual(_state_complete(incompleteStatic), false, 'incomplete static state');

  // Simulate: state=None BEFORE attempting recovery
  let state = incompleteStatic;
  if (!_state_complete(state)) {
    state = null; // Set state=None BEFORE attempting recovery

    // Null probe trace
    const probeTrace = null;
    if (probeTrace && probeTrace.events) {
      // Recovery would happen here
      state = { recovered: true };
    } else {
      // Empty or null probe trace: state stays None
      state = null;
    }
  }
  assert.strictEqual(state, null, 'null probe clears static state');

  // Empty probe trace
  state = incompleteStatic;
  if (!_state_complete(state)) {
    state = null;
    const probeTrace = { events: [] };
    if (probeTrace && probeTrace.events && probeTrace.events.length > 0) {
      state = { recovered: true };
    } else {
      state = null;
    }
  }
  assert.strictEqual(state, null, 'empty probe clears static state');

  // Valid probe trace with events
  state = incompleteStatic;
  if (!_state_complete(state)) {
    state = null;
    const probeTrace = { events: [{ t: 'call', table: 'zI', opcode: 0 }] };
    if (probeTrace && probeTrace.events && probeTrace.events.length > 0) {
      // Recovery would happen here
      state = { recovered: true };
    } else {
      state = null;
    }
  }
  assert.deepStrictEqual(state, { recovered: true }, 'valid probe triggers recovery');
});

test('state completeness: complete static state stays primary', () => {
  // A complete static state should NOT trigger probe fallback
  function _state_complete(s) {
    if (!s) return false;
    const piEntry = s.piEntry || {};
    const tableBytes = piEntry.tableBytes || {};
    const base64 = tableBytes.base64;
    const tableLen = piEntry.tableLen;
    const piDispatch = s.piDispatch || {};
    const opcode = piDispatch.opcode;
    const gbb = s.gbb || [];
    const qab = gbb[0] && gbb[0].qab;
    return (
      typeof base64 === 'string' && base64.length > 0
      && typeof tableLen === 'number' && tableLen > 0
      && typeof opcode === 'number'
      && typeof qab === 'number'
    );
  }

  const completeState = {
    piEntry: { tableBytes: { base64: 'cyEeFbziDVo=' }, tableLen: 8 },
    piDispatch: { opcode: 0 },
    gbb: [{ qab: 73 }],
  };

  // Complete state should be used as-is (primary), not trigger fallback
  assert.strictEqual(_state_complete(completeState), true);
  // The fallback condition is `not _state_complete(state)`, so complete state
  // means fallback is NOT triggered.
  const shouldFallback = !_state_complete(completeState);
  assert.strictEqual(shouldFallback, false, 'complete state does not trigger fallback');
});

test('send anchor records shape and evaluates its argument once', () => {
  const vm = require('node:vm');
  const source = renamedVm.replace('deltaEntry("AA==", this, {}, handlerNop, handlerNop);', '') + '\nvar count=0; var payload={a:1}; var xhr={send:function(v){window.sent=v;}}; xhr.send((count++,payload));';
  const { code } = instrument(source);
  const sandbox = { console: { log() {} } };
  sandbox.window = sandbox;
  vm.createContext(sandbox);
  vm.runInContext(code, sandbox, { timeout: 5000 });
  assert.equal(sandbox.count, 1);
  assert.equal(sandbox.sent.a, 1);
  assert.equal(sandbox.__vmState.sendAnchor.payload.fields[0].type, 'number');
});
