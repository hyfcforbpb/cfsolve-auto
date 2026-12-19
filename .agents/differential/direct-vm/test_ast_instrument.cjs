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

const rawSrc = read(RAW);
const renamedReal = read(path.join(FIXTURES, 'renamed-real.js'));
const renamedVm = read(path.join(FIXTURES, 'renamed-vm.js'));
const inlinePrVm = read(path.join(FIXTURES, 'inline-pr-vm.js'));
// The current live orchestrator capture (inline-pR decomposition). Present
// locally under out/; tests are skipped gracefully if it is absent.
const LIVE_RAW_PATH = path.join(HERE, 'out', 'live-orchestrator.raw.js');
const liveRaw = fs.existsSync(LIVE_RAW_PATH) ? read(LIVE_RAW_PATH) : null;

function parses(code) {
  // acorn parse via discover's parser; throws on invalid syntax.
  const { parseScript } = require('./discover.cjs');
  parseScript(code);
  return true;
}

// ---------------------------------------------------------------------------
// 1. Discovery on the fixed decoded script
// ---------------------------------------------------------------------------

test('discovery: fixed decoded BuyTea script', () => {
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

test('discovery: renamed-real variant finds renamed structures', () => {
  const r = discover(renamedReal);
  assert.strictEqual(r.dispatch.table.name, 'IIY');
  assert.strictEqual(r.dispatch.pR.name, 'PPR');
  assert.strictEqual(r.dispatch.pi.name, 'PPI');
  assert.strictEqual(r.caller.name, 'GGbb');
  assert.strictEqual(r.entry.name, 'QQV');
  assert.strictEqual(r.entry.machineClass, 'PPN');
});

test('instrument: renamed-real variant yields valid syntax + actual names', () => {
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
  assert.ok(code.includes('(0, zq[(window.__vmState.recordPrDispatch(regs[1],m),regs[1])])(m)'),
    'pR detached-sequence form preserved');
  assert.ok(code.includes('recordPiDispatch(regs[0],m)'),
    'pi index wrapped');
  // caller params injected with actual names
  assert.ok(code.includes('recordGBB(pc,machine,prog,q,r)'));
});

// ---------------------------------------------------------------------------
// 4. Instrumentation preserves dispatch semantics on the real artifact
// ---------------------------------------------------------------------------

test('instrument: fixed script preserves detached receiver and index', () => {
  const { code } = instrument(rawSrc);
  assert.ok(parses(code));
  // pi: (f7, IY[ ... f5[0] ... ])(fP) — detached receiver f7 kept, index f5[0]
  // kept, and the dispatch call's machine argument fP recorded.
  assert.ok(
    code.includes('(f7,IY[(window.__vmState.recordPiDispatch(f5[0],fP),f5[0])])(fP)'),
    'pi detached receiver + index preserved',
  );
  // pR: (0, IY[ ... f5[1] ... ])(f8) — machine argument f8 recorded.
  assert.ok(
    code.includes('(0,IY[(window.__vmState.recordPrDispatch(f5[1],f8),f5[1])])(f8)'),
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

test('string-anchor instrumenter fails on renamed variant (motivation)', () => {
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
  if (!liveRaw) {
    t.skip('live-orchestrator.raw.js not captured locally');
    return;
  }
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
  if (!liveRaw) {
    t.skip('live-orchestrator.raw.js not captured locally');
    return;
  }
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
