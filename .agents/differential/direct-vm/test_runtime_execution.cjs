#!/usr/bin/env node
/* Execute real probe instrumentation against a synthetic dynamic-table VM. */
'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');
const { instrument } = require('./probe-instrument.cjs');
const { identifyDispatch } = require('./runtime-identify.cjs');

const fixture = fs.readFileSync(path.join(__dirname, 'test-fixtures', 'runtime-execution.js'), 'utf8');

function execute(source, expectedCallError = false) {
  const sandbox = {
    window: {},
    Uint8Array,
    ArrayBuffer,
    DataView,
    btoa: (value) => Buffer.from(value, 'binary').toString('base64'),
  };
  vm.createContext(sandbox);
  const instrumented = instrument(source);
  if (expectedCallError) {
    assert.throws(() => vm.runInContext(instrumented.code, sandbox, { timeout: 2000 }), {
      name: 'TypeError',
    });
  } else {
    vm.runInContext(instrumented.code, sandbox, { timeout: 2000 });
  }
  return { sandbox, trace: sandbox.window.__vmProbe };
}

function expectRejected(trace, message) {
  assert.throws(() => identifyDispatch(trace), (error) => {
    assert.equal(error.code, 'oracle_not_reached', message);
    return true;
  }, message);
}

test('real dynamic-table execution emits caller identity and distinct program/handler evidence', () => {
  const { sandbox, trace } = execute(fixture);
  assert.equal(trace.events.length, 4);
  const calls = trace.events.filter((event) => event.t === 'call');
  assert.equal(calls.map((event) => [event.table, event.caller, event.argc].join(':')).join('\n'),
    'decoyHandlers:unrelatedCaller:1\nhandlers:runVM:1');
  assert.ok(calls.every((event) => event.elementKind === 'functions'));
  assert.equal(trace.events.find((event) => event.t === 'caller').name, 'runVM');
  assert.equal(trace.events.find((event) => event.t === 'entry').name, 'startVM');
  assert.equal(sandbox.window.executionResult, 73);
  assert.deepEqual(Array.from(sandbox.executionLog), ['decoy:outside-vm', 'handler:real-vm']);

  const result = identifyDispatch(trace);
  assert.equal(result.table, 'handlers');
  assert.equal(result.caller, 'runVM');
  assert.equal(result.piEntry.tableLen, 4);
  assert.equal(result.piEntry.tableBytes.base64, 'ESIzRA==');
  assert.notEqual(result.piEntry.tableBytes.base64, calls[1].tableBytes.base64);
});

test('preserves the numeric qab argument in the real caller trace', () => {
  const { trace } = execute(fixture);
  const result = identifyDispatch(trace);
  assert.equal(result.gbb[0].qab, 73);
});

test('rejects a one-argument function table called outside the VM caller', () => {
  const source = fixture.replace('  unrelatedCaller({ key: \'outside-vm\' });\n', '')
    .replace('  (pc, handlers[opcode])(machine);', '  (pc, decoyHandlers[opcode])(machine);');
  const { trace } = execute(source);
  assert.ok(trace.events.some((event) => event.t === 'call' && event.table === 'decoyHandlers'));
  expectRejected(trace, 'function elements and one argument are insufficient without caller identity');
});

test('rejects a non-function program table even in the VM caller', () => {
  const source = fixture.replace('var decoyHandlers = new Array();', 'var decoyHandlers = new Array();\nvar programValues = new Array();')
    .replace('decoyHandlers.push(function (machine) {', 'programValues.push(17, 34, 51, 68);\n\ndecoyHandlers.push(function (machine) {')
    .replace('  (pc, handlers[opcode])(machine);', '  (pc, programValues[opcode])(machine);');
  const { trace } = execute(source, true);
  const call = trace.events.find((event) => event.t === 'call' && event.table === 'programValues');
  assert.equal(call.caller, 'runVM');
  assert.equal(call.elementKind, 'nonfunctions');
  expectRejected(trace, 'program bytes must not become the handler table');
});

test('rejects a multi-argument function-table call in the VM caller', () => {
  const source = fixture.replace('  (pc, handlers[opcode])(machine);', '  (pc, handlers[opcode])(machine, bytes, qab);');
  const { trace } = execute(source);
  assert.equal(trace.events.find((event) => event.table === 'handlers').argc, 3);
  expectRejected(trace, 'handler dispatch must have exactly one machine argument');
});

test('rejects ambiguous function tables dispatched by the VM caller', () => {
  const source = fixture.replace('  (pc, handlers[opcode])(machine);',
    '  (pc, handlers[opcode])(machine);\n  (pc, decoyHandlers[opcode])(machine);');
  const { trace } = execute(source);
  expectRejected(trace, 'two valid handler tables must fail bounded rather than pick first');
});

test('accepts a dynamic handler table that grows from length 1 to 256', () => {
  // The FIRST dispatch observes the table at length 1; the table then grows to
  // 256 handlers before the second dispatch. The lone-candidate guard must use
  // the MAXIMUM observed table length, not the first call's length, so a growing
  // table is accepted. (Under a firstCall.length<=1 guard this would reject.)
  const source = [
    'var handlers = new Array();',
    'var program = new Uint8Array([17, 34, 51, 68]);',
    'var executionLog = [];',
    'function Machine(key) { this.key = key; this.da = program; }',
    'handlers.push(function (machine) { executionLog.push("h:" + machine.key); });',
    'function runVM(pc, machine, bytes, qab, extra) {',
    '  if (bytes.length === 0) return "empty";',
    '  (pc, handlers[0])(machine);',
    '  for (var i = 1; i < 256; i++) handlers.push(function (m) {});',
    '  (pc, handlers[0])(machine);',
    '  return qab;',
    '}',
    'function startVM(input, options) {',
    '  var machine = new Machine(input.key);',
    '  return runVM(1, machine, program, 73, options);',
    '}',
    'window.executionResult = startVM({ key: "real-vm" }, {});',
  ].join('\n');
  const { trace } = execute(source);
  const calls = trace.events.filter((e) => e.t === 'call' && e.table === 'handlers');
  assert.equal(calls.length, 2, 'two dispatches on the growing table');
  assert.equal(calls[0].tableBytes.length, 1, 'first dispatch observes length 1');
  assert.equal(calls[1].tableBytes.length, 256, 'second dispatch observes length 256');
  const result = identifyDispatch(trace);
  assert.equal(result.table, 'handlers');
  assert.equal(result.caller, 'runVM');
  assert.equal(result.gbb[0].qab, 73);
  assert.equal(result.piEntry.tableBytes.base64, 'ESIzRA==');
  assert.equal(result.piEntry.tableLen, 4);
});

test('binds caller, qab, and program bytes to the caller event nearest the selected dispatch', () => {
  // Two runVM invocations, each recording a caller event with a DIFFERENT qab and
  // DIFFERENT program bytes. The selected dispatch is preceded by the SECOND
  // caller event, so it must bind to qab=22 and the second program byte table —
  // not the first caller event (qab=11). Hand-authored trace (no tableBytes on
  // the handler call, so the lone-candidate length guard does not reject).
  const progA = { type: '[object Uint8Array]', length: 4, byteLength: 4, base64: 'ESIzRA==' };
  const progB = { type: '[object Uint8Array]', length: 8, byteLength: 8, base64: 'cyEeFbziDVo=' };
  const trace = {
    events: [
      { t: 'entry', name: 'startVM', site: 1000, args: ['object', 'object'] },
      // First runVM invocation: qab=11, program=progA.
      { t: 'caller', name: 'runVM', site: 500, args: [1, 'object', progA, 11, 'object'] },
      // Second runVM invocation: qab=22, program=progB.
      { t: 'caller', name: 'runVM', site: 500, args: [1, 'object', progB, 22, 'object'] },
      // The selected dispatch (nearest preceding caller is the SECOND one).
      { t: 'call', table: 'handlers', opcode: 0, argc: 1, site: 600, caller: 'runVM', elementKind: 'functions' },
    ],
  };
  const result = identifyDispatch(trace, { handlers: 'functions' });
  assert.equal(result.table, 'handlers');
  assert.equal(result.caller, 'runVM');
  assert.equal(result.gbb[0].qab, 22, 'qab binds to the nearest preceding caller, not the first');
  assert.equal(result.piEntry.tableBytes.base64, 'cyEeFbziDVo=', 'program bytes bind to the same caller invocation');
  assert.equal(result.piEntry.tableLen, 8);
});

test('binds the descriptor to the VM-caller dispatch when firstCall is from an unrelated caller', () => {
  // The same table is dispatched first by an unrelated caller (not a VM caller),
  // then by runVM (a VM caller). inVmCaller is `some`, so the table qualifies;
  // the descriptor (opcode/site/caller) and qab/program must bind to the VM-
  // caller dispatch, not the unrelated firstCall. A decoy table dispatched only
  // outside the VM caller provides function-table contrast.
  const prog = { type: '[object Uint8Array]', length: 4, byteLength: 4, base64: 'ESIzRA==' };
  const trace = {
    events: [
      { t: 'entry', name: 'startVM', site: 1000, args: ['object', 'object'] },
      // decoy dispatched only by an unrelated caller (no length guard).
      { t: 'call', table: 'decoy', opcode: 0, argc: 1, site: 200, caller: 'unrelated', elementKind: 'functions' },
      // handlers dispatched FIRST by an unrelated caller...
      { t: 'call', table: 'handlers', opcode: 5, argc: 1, site: 300, caller: 'unrelated', elementKind: 'functions' },
      // ...then by runVM (a VM caller) — this is the dispatch we must bind to.
      { t: 'caller', name: 'runVM', site: 500, args: [1, 'object', prog, 73, 'object'] },
      { t: 'call', table: 'handlers', opcode: 0, argc: 1, site: 600, caller: 'runVM', elementKind: 'functions' },
    ],
  };
  const result = identifyDispatch(trace, { handlers: 'functions', decoy: 'functions' });
  assert.equal(result.table, 'handlers');
  assert.equal(result.caller, 'runVM', 'caller binds to the VM-caller dispatch, not the unrelated firstCall');
  assert.equal(result.site, 600, 'site binds to the VM-caller dispatch');
  assert.equal(result.opcode, 0, 'opcode binds to the VM-caller dispatch');
  assert.equal(result.gbb[0].qab, 73);
  assert.equal(result.piEntry.tableBytes.base64, 'ESIzRA==');
});

test('falls back to machine.da when caller args have no program bytes', () => {
  // Live variant shape: caller args are primitives (numbers/strings), no byte
  // objects. The program bytes are stored as machine['da'] and captured at the
  // dispatch site. This must use machine.da, not handler table bytes.
  const trace = {
    events: [
      { t: 'entry', name: 'startVM', site: 1000, args: ['AA==', 'object', 'object', 'function', 'function'] },
      { t: 'caller', name: 'runVM', site: 500, args: [1, 'object', 0, 218, 'object'] },
      { t: 'call', table: 'wH', opcode: 3, argc: 1, site: 200, tableBytes: { type: 'Array', length: 8, base64: 'AAAA' }, elementKind: 'nonfunctions' },
      { t: 'call', table: 'zI', opcode: 0, argc: 1, site: 600, tableBytes: { type: 'Uint8Array', length: 256, base64: 'cyEeFbzi' }, elementKind: 'functions', caller: 'runVM', machine: { da: { type: '[object Uint8Array]', length: 40877, base64: 'cyEeFbziDVo=' } } },
    ],
  };
  const result = identifyDispatch(trace, { zI: 'functions', wH: 'nonfunctions' });
  assert.equal(result.table, 'zI');
  assert.equal(result.caller, 'runVM');
  assert.equal(result.gbb[0].qab, 218);
  assert.ok(result.piEntry.tableBytes, 'tableBytes must not be null');
  assert.equal(result.piEntry.tableBytes.base64, 'cyEeFbziDVo=');
  assert.equal(result.piEntry.tableLen, 40877);
  // Program bytes must differ from handler table bytes (256 vs 40877)
  assert.notEqual(result.piEntry.tableBytes.base64, trace.events[3].tableBytes.base64);
});

test('fails oracle_not_reached when no program bytes available', () => {
  // No program bytes in caller args, entry events, or machine.da
  const trace = {
    events: [
      { t: 'entry', name: 'startVM', site: 1000, args: ['AA==', 'object', 'object', 'function', 'function'] },
      { t: 'caller', name: 'runVM', site: 500, args: [1, 'object', 0, 218, 'object'] },
      { t: 'call', table: 'zI', opcode: 0, argc: 1, site: 600, tableBytes: { type: 'Uint8Array', length: 256, base64: 'cyEeFbzi' }, elementKind: 'functions', caller: 'runVM' },
    ],
  };
  assert.throws(() => identifyDispatch(trace, { zI: 'functions' }), (error) => {
    assert.equal(error.code, 'oracle_not_reached');
    return true;
  });
});

test('machine.da takes precedence over conflicting caller/entry args', () => {
  // Conflicting sources: caller args have program bytes AQID, entry events have
  // different bytes, but machine.da has the ACTUAL dispatch bytes ESIzRA==.
  // machine.da must win, and qab must stay bound to the caller.
  const callerProg = { type: '[object Uint8Array]', length: 3, base64: 'AQID' };
  const entryProg = { type: '[object Uint8Array]', length: 4, base64: 'BAUG' };
  const machineProg = { type: '[object Uint8Array]', length: 4, base64: 'ESIzRA==' };
  const trace = {
    events: [
      { t: 'entry', name: 'startVM', site: 1000, args: [entryProg, 'object', 'object'] },
      { t: 'caller', name: 'runVM', site: 500, args: [1, 'object', callerProg, 73, 'object'] },
      { t: 'call', table: 'zI', opcode: 0, argc: 1, site: 600, tableBytes: { type: 'Uint8Array', length: 256, base64: 'cyEeFbzi' }, elementKind: 'functions', caller: 'runVM', machine: { da: machineProg } },
    ],
  };
  const result = identifyDispatch(trace, { zI: 'functions' });
  assert.equal(result.table, 'zI');
  assert.equal(result.caller, 'runVM');
  assert.equal(result.gbb[0].qab, 73, 'qab stays bound to the caller');
  assert.equal(result.piEntry.tableBytes.base64, 'ESIzRA==', 'machine.da wins over caller/entry args');
  assert.equal(result.piEntry.tableLen, 4);
  // Must NOT use caller bytes (AQID) or entry bytes (BAUG)
  assert.notEqual(result.piEntry.tableBytes.base64, 'AQID');
  assert.notEqual(result.piEntry.tableBytes.base64, 'BAUG');
});

test('bounded enumeration finds program under non-da machine field', () => {
  // machine.da is absent; the real program is under machine.prog. An all-zero
  // handler-function table is also present (must not be selected).
  const machineProg = { type: '[object Uint8Array]', length: 8, base64: 'cyEeFbziDVo=' };
  const allZeroBytes = { type: '[object Uint8Array]', length: 256, base64: 'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA==' };
  const trace = {
    events: [
      { t: 'entry', name: 'startVM', site: 1000, args: ['AA==', 'object', 'object'] },
      { t: 'caller', name: 'runVM', site: 500, args: [1, 'object', 0, 218, 'object'] },
      { t: 'call', table: 'zI', opcode: 0, argc: 1, site: 600, tableBytes: allZeroBytes, elementKind: 'functions', caller: 'runVM', machine: { prog: machineProg, other: allZeroBytes } },
    ],
  };
  const result = identifyDispatch(trace, { zI: 'functions' });
  assert.equal(result.table, 'zI');
  assert.equal(result.caller, 'runVM');
  assert.equal(result.gbb[0].qab, 218);
  assert.equal(result.piEntry.tableBytes.base64, 'cyEeFbziDVo=', 'finds program under machine.prog');
  assert.equal(result.piEntry.tableLen, 8);
  // Must NOT use all-zero handler table bytes
  assert.notEqual(result.piEntry.tableBytes.base64, allZeroBytes.base64);
});

test('fails oracle_not_reached when no valid program bytes in machine fields', () => {
  // machine.da is absent, other fields are all-zero or invalid
  const allZeroBytes = { type: '[object Uint8Array]', length: 256, base64: 'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA==' };
  const trace = {
    events: [
      { t: 'entry', name: 'startVM', site: 1000, args: ['AA==', 'object', 'object'] },
      { t: 'caller', name: 'runVM', site: 500, args: [1, 'object', 0, 218, 'object'] },
      { t: 'call', table: 'zI', opcode: 0, argc: 1, site: 600, tableBytes: allZeroBytes, elementKind: 'functions', caller: 'runVM', machine: { other: allZeroBytes } },
    ],
  };
  assert.throws(() => identifyDispatch(trace, { zI: 'functions' }), (error) => {
    assert.equal(error.code, 'oracle_not_reached');
    return true;
  });
});

test('anonymous dispatch execution produces caller events and recovery works', () => {
  // Anonymous FunctionExpression and ArrowFunctionExpression get fn_${node.start}
  // names, so caller events exist and recovery works.
  const source = [
    'var handlers = new Array();',
    'var program = new Uint8Array([17, 34, 51, 68]);',
    'var executionLog = [];',
    'function Machine(key) { this.key = key; this.da = program; }',
    'handlers.push(function (machine) { executionLog.push("h:" + machine.key); });',
    'handlers.push(function (machine) { executionLog.push("unused"); });',
    // Anonymous FunctionExpression with length guard (caller candidate)
    'var runVM = function(pc, machine, bytes, qab, extra) {',
    '  if (bytes.length === 0) return "empty";',
    '  (pc, handlers[0])(machine);',
    '  return qab;',
    '};',
    // ArrowFunctionExpression with new Class (entry candidate)
    'var startVM = (input, options) => {',
    '  var machine = new Machine(input.key);',
    '  return runVM(1, machine, program, 73, options);',
    '};',
    'window.executionResult = startVM({ key: "real-vm" }, {});',
  ].join('\n');
  const { trace } = execute(source);
  const calls = trace.events.filter((e) => e.t === 'call' && e.table === 'handlers');
  assert.equal(calls.length, 1, 'one dispatch on the handler table');
  assert.ok(calls[0].caller.startsWith('fn_'), 'anonymous function gets fn_${node.start} name');
  const callerEvent = trace.events.find((e) => e.t === 'caller');
  assert.ok(callerEvent, 'caller event exists for anonymous function');
  assert.ok(callerEvent.name.startsWith('fn_'), 'caller event has anonymous function name');
  const entryEvent = trace.events.find((e) => e.t === 'entry');
  assert.ok(entryEvent, 'entry event exists for arrow function');
  const result = identifyDispatch(trace);
  assert.equal(result.table, 'handlers');
  assert.ok(result.caller.startsWith('fn_'));
  assert.equal(result.gbb[0].qab, 73);
  assert.equal(result.piEntry.tableBytes.base64, 'ESIzRA==');
  assert.equal(result.piEntry.tableLen, 4);
});

test('expression-bodied arrow with both entry and caller hooks evaluates once', () => {
  // An expression-bodied arrow that has BOTH new Class (entry) and length guard
  // (caller) must combine both hooks into ONE replacement, not two overlapping
  // replacements. The expression must evaluate exactly once.
  const source = [
    'var handlers = new Array();',
    'var program = new Uint8Array([17, 34, 51, 68]);',
    'var executionLog = [];',
    'var evalCount = 0;',
    'function Machine(key) { this.key = key; this.da = program; }',
    'handlers.push(function (machine) { executionLog.push("h:" + machine.key); });',
    'handlers.push(function (machine) { executionLog.push("unused"); });',
    // Expression-bodied arrow with BOTH new Class and length guard
    'var runVM = (pc, machine, bytes, qab, extra) => {',
    '  evalCount++;',
    '  if (bytes.length === 0) return "empty";',
    '  (pc, handlers[0])(machine);',
    '  return qab;',
    '};',
    'var startVM = (input, options) => runVM(1, new Machine(input.key), program, 73, options);',
    'window.executionResult = startVM({ key: "real-vm" }, {});',
    'window.evalCount = evalCount;',
  ].join('\n');
  const { sandbox, trace } = execute(source);
  // The expression body must evaluate exactly once (not twice from overlapping replacements)
  assert.equal(sandbox.window.evalCount, 1, 'expression body evaluates exactly once');
  const result = identifyDispatch(trace);
  assert.equal(result.table, 'handlers');
  assert.equal(result.gbb[0].qab, 73);
});

test('default qab parameter uses parameter name in formal-parameter array', () => {
  // AssignmentPattern (default params like qab=73) must extract the parameter
  // name, not use 'undefined'. This ensures qab is recorded correctly.
  const source = [
    'var handlers = new Array();',
    'var program = new Uint8Array([17, 34, 51, 68]);',
    'var executionLog = [];',
    'function Machine(key) { this.key = key; this.da = program; }',
    'handlers.push(function (machine) { executionLog.push("h:" + machine.key); });',
    'handlers.push(function (machine) { executionLog.push("unused"); });',
    // Function with default qab parameter
    'function runVM(pc, machine, bytes, qab = 73, extra) {',
    '  if (bytes.length === 0) return "empty";',
    '  (pc, handlers[0])(machine);',
    '  return qab;',
    '}',
    'function startVM(input, options) {',
    '  var machine = new Machine(input.key);',
    '  return runVM(1, machine, program, undefined, options);',
    '}',
    'window.executionResult = startVM({ key: "real-vm" }, {});',
  ].join('\n');
  const { trace } = execute(source);
  const result = identifyDispatch(trace);
  assert.equal(result.table, 'handlers');
  // qab should be 73 (the default value), not undefined
  assert.equal(result.gbb[0].qab, 73, 'default qab parameter value is recorded');
});

test('3-arg caller shape extracts qab from args[1]', () => {
  // Some variants use a 3-arg caller (pc, qab, machine) instead of the
  // standard 5-arg gbb(hbb,oab,pab,qab,rab). The key register is at args[1].
  const source = [
    'var handlers = new Array();',
    'var program = new Uint8Array([17, 34, 51, 68]);',
    'var executionLog = [];',
    'function Machine(key) { this.key = key; this.da = program; }',
    'handlers.push(function (machine) { executionLog.push("h:" + machine.key); });',
    'handlers.push(function (machine) { executionLog.push("unused"); });',
    // 3-arg caller: (pc, qab, bytes) — qab is at index 1
    'function runVM(pc, qab, bytes) {',
    '  if (bytes.length === 0) return "empty";',
    '  var machine = new Machine("vm");',
    '  (pc, handlers[0])(machine);',
    '  return qab;',
    '}',
    'function startVM(input, options) {',
    '  var machine = new Machine(input.key);',
    '  return runVM(1, 217, program);',
    '}',
    'window.executionResult = startVM({ key: "real-vm" }, {});',
  ].join('\n');
  const { trace } = execute(source);
  const result = identifyDispatch(trace);
  assert.equal(result.table, 'handlers');
  assert.equal(result.gbb[0].qab, 217, 'qab extracted from args[1] in 3-arg caller');
});

test('dispatchCall selects dominant argc when minority argc-1 call comes first', () => {
  // A table dispatched mostly with argc=2 but with one early argc=1 call from
  // the VM caller. The dispatchCall must bind to the dominant argc=2 call, not
  // the minority argc=1 call that happens to come first.
  const source = [
    'var handlers = new Array();',
    'var program = new Uint8Array([17, 34, 51, 68]);',
    'var executionLog = [];',
    'function Machine(key) { this.key = key; this.da = program; }',
    'handlers.push(function (machine) { executionLog.push("h0:" + machine.key); });',
    'handlers.push(function (machine) { executionLog.push("h1:" + machine.key); });',
    'handlers.push(function (machine) { executionLog.push("h2:" + machine.key); });',
    'function runVM(pc, machine, bytes, qab, extra) {',
    '  if (bytes.length === 0) return "empty";',
    // Minority argc=1 call (opcode 0) — comes FIRST in execution order
    '  (pc, handlers[0])(machine);',
    // Dominant argc=2 calls (opcodes 1,2,1,2) — the real dispatch pattern
    '  (pc, handlers[1])(machine, bytes);',
    '  (pc, handlers[2])(machine, bytes);',
    '  (pc, handlers[1])(machine, bytes);',
    '  (pc, handlers[2])(machine, bytes);',
    '  return qab;',
    '}',
    'function startVM(input, options) {',
    '  var machine = new Machine(input.key);',
    '  return runVM(1, machine, program, 73, options);',
    '}',
    'window.executionResult = startVM({ key: "real-vm" }, {});',
  ].join('\n');
  const { trace } = execute(source);
  const result = identifyDispatch(trace);
  assert.equal(result.table, 'handlers');
  // Must select an argc=2 call (dominant), NOT the argc=1 call (minority first)
  assert.equal(result.argc, 2, 'dispatchCall uses dominant argc=2, not minority argc=1');
  assert.equal(result.opcode, 1, 'first dominant-argc call has opcode=1');
});

test('dispatchCall selects dominant argc when dominant call comes first', () => {
  // Same table but dominant argc=2 calls come first; minority argc=1 call is
  // last. Verifies the selection is order-independent.
  const source = [
    'var handlers = new Array();',
    'var program = new Uint8Array([17, 34, 51, 68]);',
    'var executionLog = [];',
    'function Machine(key) { this.key = key; this.da = program; }',
    'handlers.push(function (machine) { executionLog.push("h0:" + machine.key); });',
    'handlers.push(function (machine) { executionLog.push("h1:" + machine.key); });',
    'handlers.push(function (machine) { executionLog.push("h2:" + machine.key); });',
    'function runVM(pc, machine, bytes, qab, extra) {',
    '  if (bytes.length === 0) return "empty";',
    // Dominant argc=2 calls FIRST
    '  (pc, handlers[1])(machine, bytes);',
    '  (pc, handlers[2])(machine, bytes);',
    '  (pc, handlers[1])(machine, bytes);',
    '  (pc, handlers[2])(machine, bytes);',
    // Minority argc=1 call LAST
    '  (pc, handlers[0])(machine);',
    '  return qab;',
    '}',
    'function startVM(input, options) {',
    '  var machine = new Machine(input.key);',
    '  return runVM(1, machine, program, 73, options);',
    '}',
    'window.executionResult = startVM({ key: "real-vm" }, {});',
  ].join('\n');
  const { trace } = execute(source);
  const result = identifyDispatch(trace);
  assert.equal(result.table, 'handlers');
  assert.equal(result.argc, 2, 'dispatchCall uses dominant argc=2 regardless of order');
  assert.equal(result.opcode, 1, 'first dominant-argc call has opcode=1');
});

test('rejects table where dominant-argc calls occur only outside VM caller', () => {
  // A table with minority argc=1 calls in the VM caller but dominant argc=2
  // calls only in an unrelated caller. The table must be rejected because the
  // dominant dispatch pattern does not occur inside the VM caller.
  const source = [
    'var handlers = new Array();',
    'var program = new Uint8Array([17, 34, 51, 68]);',
    'var executionLog = [];',
    'function Machine(key) { this.key = key; this.da = program; }',
    'handlers.push(function (machine) { executionLog.push("h0:" + machine.key); });',
    'handlers.push(function (machine) { executionLog.push("h1:" + machine.key); });',
    'handlers.push(function (machine) { executionLog.push("h2:" + machine.key); });',
    // VM caller: only minority argc=1 call
    'function runVM(pc, machine, bytes, qab, extra) {',
    '  if (bytes.length === 0) return "empty";',
    '  (pc, handlers[0])(machine);',
    '  return qab;',
    '}',
    // Unrelated caller: dominant argc=2 calls (4 calls = 80% of total 5)
    'function unrelatedCaller(machine) {',
    '  (0, handlers[1])(machine, program);',
    '  (0, handlers[2])(machine, program);',
    '  (0, handlers[1])(machine, program);',
    '  (0, handlers[2])(machine, program);',
    '}',
    'function startVM(input, options) {',
    '  var machine = new Machine(input.key);',
    '  unrelatedCaller(machine);',
    '  return runVM(1, machine, program, 73, options);',
    '}',
    'window.executionResult = startVM({ key: "real-vm" }, {});',
  ].join('\n');
  const { trace } = execute(source);
  // The handlers table has 5 calls: 1× argc=1 (VM caller) + 4× argc=2 (unrelated).
  // Dominant argc=2 is only in the unrelated caller, so the table must be rejected.
  expectRejected(trace, 'dominant-argc calls only outside VM caller must reject');
});

test('recordCall emits base event when machine is undefined', () => {
  // When the dispatch call passes no machine argument (or undefined), the
  // probe must still emit the base call event — enrichment must not prevent it.
  const source = [
    'var handlers = new Array();',
    'var program = new Uint8Array([17, 34, 51, 68]);',
    'var executionLog = [];',
    'handlers.push(function (machine) { executionLog.push("h0"); });',
    'handlers.push(function (machine) { executionLog.push("h1"); });',
    'function runVM(pc, machine, bytes, qab, extra) {',
    '  if (bytes.length === 0) return "empty";',
    // Dispatch with undefined machine argument
    '  (pc, handlers[0])(undefined);',
    '  (pc, handlers[1])(undefined);',
    '  return qab;',
    '}',
    'function startVM(input, options) {',
    '  return runVM(1, null, program, 73, options);',
    '}',
    'window.executionResult = startVM({ key: "vm" }, {});',
  ].join('\n');
  const { trace } = execute(source);
  const calls = trace.events.filter((e) => e.t === 'call' && e.table === 'handlers');
  assert.equal(calls.length, 2, 'both calls emitted despite undefined machine');
  assert.equal(calls[0].opcode, 0);
  assert.equal(calls[1].opcode, 1);
  assert.ok(calls.every((c) => c.machine === null), 'machine is null for undefined arg');
  assert.ok(calls.every((c) => c.caller === 'runVM'), 'caller is recorded');
});

test('recordCall emits base event when machine is a throwing Proxy', () => {
  // A Proxy whose ownKeys/get throws must not prevent the base call event.
  // The probe's enrichment (machine field enumeration) must be guarded.
  const source = [
    'var handlers = new Array();',
    'var program = new Uint8Array([17, 34, 51, 68]);',
    'var executionLog = [];',
    'handlers.push(function (machine) { executionLog.push("h0"); });',
    'handlers.push(function (machine) { executionLog.push("h1"); });',
    'function runVM(pc, machine, bytes, qab, extra) {',
    '  if (bytes.length === 0) return "empty";',
    // Create a throwing Proxy as the machine argument
    '  var badMachine = new Proxy({}, {',
    '    ownKeys: function() { throw new Error("ownKeys blocked"); },',
    '    get: function() { throw new Error("get blocked"); },',
    '    getOwnPropertyDescriptor: function() { throw new Error("gopd blocked"); }',
    '  });',
    '  (pc, handlers[0])(badMachine);',
    '  (pc, handlers[1])(badMachine);',
    '  return qab;',
    '}',
    'function startVM(input, options) {',
    '  return runVM(1, null, program, 73, options);',
    '}',
    'window.executionResult = startVM({ key: "vm" }, {});',
  ].join('\n');
  const { trace } = execute(source);
  const calls = trace.events.filter((e) => e.t === 'call' && e.table === 'handlers');
  assert.equal(calls.length, 2, 'both calls emitted despite throwing Proxy machine');
  assert.equal(calls[0].opcode, 0);
  assert.equal(calls[1].opcode, 1);
  assert.ok(calls.every((c) => c.caller === 'runVM'), 'caller is recorded');
});

test('recordCall still captures machine.da for normal machine objects', () => {
  // Verify that the guarded enrichment does not break normal machine.da capture.
  const source = [
    'var handlers = new Array();',
    'var program = new Uint8Array([17, 34, 51, 68]);',
    'var executionLog = [];',
    'function Machine(key) { this.key = key; this.da = program; }',
    'handlers.push(function (machine) { executionLog.push("h:" + machine.key); });',
    'handlers.push(function (machine) { executionLog.push("unused"); });',
    'function runVM(pc, machine, bytes, qab, extra) {',
    '  if (bytes.length === 0) return "empty";',
    '  (pc, handlers[0])(machine);',
    '  return qab;',
    '}',
    'function startVM(input, options) {',
    '  var machine = new Machine(input.key);',
    '  return runVM(1, machine, program, 73, options);',
    '}',
    'window.executionResult = startVM({ key: "real-vm" }, {});',
  ].join('\n');
  const { trace } = execute(source);
  const calls = trace.events.filter((e) => e.t === 'call' && e.table === 'handlers');
  assert.equal(calls.length, 1);
  assert.ok(calls[0].machine, 'machine snapshot is captured');
  assert.ok(calls[0].machine.da, 'machine.da is captured');
  assert.equal(calls[0].machine.da.length, 4, 'machine.da has correct length');
  assert.equal(calls[0].machine.da.base64, 'ESIzRA==', 'machine.da base64 matches program');
});

test('rejects native-apply helper dispatch and selects valid VM candidate', () => {
  // Regression test: first candidate is a native-apply helper (tableLen=1, qab=null,
  // [native code] string), second candidate is a valid VM dispatch with program bytes.
  // The identifier must reject the first and select the second.
  const nativeCodeString = {
    type: 'string',
    length: 34,
    base64: 'ZnVuY3Rpb24gYXBwbHkoKSB7IFtuYXRpdmUgY29kZV0gfQ==',
    sample: 'function apply() { [native code]}',
  };
  const validProgram = {
    type: '[object Uint8Array]',
    length: 8,
    byteLength: 8,
    base64: 'cyEeFbziDVo=',
  };
  const trace = {
    events: [
      { t: 'entry', name: 'startVM', site: 1000, args: ['object', 'object'] },
      // First candidate: native-apply helper (tableLen=1, qab=null, [native code] string)
      { t: 'caller', name: 'xhb', site: 500, args: [563189923, 'object', nativeCodeString] },
      { t: 'call', table: 'wH', opcode: 150, argc: 2, site: 600, tableBytes: { type: 'Array', length: 1, base64: 'AA==' }, elementKind: 'functions', caller: 'xhb' },
      // Second candidate: valid VM dispatch with program bytes and qab
      { t: 'caller', name: 'runVM', site: 700, args: [1, 'object', validProgram, 73, 'object'] },
      { t: 'call', table: 'wH', opcode: 0, argc: 2, site: 800, tableBytes: { type: 'Array', length: 251, base64: 'cyEeFbzi' }, elementKind: 'functions', caller: 'runVM', machine: { da: validProgram } },
    ],
  };
  const result = identifyDispatch(trace, { wH: 'functions' });
  assert.equal(result.table, 'wH');
  assert.equal(result.caller, 'runVM', 'must select valid VM caller, not native-apply helper');
  assert.equal(result.opcode, 0, 'must select valid dispatch opcode');
  assert.equal(result.gbb[0].qab, 73, 'must have valid qab');
  assert.equal(result.piEntry.tableBytes.base64, 'cyEeFbziDVo=', 'must have valid program bytes');
  assert.equal(result.piEntry.tableLen, 8);
});

test('rejects incomplete candidate with invalid program bytes and qab=null', () => {
  // Regression test: candidate with invalid program bytes (native code string) and qab=null
  // must be rejected even when tableLen > 1 (passes loneTooSmall check).
  const nativeCodeString = {
    type: 'string',
    length: 34,
    base64: 'ZnVuY3Rpb24gYXBwbHkoKSB7IFtuYXRpdmUgY29kZV0gfQ==',
    sample: 'function apply() { [native code]}',
  };
  const trace = {
    events: [
      { t: 'entry', name: 'startVM', site: 1000, args: ['object', 'object'] },
      { t: 'caller', name: 'xhb', site: 500, args: [563189923, 'object', nativeCodeString] },
      { t: 'call', table: 'wH', opcode: 150, argc: 2, site: 600, tableBytes: { type: 'Array', length: 251, base64: 'cyEeFbzi' }, elementKind: 'functions', caller: 'xhb' },
    ],
  };
  assert.throws(() => identifyDispatch(trace, { wH: 'functions' }), (error) => {
    assert.equal(error.code, 'oracle_not_reached');
    assert.ok(error.message.includes('no valid dispatch call'));
    return true;
  });
});

test('nested dispatcher lineage: selects outer VM caller with qab/program bytes', () => {
  // Regression test for nested dispatcher: arraytables0 has `go` inside `runVM`.
  // call.caller='go' but caller event is runVM. The identifier must match any
  // callerPath element against VM caller events and bind qab/program bytes to
  // the actual VM caller (runVM), not the inner go.
  const validProgram = {
    type: '[object Uint8Array]',
    length: 8,
    byteLength: 8,
    base64: 'cyEeFbziDVo=',
  };
  const trace = {
    events: [
      { t: 'entry', name: 'startVM', site: 1000, args: ['object', 'object'] },
      // Outer VM caller with qab and program bytes
      { t: 'caller', name: 'runVM', site: 500, args: [1, 'object', validProgram, 73, 'object'] },
      // Dispatch call from inner `go` function, but callerPath includes runVM
      { t: 'call', table: 'zI', opcode: 0, argc: 1, site: 600, tableBytes: { type: 'Array', length: 3, base64: 'AA==' }, elementKind: 'functions', caller: 'go', callerPath: ['runVM', 'go'], machine: { da: validProgram } },
    ],
  };
  const result = identifyDispatch(trace, { zI: 'functions' });
  assert.equal(result.table, 'zI');
  assert.equal(result.caller, 'go', 'caller field is the inner function name');
  assert.equal(result.gbb[0].qab, 73, 'qab comes from outer runVM caller event');
  assert.equal(result.piEntry.tableBytes.base64, 'cyEeFbziDVo=', 'program bytes from runVM args');
  assert.equal(result.piEntry.tableLen, 8);
});

test('rejects qab > 255 (out of u8 range)', () => {
  // Regression test: qab=38791 exceeds u8 range (0..255). The identifier must
  // reject this candidate and fail oracle_not_reached, not produce an invalid
  // snapshot that native replay cannot consume.
  const validProgram = {
    type: '[object Uint8Array]',
    length: 8,
    byteLength: 8,
    base64: 'cyEeFbziDVo=',
  };
  const trace = {
    events: [
      { t: 'entry', name: 'startVM', site: 1000, args: ['object', 'object'] },
      { t: 'caller', name: 'runVM', site: 500, args: [1, 'object', validProgram, 38791, 'object'] },
      { t: 'call', table: 'zI', opcode: 0, argc: 1, site: 600, tableBytes: { type: 'Array', length: 3, base64: 'AA==' }, elementKind: 'functions', caller: 'runVM', machine: { da: validProgram } },
    ],
  };
  assert.throws(() => identifyDispatch(trace, { zI: 'functions' }), (error) => {
    assert.equal(error.code, 'oracle_not_reached');
    assert.ok(error.message.includes('no valid dispatch call'));
    return true;
  });
});

test('accepts qab at u8 boundary (0 and 255)', () => {
  // qab=0 and qab=255 are valid u8 values and must be accepted.
  const validProgram = {
    type: '[object Uint8Array]',
    length: 8,
    byteLength: 8,
    base64: 'cyEeFbziDVo=',
  };
  for (const qab of [0, 255]) {
    const trace = {
      events: [
        { t: 'entry', name: 'startVM', site: 1000, args: ['object', 'object'] },
        { t: 'caller', name: 'runVM', site: 500, args: [1, 'object', validProgram, qab, 'object'] },
        { t: 'call', table: 'zI', opcode: 0, argc: 1, site: 600, tableBytes: { type: 'Array', length: 3, base64: 'AA==' }, elementKind: 'functions', caller: 'runVM', machine: { da: validProgram } },
      ],
    };
    const result = identifyDispatch(trace, { zI: 'functions' });
    assert.equal(result.gbb[0].qab, qab, `qab=${qab} must be accepted`);
  }
});

test('prefers named qab param over shape fallback', () => {
  // When the caller event has paramNames with 'qab', use that arg's value
  // instead of the shape fallback (args[3]).
  const validProgram = {
    type: '[object Uint8Array]',
    length: 8,
    byteLength: 8,
    base64: 'cyEeFbziDVo=',
  };
  const trace = {
    events: [
      { t: 'entry', name: 'startVM', site: 1000, args: ['object', 'object'] },
      // args[3]=999 (out of range), but named qab at args[1]=73 (in range)
      { t: 'caller', name: 'runVM', site: 500, args: [1, 73, validProgram, 999, 'object'], paramNames: ['pc', 'qab', 'prog', 'keyReg', 'extra'] },
      { t: 'call', table: 'zI', opcode: 0, argc: 1, site: 600, tableBytes: { type: 'Array', length: 3, base64: 'AA==' }, elementKind: 'functions', caller: 'runVM', machine: { da: validProgram } },
    ],
  };
  const result = identifyDispatch(trace, { zI: 'functions' });
  assert.equal(result.gbb[0].qab, 73, 'named qab param takes precedence over shape fallback');
});

test('rejects invalid named qab without falling back to other args', () => {
  // When a named qab parameter exists but its value is invalid (>255 or nonnumeric),
  // fail closed with qab=null; do NOT fall back to other args (e.g. args[3]).
  const validProgram = {
    type: '[object Uint8Array]',
    length: 8,
    byteLength: 8,
    base64: 'cyEeFbziDVo=',
  };
  const trace = {
    events: [
      { t: 'entry', name: 'startVM', site: 1000, args: ['object', 'object'] },
      // Named qab at args[1]=999 (invalid), but args[3]=73 (valid) — must NOT fall back
      { t: 'caller', name: 'runVM', site: 500, args: [1, 999, validProgram, 73, 'object'], paramNames: ['pc', 'qab', 'prog', 'keyReg', 'extra'] },
      { t: 'call', table: 'zI', opcode: 0, argc: 1, site: 600, tableBytes: { type: 'Array', length: 3, base64: 'AA==' }, elementKind: 'functions', caller: 'runVM', machine: { da: validProgram } },
    ],
  };
  assert.throws(() => identifyDispatch(trace, { zI: 'functions' }), (error) => {
    assert.equal(error.code, 'oracle_not_reached');
    assert.ok(error.message.includes('no valid dispatch call'));
    return true;
  });
});

test('real execution: caller events include paramNames from fn.params', () => {
  // Verify that probe-instrumented code emits paramNames on caller events,
  // including AssignmentPattern names (e.g. qab=73 -> 'qab').
  const source = [
    'var handlers = new Array();',
    'var program = new Uint8Array([17, 34, 51, 68]);',
    'var executionLog = [];',
    'function Machine(key) { this.key = key; this.da = program; }',
    'handlers.push(function (machine) { executionLog.push("h:" + machine.key); });',
    'handlers.push(function (machine) { executionLog.push("unused"); });',
    // Function with named qab parameter (AssignmentPattern with default)
    'function runVM(pc, machine, bytes, qab = 73, extra) {',
    '  if (bytes.length === 0) return "empty";',
    '  (pc, handlers[0])(machine);',
    '  return qab;',
    '}',
    'function startVM(input, options) {',
    '  var machine = new Machine(input.key);',
    '  return runVM(1, machine, program, undefined, options);',
    '}',
    'window.executionResult = startVM({ key: "real-vm" }, {});',
  ].join('\n');
  const { trace } = execute(source);
  const callerEvent = trace.events.find((e) => e.t === 'caller' && e.name === 'runVM');
  assert.ok(callerEvent, 'caller event exists');
  assert.ok(callerEvent.paramNames, 'paramNames is present on caller event');
  assert.equal(callerEvent.paramNames.length, 5, 'paramNames has 5 elements');
  assert.equal(callerEvent.paramNames[0], 'pc');
  assert.equal(callerEvent.paramNames[1], 'machine');
  assert.equal(callerEvent.paramNames[2], 'bytes');
  assert.equal(callerEvent.paramNames[3], 'qab', 'paramNames includes AssignmentPattern name qab');
  assert.equal(callerEvent.paramNames[4], 'extra');
  // Verify named qab preference works with real paramNames
  const result = identifyDispatch(trace);
  assert.equal(result.gbb[0].qab, 73, 'named qab=73 is extracted via paramNames');
});
