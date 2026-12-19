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
  const source = fixture.replace('  (pc, handlers[opcode])(machine);', '  (pc, handlers[opcode])(machine, bytes);');
  const { trace } = execute(source);
  assert.equal(trace.events.find((event) => event.table === 'handlers').argc, 2);
  expectRejected(trace, 'handler dispatch must have exactly one machine argument');
});

test('rejects ambiguous function tables dispatched by the VM caller', () => {
  const source = fixture.replace('  (pc, handlers[opcode])(machine);',
    '  (pc, handlers[opcode])(machine);\n  (pc, decoyHandlers[opcode])(machine);');
  const { trace } = execute(source);
  expectRejected(trace, 'two valid handler tables must fail bounded rather than pick first');
});
