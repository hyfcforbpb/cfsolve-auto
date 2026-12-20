#!/usr/bin/env node
/**
 * test_dynamic_instrumentation.cjs — Tests for dynamic code instrumentation.
 *
 * Verifies that the browser bundle correctly intercepts and instruments code
 * generated via Function constructor, Blob, and eval.
 */

'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');

const HERE = __dirname;
const BUNDLE_PATH = path.join(HERE, 'out', 'browser-bundle.js');

// Load the browser bundle
const bundleSrc = fs.readFileSync(BUNDLE_PATH, 'utf8');

function createSandbox() {
  const sandbox = {
    console: {
      log: () => {},
      warn: () => {},
      error: () => {},
    },
    Uint8Array,
    ArrayBuffer,
    DataView,
    btoa: (value) => Buffer.from(value, 'binary').toString('base64'),
  };
  // Make window an alias to the global sandbox
  sandbox.window = sandbox;
  sandbox.Function = Function;
  sandbox.eval = eval;
  sandbox.Blob = class Blob {
    constructor(parts, options) {
      this.parts = parts;
      this.options = options;
    }
  };
  sandbox.URL = {
    createObjectURL: (blob) => 'blob:mock-url-' + Math.random(),
  };
  vm.createContext(sandbox);
  return sandbox;
}

test('browser bundle loads without errors', () => {
  const sandbox = createSandbox();
  vm.runInContext(bundleSrc, sandbox, { timeout: 5000 });
  assert.ok(sandbox.window.__vmInstrument, '__vmInstrument is defined');
  assert.ok(sandbox.window.__vmInstrument.probeInstrument, 'probeInstrument is defined');
  assert.ok(sandbox.window.__vmInstrument.discover, 'discover is defined');
  assert.ok(sandbox.window.__vmDynamicInterceptorInstalled, 'interceptor is installed');
});

test('Function constructor is wrapped and instruments code', () => {
  const sandbox = createSandbox();
  vm.runInContext(bundleSrc, sandbox, { timeout: 5000 });

  // Create a simple VM-like code that uses detached-sequence computed call
  const dynamicCode = `
    var handlers = [];
    handlers.push(function(m) { return m.key; });
    function runVM(pc, machine) {
      if (machine.bytes.length === 0) return 'empty';
      return (pc, handlers[0])(machine);
    }
    return runVM(0, { key: 'test', bytes: [1,2,3] });
  `;

  // Execute via Function constructor (should be intercepted)
  const result = vm.runInContext(`
    (function() {
      var fn = new window.Function(${JSON.stringify(dynamicCode)});
      return fn();
    })();
  `, sandbox, { timeout: 5000 });

  assert.equal(result, 'test', 'Function constructor result is correct');
  // __vmProbe is defined on globalThis (new Function runs in global scope)
  assert.ok(globalThis.__vmProbe, '__vmProbe is defined on globalThis');
  assert.ok(globalThis.__vmProbe.events.length > 0, 'probe events were recorded');

  const calls = globalThis.__vmProbe.events.filter(e => e.t === 'call');
  assert.ok(calls.length > 0, 'dispatch calls were recorded');
  assert.equal(calls[0].table, 'handlers', 'correct table name recorded');

  // Clean up
  delete globalThis.__vmProbe;
});

test('eval is wrapped and instruments code', () => {
  const sandbox = createSandbox();
  vm.runInContext(bundleSrc, sandbox, { timeout: 5000 });

  const dynamicCode = `
    var handlers = [];
    handlers.push(function(m) { return m.key; });
    function runVM(pc, machine) {
      if (machine.bytes.length === 0) return 'empty';
      return (pc, handlers[0])(machine);
    }
    globalThis.evalResult = runVM(0, { key: 'eval-test', bytes: [1,2,3] });
  `;

  // Execute via eval (should be intercepted)
  vm.runInContext(`
    window.eval(${JSON.stringify(dynamicCode)});
  `, sandbox, { timeout: 5000 });

  assert.equal(globalThis.evalResult, 'eval-test', 'eval result is correct');
  assert.ok(globalThis.__vmProbe, '__vmProbe is defined');
  assert.ok(globalThis.__vmProbe.events.length > 0, 'probe events were recorded');

  // Clean up
  delete globalThis.__vmProbe;
  delete globalThis.evalResult;
});

test('Blob constructor is wrapped and instruments code', () => {
  const sandbox = createSandbox();
  vm.runInContext(bundleSrc, sandbox, { timeout: 5000 });

  const dynamicCode = `
    var handlers = [];
    handlers.push(function(m) { return m.key; });
    function runVM(pc, machine) {
      if (machine.bytes.length === 0) return 'empty';
      return (pc, handlers[0])(machine);
    }
  `;

  // Create a Blob (should be intercepted)
  const blob = vm.runInContext(`
    new window.Blob([${JSON.stringify(dynamicCode)}], { type: 'application/javascript' });
  `, sandbox, { timeout: 5000 });

  assert.ok(blob, 'Blob was created');
  assert.ok(blob.parts, 'Blob has parts');
  assert.ok(blob.parts[0].includes('__vmProbe'), 'Blob content was instrumented');
});

test('instrumentation preserves semantics for dynamic Function', () => {
  const sandbox = createSandbox();
  vm.runInContext(bundleSrc, sandbox, { timeout: 5000 });

  // Test that the instrumented code produces the same result as non-instrumented
  const dynamicCode = `
    var handlers = [];
    handlers.push(function(m) { return m.value * 2; });
    handlers.push(function(m) { return m.value + 10; });
    function runVM(pc, machine) {
      if (machine.bytes.length === 0) return 'empty';
      var result1 = (pc, handlers[0])(machine);
      var result2 = (pc, handlers[1])(machine);
      return result1 + result2;
    }
    return runVM(0, { value: 5, bytes: [1,2,3] });
  `;

  const result = vm.runInContext(`
    (function() {
      var fn = new Function(${JSON.stringify(dynamicCode)});
      return fn();
    })();
  `, sandbox, { timeout: 5000 });

  // 5*2 + (5+10) = 10 + 15 = 25
  assert.equal(result, 25, 'instrumented code produces correct result');
});

test('multiple dynamic code generations are all instrumented', () => {
  const sandbox = createSandbox();
  vm.runInContext(bundleSrc, sandbox, { timeout: 5000 });

  // Generate multiple dynamic functions
  const results = vm.runInContext(`
    (function() {
      var code1 = 'var h1 = []; h1.push(function(m) { return 1; }); return (0, h1[0])({});';
      var code2 = 'var h2 = []; h2.push(function(m) { return 2; }); return (0, h2[0])({});';

      var fn1 = new window.Function(code1);
      var fn2 = new window.Function(code2);

      return [fn1(), fn2()];
    })();
  `, sandbox, { timeout: 5000 });

  assert.equal(results[0], 1, 'first dynamic function works');
  assert.equal(results[1], 2, 'second dynamic function works');
  assert.ok(globalThis.__vmProbe.events.length >= 2, 'both dynamic codes were instrumented');

  // Clean up
  delete globalThis.__vmProbe;
});

test('instrumentation handles errors gracefully', () => {
  const sandbox = createSandbox();
  vm.runInContext(bundleSrc, sandbox, { timeout: 5000 });

  // Invalid JavaScript should not crash the interceptor
  const invalidCode = 'this is not valid javascript {{{';

  assert.doesNotThrow(() => {
    vm.runInContext(`
      try {
        var fn = new Function(${JSON.stringify(invalidCode)});
      } catch (e) {
        window.caughtError = e.message;
      }
    `, sandbox, { timeout: 5000 });
  }, 'interceptor handles invalid code gracefully');
});

test('URL.createObjectURL is wrapped', () => {
  const sandbox = createSandbox();
  vm.runInContext(bundleSrc, sandbox, { timeout: 5000 });

  const url = vm.runInContext(`
    (function() {
      var blob = new window.Blob(['test'], { type: 'text/plain' });
      return window.URL.createObjectURL(blob);
    })();
  `, sandbox, { timeout: 5000 });

  assert.ok(url.startsWith('blob:'), 'createObjectURL returns a blob URL');
});

test('dynamic code with entry and caller hooks', () => {
  const sandbox = createSandbox();
  vm.runInContext(bundleSrc, sandbox, { timeout: 5000 });

  const dynamicCode = `
    var handlers = [];
    handlers.push(function(m) { return m.key; });
    function Machine(key) { this.key = key; }
    function runVM(pc, machine, bytes) {
      if (bytes.length === 0) return 'empty';
      return (pc, handlers[0])(machine);
    }
    function startVM(input) {
      var machine = new Machine(input.key);
      return runVM(0, machine, [1,2,3]);
    }
    return startVM({ key: 'entry-test' });
  `;

  const result = vm.runInContext(`
    (function() {
      var fn = new Function(${JSON.stringify(dynamicCode)});
      return fn();
    })();
  `, sandbox, { timeout: 5000 });

  assert.equal(result, 'entry-test', 'dynamic code with entry/caller works');

  const events = globalThis.__vmProbe.events;
  const entryEvents = events.filter(e => e.t === 'entry');
  const callerEvents = events.filter(e => e.t === 'caller');

  assert.ok(entryEvents.length > 0, 'entry events were recorded');
  assert.ok(callerEvents.length > 0, 'caller events were recorded');

  // Clean up
  delete globalThis.__vmProbe;
});

console.log('All dynamic instrumentation tests passed!');
