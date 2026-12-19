const assert = require('node:assert/strict');
const vm = require('node:vm');
const { instrument } = require('./instrument.cjs');

function execute(source, options = {}) {
  const context = {
    console: { log() {} },
    setTimeout(callback) { callback(); },
  };
  vm.createContext(context);
  vm.runInContext(`${instrument(source, options)}\n;globalThis.__traceResult = __trace;`, context, {
    timeout: 1000,
  });
  return {
    result: context.result === undefined ? context.result : JSON.parse(JSON.stringify(context.result)),
    order: context.order ? Array.from(context.order) : context.order,
    events: JSON.parse(JSON.stringify(context.__traceResult.events)),
    truncated: context.__traceResult.truncated,
  };
}

{
  const run = execute('const obj = { x: 4, m(a) { return this.x + a; } }; globalThis.result = obj.m(3);');
  assert.equal(run.result, 7);
  assert.deepEqual(run.events.map((event) => event[1]), [2, 1, 3]);
  assert.equal(run.events[0][5], 1);
}

{
  const run = execute("const obj = { x: 4, m(a) { return this.x + a; } }; globalThis.result = obj['m'](5);");
  assert.equal(run.result, 9);
  assert.deepEqual(run.events.map((event) => event[1]), [2, 1, 3]);
}

{
  const run = execute('const obj = { x: 1 }; obj.x = 8; globalThis.result = obj.x;');
  assert.equal(run.result, 8);
  assert.deepEqual(run.events.map((event) => event[1]), [3, 1, 3]);
}

{
  const run = execute(`
    const log = [];
    const obj = { m(value) { log.push('call'); return this === obj ? value + 10 : 0; } };
    function object() { log.push('object'); return obj; }
    function key() { log.push('key'); return 'm'; }
    function argument() { log.push('argument'); return 2; }
    globalThis.result = object()[key()](argument());
    globalThis.order = log;
  `);
  assert.equal(run.result, 12);
  assert.deepEqual(run.order, ['object', 'key', 'argument', 'call']);
}

{
  const run = execute('const obj = { x: 2, get y() { return this.x; } }; globalThis.result = obj.y;');
  assert.equal(run.result, 2);
  assert.deepEqual(run.events.map((event) => event[1]), [1, 1, 3]);
}

{
  const run = execute('const obj = { x: 4 }; globalThis.result = obj?.x;');
  assert.equal(run.result, 4);
  assert.deepEqual(run.events.map((event) => event[1]), [3]);
}

{
  const run = execute('const obj = { x: 1, y: 2 }; __trace.setLimit(1); obj.x; obj.y; globalThis.result = 1;');
  assert.equal(run.result, 1);
  assert.equal(run.events.length, 1);
  assert.equal(run.truncated, true);
}

{
  const run = execute('const values = [1, 2]; globalThis.result = values.map(function (value) { return this.factor * value; }, { factor: 3 }).join("-");');
  assert.equal(run.result, '3-6');
  assert.deepEqual(run.events.map((event) => event[1]), [2, 1, 1, 2, 3]);
}

{
  const run = execute('const obj = { x: 0 }; [obj.x] = [7]; globalThis.result = obj.x;');
  assert.equal(run.result, 7);
}

{
  const run = execute('const obj = { x: 0 }; for (obj.x of [3]) { globalThis.result = obj.x; }');
  assert.equal(run.result, 3);
}

{
  const run = execute('const values = [1, 2]; const obj = { x: 3, m(...items) { return this.x + items.length; } }; globalThis.result = obj.m(...values);');
  assert.equal(run.result, 5);
  assert.deepEqual(run.events.map((event) => event[1]), [2, 1, 1, 3]);
}

{
  const run = execute(`
    const table = Array.from({ length: 256 }, (_, opcode) => function () { return opcode; });
    table[-1] = table[1.5] = table[256] = table[NaN] = function () { return -1; };
    globalThis.result = [table[0](), table[255](), table[1.5](), table[-1](), table[256](), table[NaN]()];
  `);
  assert.deepEqual(run.result, [0, 255, -1, -1, -1, -1]);
  assert.deepEqual(run.events.filter((event) => event[1] === 4).map((event) => [event[4], event[6]]), [
    [0, 2], [255, 14],
  ]);
  assert.deepEqual(run.events.filter((event) => event[1] === 2).map((event) => event[4]), [7, 7, 7, 7, 7]);
  assert.ok(run.events.every((event) => event.length === 7));
}

{
  const run = execute('const table = [function () { return 1; }, function () { return 2; }]; const opcode = 0; globalThis.result = table[opcode](); __trace.setLimit(1); table[0](); table[1]();', { limit: 1 });
  assert.equal(run.result, 1);
  assert.deepEqual(run.events[0].slice(1, 2), [4]);
  assert.equal(run.events.length, 1);
  assert.equal(run.truncated, true);
}

{
  const run = execute('const table = [function () { return this === undefined ? 1 : 0; }]; const opcode = 0; globalThis.result = (0, table[opcode])();');
  assert.equal(run.result, 0);
  assert.deepEqual(run.events.filter((event) => event[1] === 4).map((event) => [event[4], event[5], event[6]]), [[0, 0, 1]]);
}

{
  const run = execute('const table = [function (value) { return value; }]; function invoke() { return(0, table[0])(7); } globalThis.result = invoke();');
  assert.equal(run.result, 7);
  assert.deepEqual(run.events.filter((event) => event[1] === 4).map((event) => event[4]), [0]);
}

{
  const run = execute(`
    const log = [];
    function side(value) { log.push(value); }
    function f() { log.push(this === globalThis ? 'global' : 'undefined'); }
    (side('prefix'), { m: f }.m)();
    globalThis.result = log;
  `);
  assert.deepEqual(run.result, ['prefix', 'global']);
}

{
  const run = execute(`
    const log = [];
    function loose() { log.push(this === globalThis); }
    function strict() { 'use strict'; log.push(this === undefined); }
    (0, { m: loose }.m)();
    (0, { m: strict }.m)();
    globalThis.result = log;
  `);
  assert.deepEqual(run.result, [true, true]);
}

console.log('instrumentation semantic tests passed: 17');
