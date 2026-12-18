const assert = require('node:assert/strict');
const vm = require('node:vm');
const { instrument } = require('./instrument.cjs');

function execute(source) {
  const context = {
    console: { log() {} },
    setTimeout(callback) { callback(); },
  };
  vm.createContext(context);
  vm.runInContext(`${instrument(source)}\n;globalThis.__traceResult = __trace;`, context, {
    timeout: 1000,
  });
  return {
    result: context.result,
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

console.log('instrumentation semantic tests passed: 11');
