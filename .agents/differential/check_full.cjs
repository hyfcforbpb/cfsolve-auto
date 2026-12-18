const fs = require('node:fs');
const vm = require('node:vm');
const { instrument } = require('./instrument.cjs');

const input = process.argv[2];
const output = process.argv[3];
const source = fs.readFileSync(input, 'utf8');
const started = Date.now();
const transformed = instrument(source);
new vm.Script(transformed, { filename: 'instrumented-maintenance.js' });
fs.writeFileSync(output, transformed);
console.log(JSON.stringify({
  input_bytes: Buffer.byteLength(source),
  output_bytes: Buffer.byteLength(transformed),
  elapsed_ms: Date.now() - started,
  compiled: true,
}));
