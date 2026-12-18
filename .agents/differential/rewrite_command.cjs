const fs = require('node:fs');
const { createHash } = require('node:crypto');
const { instrument } = require('./instrument.cjs');

const args = process.argv.slice(2);
if (args.length !== 3 || args[1] !== '-o') {
  process.stderr.write('usage: rewrite_command.cjs <input> -o <output>\n');
  process.exit(2);
}
const [input, , output] = args;
const source = fs.readFileSync(input, 'utf8');
const scriptHash = createHash('sha256').update(source).digest('hex');
fs.writeFileSync(output, instrument(source, { scriptHash }));
fs.writeFileSync(`${output}.map.json`, JSON.stringify({ script_hash: scriptHash, source_bytes: Buffer.byteLength(source) }));
