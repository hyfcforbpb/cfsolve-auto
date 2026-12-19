const fs = require('node:fs');
const input = process.argv[2];
const output = process.argv[3];
const text = fs.readFileSync(input, 'utf8');
function decode(value) {
  const bytes = Buffer.from(value, 'base64');
  let state = 7097;
  let offset = 0;
  const units = [];
  while (offset < bytes.length) {
    state = ((state << 8) | (state >>> 8)) & 0xffff;
    let unit = bytes[offset++] ^ (state >>> 8);
    if (unit === 255) {
      state = ((state << 8) | (state >>> 8)) & 0xffff;
      unit = bytes[offset++] ^ (state >>> 8);
      state = ((state << 8) | (state >>> 8)) & 0xffff;
      unit |= (bytes[offset++] ^ (state >>> 8)) << 8;
    }
    units.push(unit);
  }
  let result = '';
  for (let index = 0; index < units.length; index += 128) {
    result += String.fromCharCode(...units.slice(index, index + 128));
  }
  return result;
}
let count = 0;
const decoded = text.replace(/bb\(`([A-Za-z0-9+/=]+)`\)/g, (match, value) => {
  count += 1;
  return JSON.stringify(decode(value));
});
fs.writeFileSync(output, decoded);
console.log(JSON.stringify({ count, bytes: Buffer.byteLength(decoded) }));
for (const term of ['.send', 'send', 'charCodeAt', 'setTimeout']) {
  const index = decoded.indexOf(term);
  console.log(`${term}: ${index}`);
  if (index >= 0) console.log(decoded.slice(Math.max(0, index - 100), index + 180).replace(/\s+/g, ' '));
}
