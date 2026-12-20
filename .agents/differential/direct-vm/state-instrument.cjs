#!/usr/bin/env node
/**
 * state-instrument.cjs — instrument the raw decoded BuyTea script to capture the
 * exact decode inputs for the FIRST opcode43 dispatch, for native replay.
 *
 * Captures, into window.__vmState (local only, drained via Runtime.evaluate):
 *   - first pV args and first gbb args (entry pc/key),
 *   - first pi(fP,f6,fQ,f8) argument snapshot: machine shape, key-register f6
 *     deep snapshot, program fQ (type/length/base64), table f8 length,
 *   - at the first pi table call: f5[0] (decoded opcode) and the key register,
 *   - first pR(f8,f6,fu,f7) argument snapshot + first pR table-call f5[1].
 *
 * The serializer is defensive: it bounds depth/length, base64-encodes byte
 * arrays, and never throws (so it cannot perturb the challenge). Large machine
 * objects are summarized (type + selected scalar props), not dumped whole.
 *
 * Usage: node state-instrument.cjs <raw.js> -o <out.js>
 */

'use strict';

const fs = require('node:fs');
const path = require('node:path');

// Recorder + serializer, prepended before any challenge code.
const RECORDER = `(function(){
  if (window.__vmState) return;
  var S = {
    pV: null, gbb: [],
    piEntry: null, piDispatch: null,
    pREntry: null, pRDispatch: null,
    seq: 0
  };
  window.__vmState = S;

  function isTyped(x){
    // Cross-realm safe: use ArrayBuffer.isView + tag, not instanceof.
    try {
      if (typeof ArrayBuffer !== 'undefined' && ArrayBuffer.isView && ArrayBuffer.isView(x)) {
        return !(x instanceof DataView);
      }
    } catch(e){}
    var tag = Object.prototype.toString.call(x);
    return /(Uint8Array|Int8Array|Uint16Array|Int16Array|Uint32Array|Int32Array|Float32Array|Float64Array|Uint8ClampedArray)/.test(tag);
  }
  function b64(bytes){
    var s = '';
    for (var i=0;i<bytes.length;i++) s += String.fromCharCode(bytes[i] & 255);
    try { return btoa(s); } catch(e){ return null; }
  }
  function toBytes(x){
    // Returns {type,length,base64} for array-like byte sources, else null.
    try {
      if (x == null) return null;
      if (isTyped(x)) {
        // Cross-realm: read bytes via a fresh Uint8Array over the same buffer.
        var u;
        if (Object.prototype.toString.call(x) === '[object Uint8Array]') {
          u = x;
        } else {
          u = new Uint8Array(x.buffer, x.byteOffset, x.byteLength);
        }
        return { type: Object.prototype.toString.call(x), length: x.length, byteLength: x.byteLength, base64: b64(u) };
      }
      if (Array.isArray(x)) {
        var arr = new Uint8Array(x.length);
        for (var i=0;i<x.length;i++) arr[i] = (x[i] & 255) || 0;
        return { type: 'Array', length: x.length, base64: b64(arr), sample: x.slice(0,16) };
      }
      if (typeof x === 'string') {
        var u2 = new Uint8Array(x.length);
        for (var j=0;j<x.length;j++) u2[j] = x.charCodeAt(j) & 255;
        return { type: 'string', length: x.length, base64: b64(u2), sample: x.slice(0,32) };
      }
      if (Object.prototype.toString.call(x) === '[object ArrayBuffer]') {
        var u3 = new Uint8Array(x);
        return { type: 'ArrayBuffer', length: x.byteLength, base64: b64(u3) };
      }
    } catch(e){}
    return null;
  }

  // Deep snapshot of a key-register-like object: own enumerable props, bounded.
  function snap(v, depth){
    depth = depth|0;
    try {
      if (v === null) return null;
      var t = typeof v;
      if (t === 'number' || t === 'boolean' || t === 'string') {
        return (t === 'string' && v.length > 64) ? { _str_len: v.length } : v;
      }
      if (t === 'undefined') return { _u: 1 };
      if (t === 'function') return { _fn: v.name || 'anon' };
      if (depth > 3) return { _deep: Object.prototype.toString.call(v) };
      var bytes = toBytes(v);
      if (bytes) return bytes;
      if (Array.isArray(v)) {
        var a = [];
        for (var i=0;i<v.length && i<32;i++) a.push(snap(v[i], depth+1));
        return { _arr: a, length: v.length };
      }
      if (t === 'object') {
        var o = {};
        var n = 0;
        for (var k in v) {
          if (n++ > 40) { o._trunc = true; break; }
          try { o[k] = snap(v[k], depth+1); } catch(e){ o[k] = { _err: 1 }; }
        }
        return { _obj: o, _tag: Object.prototype.toString.call(v) };
      }
    } catch(e){ return { _err: 1 }; }
    return { _unknown: Object.prototype.toString.call(v) };
  }

  // Machine summary: type + a few scalar-ish own props, not the whole graph.
  function machineSummary(m){
    try {
      if (m == null) return null;
      var keys = [];
      for (var k in m) { if (keys.length < 60) keys.push(k); }
      var scalars = {};
      for (var i=0;i<keys.length;i++){
        var k = keys[i];
        try { var tv = typeof m[k]; if (tv==='number'||tv==='boolean') scalars[k]=m[k]; } catch(e){}
      }
      return { _tag: Object.prototype.toString.call(m), keys: keys, scalars: scalars };
    } catch(e){ return { _err: 1 }; }
  }

  S.snap = snap;
  S.toBytes = toBytes;
  S.machineSummary = machineSummary;

  S.recordPV = function(args){
    if (S.pV) return;
    try {
      S.pV = {
        argc: args.length,
        argTypes: [].map.call(args, function(a){ return typeof a; }),
        // a0 is the long VM program/key string — capture it fully (base64).
        a0: (typeof args[0] === 'string')
          ? { _str_len: args[0].length, base64: (function(){try{var u=new Uint8Array(args[0].length);for(var i=0;i<args[0].length;i++)u[i]=args[0].charCodeAt(i)&255;return btoa(String.fromCharCode.apply(null,Array.from(u)));}catch(e){return null;}})() }
          : snap(args[0],0),
        // a1 is typically the global/window object — summarize, do not dump.
        a1: (args[1] && args[1].window === args[1]) ? { _global: true } : snap(args[1],0),
        a2: snap(args[2],0),
        a3: (typeof args[3] === 'function') ? { _fn: args[3].name || 'anon' } : snap(args[3],0),
        a4: (typeof args[4] === 'function') ? { _fn: args[4].name || 'anon' } : snap(args[4],0)
      };
    } catch(e){}
  };
  S.recordGBB = function(hbb, oab, pab, qab, rab){
    if (S.gbb.length >= 4) return;
    try {
      S.gbb.push({
        pc: (hbb ^ (1+909940092)) >>> 0,
        pcHex: (hbb ^ (1+909940092)).toString(16),
        oab: machineSummary(oab),
        pab: toBytes(pab) || snap(pab,0),
        qab: snap(qab,0),
        rab: snap(rab,0)
      });
    } catch(e){}
  };
  S.recordPiEntry = function(fP,f6,fQ,f8){
    if (S.piEntry) return;
    try {
      S.piEntry = {
        machine: machineSummary(fP),
        keyReg: snap(f6,0),
        program: toBytes(fQ) || snap(fQ,0),
        tableLen: (f8 && f8.length !== undefined) ? f8.length : null,
        tableTag: Object.prototype.toString.call(f8),
        tableBytes: toBytes(f8)
      };
    } catch(e){}
  };
  S.recordPiDispatch = function(f5zero, f6){
    if (S.piDispatch) return;
    try {
      S.piDispatch = { opcode: f5zero, keyReg: snap(f6,0) };
    } catch(e){}
  };
  S.recordPrEntry = function(f8,f6,fu,f7){
    if (S.pREntry) return;
    try {
      S.pREntry = {
        machine: machineSummary(f8),
        keyReg: snap(f6,0),
        program: toBytes(fu) || snap(fu,0),
        tableLen: (f7 && f7.length !== undefined) ? f7.length : null,
        tableTag: Object.prototype.toString.call(f7),
        tableBytes: toBytes(f7)
      };
    } catch(e){}
  };
  S.recordPrDispatch = function(f5one, f6){
    if (S.pRDispatch) return;
    try {
      S.pRDispatch = { opcode: f5one, keyReg: snap(f6,0) };
    } catch(e){}
  };

  // --- sendAnchor: capture payload field shapes at xhr.send(...) ---
  // The payload is the first argument to xhr.send(). We record only the
  // field count, types, and coarse provenance tags — never raw values.
  S.sendAnchor = null;
  S.recordSendAnchor = function(payload){
    if (S.sendAnchor) return;
    try {
      if (!payload || typeof payload !== 'object') return;
      var fields = [];
      var keys = Object.keys(payload);
      for (var i = 0; i < keys.length; i++) {
        var k = keys[i];
        var v = payload[k];
        var t = typeof v;
        // Map JS typeof to our enum.
        var type = 'unknown';
        if (t === 'string') type = 'string';
        else if (t === 'number') type = 'number';
        else if (t === 'boolean') type = 'boolean';
        else if (t === 'function') type = 'function';
        else if (t === 'undefined') type = 'undefined';
        else if (v === null) type = 'null';
        else if (Array.isArray(v)) type = 'array';
        else if (t === 'object') type = 'object';
        // Coarse provenance: we cannot know the true source from the live
        // object, so we emit 'unknown' for every field. The native side
        // derives provenance from the backward-recovery expression text.
        fields.push({ type: type, source: 'unknown' });
      }
      S.sendAnchor = { payload: { fields: fields } };
    } catch(e){}
  };
})();
`;

const ANCHORS = [
  {
    name: 'pV-args',
    find: 'function pV(f5,f9,fP,fu,fQ){',
    replace:
      'function pV(f5,f9,fP,fu,fQ){try{window.__vmState.recordPV(arguments);}catch(e){}',
  },
  {
    name: 'gbb-args',
    find: 'function gbb(hbb,oab,pab,qab,rab){',
    replace:
      'function gbb(hbb,oab,pab,qab,rab){try{window.__vmState.recordGBB(hbb,oab,pab,qab,rab);}catch(e){}',
  },
  {
    name: 'pi-entry',
    find: 'function pi(fP,f6,fQ,f8){',
    replace:
      'function pi(fP,f6,fQ,f8){try{window.__vmState.recordPiEntry(fP,f6,fQ,f8);}catch(e){}',
  },
  {
    name: 'pi-dispatch',
    find: '(f7,IY[f5[0]])(fP)',
    replace:
      '(f7,IY[(window.__vmState.recordPiDispatch(f5[0],f6),f5[0])])(fP)',
  },
  {
    name: 'pR-entry',
    find: 'function pR(f8,f6,fu,f7){',
    replace:
      'function pR(f8,f6,fu,f7){try{window.__vmState.recordPrEntry(f8,f6,fu,f7);}catch(e){}',
  },
  {
    name: 'pR-dispatch',
    find: '(0,IY[f5[1]])(f8)',
    replace:
      '(0,IY[(window.__vmState.recordPrDispatch(f5[1],f6),f5[1])])(f8)',
  },
];

function instrument(source) {
  let out = source;
  const report = [];
  for (const { name, find, replace } of ANCHORS) {
    const count = out.split(find).length - 1;
    if (count !== 1) {
      throw new Error(`anchor "${name}" expected 1 occurrence, found ${count}`);
    }
    out = out.replace(find, replace);
    report.push({ name, occurrences: count });
  }
  return { code: RECORDER + out, report };
}

function main() {
  const args = process.argv.slice(2);
  if (args.length < 1) {
    process.stderr.write('usage: node state-instrument.cjs <raw.js> -o <out.js>\n');
    process.exit(2);
  }
  const inPath = args[0];
  const outIdx = args.indexOf('-o');
  const outPath = outIdx >= 0 ? args[outIdx + 1] : inPath.replace(/\.js$/, '') + '.state.js';
  const source = fs.readFileSync(inPath, 'utf8');
  const { code, report } = instrument(source);
  fs.mkdirSync(path.dirname(outPath), { recursive: true });
  fs.writeFileSync(outPath, code);
  process.stderr.write(
    `state-instrumented ${report.length} anchors -> ${outPath}\n` +
      report.map((r) => `  ${r.name}: ${r.occurrences}`).join('\n') + '\n',
  );
}

if (require.main === module) main();
module.exports = { instrument, ANCHORS, RECORDER };
