#!/usr/bin/env node
/**
 * probe-instrument.cjs — RUNTIME fallback instrumentation for when static table
 * discovery fails (e.g. `arrayTables: 0`, or a handler table built with
 * `new Array()` / `.push()` / element writes and thus no ArrayExpression).
 *
 * Instead of failing before execution, this wraps EVERY detached-sequence
 * computed call `(prefix..., TABLE[index])(args)` with a probe that records the
 * target table name, the opcode (index), the argument count, and the call site
 * offset. It also wraps candidate entry functions (those containing
 * `new <Class>(...)`) and candidate caller functions (those with a length guard)
 * so the runtime identifier can confirm the actual VM caller.
 *
 * The probe is bounded and never throws, so it cannot perturb the challenge. The
 * resulting script is executed in a real browser (CDP) and the trace is analyzed
 * by runtime-identify.cjs to find the real dispatch by function elements +
 * single machine arg + actual VM caller. If no piDispatch is observed, the
 * workflow fails bounded `oracle_not_reached`.
 *
 * Usage: node probe-instrument.cjs <raw.js> -o <out.js>
 */

'use strict';

const fs = require('node:fs');
const path = require('node:path');
const { parseScript, matchDetachedTableCall } = require('./discover.cjs');

// The probe recorder. It defines window.__vmProbe with recordCall/recordEntry/
// recordCaller and a bounded event log. It ALSO captures the actual table object
// (with bounded toBytes for byte tables and function-element detection) and the
// caller/entry arguments (with bounded toBytes), so the runtime identifier can
// produce the SAME state shape as static mode (piEntry.tableBytes/tableLen,
// piDispatch.opcode, gbb[0].qab). Never throws.
const PROBE_RECORDER = `(function(){
  if (window.__vmProbe) return;
  var ev = [];
  var cap = 200000;

  // Bounded, cross-realm-safe byte serializer. Returns {type,length,base64} for
  // byte sources (typed arrays, arrays, strings, ArrayBuffer), else null.
  function isTyped(x){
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
    try {
      if (x == null) return null;
      if (isTyped(x)) {
        var u = (Object.prototype.toString.call(x) === '[object Uint8Array]') ? x : new Uint8Array(x.buffer, x.byteOffset, x.byteLength);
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

  // Detect whether a table object is a table of FUNCTIONS (its elements are
  // functions) vs arbitrary values. Returns 'functions' | 'nonfunctions' | 'unknown'.
  function elementKind(table){
    try {
      if (!table || typeof table.length !== 'number') return 'unknown';
      var n = Math.min(table.length, 8);
      if (n === 0) return 'unknown';
      var fnCount = 0;
      for (var i=0;i<n;i++){
        var el = table[i];
        if (typeof el === 'function') fnCount++;
      }
      return fnCount > 0 ? 'functions' : 'nonfunctions';
    } catch(e){ return 'unknown'; }
  }

  window.__vmProbe = {
    events: ev,
    toBytes: toBytes,
    elementKind: elementKind,
    recordCall: function(table, tableObj, opcode, argc, site, caller, machine, callerPath){
      if (ev.length < cap) {
        // Push the base event FIRST so enrichment failures can never lose it.
        var evt = {
          t:'call', table: table, opcode: opcode, argc: argc, site: site,
          tableBytes: null, elementKind: 'unknown',
          caller: caller || null,
          callerPath: callerPath || null,
          machine: null
        };
        ev.push(evt);
        // Enrich tableBytes (guarded: tableObj may be a Proxy or null).
        try { evt.tableBytes = toBytes(tableObj); } catch(e){}
        // Enrich elementKind (guarded: tableObj getters may throw).
        try { evt.elementKind = elementKind(tableObj); } catch(e){}
        // Enrich machine snapshot (guarded: machine may be null/undefined/Proxy).
        try {
          if (machine != null) {
            var machineSnap = {};
            var fieldCount = 0;
            for (var key in machine) {
              if (fieldCount >= 60) break;
              fieldCount++;
              try {
                var bytes = toBytes(machine[key]);
                if (bytes) machineSnap[key] = bytes;
              } catch(e){}
            }
            evt.machine = machineSnap;
          }
        } catch(e){}
      }
      return opcode;
    },
    recordEntry: function(name, site, args){
      if (ev.length < cap) {
        try {
          var argSnaps = [];
          if (args) {
            for (var i=0;i<args.length && i<8;i++) {
              var a = args[i];
              // Preserve numeric/boolean scalars as-is (do NOT toBytes them into
              // {type:'number'}). Only byte sources get toBytes; everything else
              // falls back to its typeof string.
              if (typeof a === 'number' || typeof a === 'boolean') {
                argSnaps.push(a);
              } else {
                argSnaps.push(toBytes(a) || (typeof a));
              }
            }
          }
          ev.push({ t:'entry', name: name, site: site, args: argSnaps });
        } catch(e){}
      }
    },
    recordCaller: function(name, site, args, paramNames){
      if (ev.length < cap) {
        try {
          var argSnaps = [];
          if (args) {
            for (var i=0;i<args.length && i<8;i++) {
              var a = args[i];
              if (typeof a === 'number' || typeof a === 'boolean') {
                argSnaps.push(a);
              } else {
                argSnaps.push(toBytes(a) || (typeof a));
              }
            }
          }
          ev.push({ t:'caller', name: name, site: site, args: argSnaps, paramNames: paramNames || null });
        } catch(e){}
      }
    }
  };
})();
`;

// Wrap a detached-sequence computed call with the probe. We replace the index
// expression `index` with `(window.__vmProbe.recordCall(<tableName>, <tableObj>, <index>, <argc>, <site>), <index>)`.
// The table name is passed as a string literal, the table OBJECT is passed as the
// identifier expression (so the probe can serialize its bytes and detect function
// elements), the opcode is the index expression (evaluated once), and the call's
// argument count is a literal. The detached receiver and index value are preserved.
function wrapDetachedCall(source, call, enclosingFnPath) {
  const indexNode = call.indexNode;
  const indexText = source.slice(indexNode.start, indexNode.end);
  const tableName = call.tableName;
  const tableObjText = source.slice(call.tableObject.start, call.tableObject.end);
  const argc = call.node.arguments.length;
  const site = call.node.start;
  // Carry the lexical caller path (full enclosing function path from outer to inner)
  // so identifyDispatch can match ANY path element against VM caller events.
  // The innermost function name is the last element; the outermost is the first.
  const callerPath = enclosingFnPath && enclosingFnPath.length > 0 ? enclosingFnPath : null;
  const callerName = callerPath ? callerPath[callerPath.length - 1] : null;
  // The first machine argument (the VM machine object) is passed to recordCall
  // so it can capture machine['da'] (the program byte table) via toBytes.
  const machineArg = call.node.arguments.length > 0 ? source.slice(call.node.arguments[0].start, call.node.arguments[0].end) : 'null';
  return {
    start: indexNode.start,
    end: indexNode.end,
    text: `(window.__vmProbe.recordCall(${JSON.stringify(tableName)},${tableObjText},${indexText},${argc},${site},${JSON.stringify(callerName)},${machineArg},${JSON.stringify(callerPath)}),${indexText})`,
  };
}

// Get the function name for a node: named functions keep id.name; anonymous
// FunctionExpression/ArrowFunctionExpression get `fn_${node.start}`.
function fnNameFor(node) {
  if (node.type === 'FunctionDeclaration' && node.id) return node.id.name;
  if (node.type === 'FunctionExpression' && node.id) return node.id.name;
  if (node.type === 'FunctionExpression' || node.type === 'ArrowFunctionExpression') {
    return `fn_${node.start}`;
  }
  return null;
}

// Find candidate entry functions (containing `new <Class>(...)`) and caller
// functions (with a length guard) and inject entry/caller probes at body start.
function candidateHooks(source, ast) {
  const hooks = [];
  function walk(node, fnStack) {
    if (!node || typeof node.type !== 'string') return;
    const fnName = fnNameFor(node);
    if (fnName) {
      fnStack = fnStack.concat([{ name: fnName, node }]);
    }
    for (const key of Object.keys(node)) {
      if (['start', 'end', 'type', 'loc', 'range'].includes(key)) continue;
      const value = node[key];
      if (Array.isArray(value)) {
        for (const child of value) if (child && typeof child.type === 'string') walk(child, fnStack);
      } else if (value && typeof value.type === 'string') {
        walk(value, fnStack);
      }
    }
  }
  // Collect function declarations with new <Class> (entry candidates) and length
  // guard (caller candidates). Include FunctionDeclaration, FunctionExpression,
  // and ArrowFunctionExpression.
  const fns = [];
  (function collect(n) {
    if (!n || typeof n.type !== 'string') return;
    if (n.type === 'FunctionDeclaration' || n.type === 'FunctionExpression' || n.type === 'ArrowFunctionExpression') {
      fns.push(n);
    }
    for (const k of Object.keys(n)) {
      if (['start', 'end', 'type', 'loc', 'range'].includes(k)) continue;
      const v = n[k];
      if (Array.isArray(v)) v.forEach((c) => c && c.type && collect(c));
      else if (v && v.type) collect(v);
    }
  })(ast);

  for (const fn of fns) {
    let hasNew = false;
    let hasLengthGuard = false;
    (function scan(n) {
      if (!n || typeof n.type !== 'string') return;
      if (n.type === 'NewExpression' && n.callee.type === 'Identifier') hasNew = true;
      if (
        n.type === 'BinaryExpression' &&
        (n.operator === '===' || n.operator === '==') &&
        ((n.right.type === 'Literal' && n.right.value === 0) ||
          (n.left.type === 'Literal' && n.left.value === 0) ||
          n.right.type === 'Identifier' ||
          n.left.type === 'Identifier')
      ) {
        const member =
          n.left.type === 'MemberExpression' ? n.left :
          n.right.type === 'MemberExpression' ? n.right : null;
        if (member) {
          if (!member.computed && member.property.name === 'length') hasLengthGuard = true;
          if (member.computed) hasLengthGuard = true;
        }
      }
      for (const k of Object.keys(n)) {
        if (['start', 'end', 'type', 'loc', 'range'].includes(k)) continue;
        const v = n[k];
        if (Array.isArray(v)) v.forEach((c) => c && c.type && scan(c));
        else if (v && v.type) scan(v);
      }
    })(fn.body);

    // Build formal-parameter array for recordEntry/recordCaller. ArrowFunctionExpression
    // has no own `arguments`, so we pass [input, options] (Identifier params; use
    // undefined for non-Identifier positions) instead of `arguments`.
    // For AssignmentPattern (default params like qab=73), extract the parameter name.
    const params = fn.params || [];
    const paramArray = params.map((p) => {
      if (p.type === 'Identifier') return p.name;
      if (p.type === 'AssignmentPattern' && p.left.type === 'Identifier') return p.left.name;
      return 'undefined';
    }).join(',');
    // Extract parameter NAMES for named qab/key/dispatchKey preference.
    // Includes AssignmentPattern names (e.g. qab=73 -> 'qab').
    const paramNames = params.map((p) => {
      if (p.type === 'Identifier') return p.name;
      if (p.type === 'AssignmentPattern' && p.left.type === 'Identifier') return p.left.name;
      return null;
    });

    const fnName = fnNameFor(fn);
    const isExpressionBody = fn.body.type !== 'BlockStatement';

    // Collect all hooks for this function
    const entryHook = hasNew ? {
      name: fnName,
      site: fn.start,
      paramArray,
      paramNames,
    } : null;
    const callerHook = hasLengthGuard ? {
      name: fnName,
      site: fn.start,
      paramArray,
      paramNames,
    } : null;

    if (isExpressionBody) {
      // Expression body: combine entry and caller hooks into ONE replacement
      // to avoid overlapping replacements and duplicate expression evaluation.
      const originalExpr = source.slice(fn.body.start, fn.body.end);
      const recordCalls = [];
      if (entryHook) {
        recordCalls.push(`window.__vmProbe.recordEntry(${JSON.stringify(entryHook.name)},${entryHook.site},[${entryHook.paramArray}])`);
      }
      if (callerHook) {
        recordCalls.push(`window.__vmProbe.recordCaller(${JSON.stringify(callerHook.name)},${callerHook.site},[${callerHook.paramArray}],${JSON.stringify(callerHook.paramNames)})`);
      }
      if (recordCalls.length > 0) {
        hooks.push({
          start: fn.body.start,
          end: fn.body.end,
          text: `(${recordCalls.join(',')},${originalExpr})`,
        });
      }
    } else {
      // BlockStatement body: inject at body start
      if (entryHook) {
        hooks.push({
          offset: fn.body.start + 1,
          text: `try{window.__vmProbe.recordEntry(${JSON.stringify(entryHook.name)},${entryHook.site},[${entryHook.paramArray}]);}catch(e){}`,
        });
      }
      if (callerHook) {
        hooks.push({
          offset: fn.body.start + 1,
          text: `try{window.__vmProbe.recordCaller(${JSON.stringify(callerHook.name)},${callerHook.site},[${callerHook.paramArray}],${JSON.stringify(callerHook.paramNames)});}catch(e){}`,
        });
      }
    }
  }
  return hooks;
}

function buildEdits(source) {
  const ast = parseScript(source);

  // Collect all detached-sequence computed calls and wrap them with the probe,
  // tracking the full enclosing function path (from outer to inner) for caller lineage.
  const edits = [];
  (function walk(n, fnPath) {
    if (!n || typeof n.type !== 'string') return;
    let currentPath = fnPath;
    const fnNameForNode = fnNameFor(n);
    if (fnNameForNode) {
      currentPath = fnPath.concat([fnNameForNode]);
    }
    const match = matchDetachedTableCall(n);
    if (match) {
      edits.push(wrapDetachedCall(source, match, currentPath));
    }
    for (const key of Object.keys(n)) {
      if (['start', 'end', 'type', 'loc', 'range'].includes(key)) continue;
      const value = n[key];
      if (Array.isArray(value)) {
        for (const child of value) if (child && typeof child.type === 'string') walk(child, currentPath);
      } else if (value && typeof value.type === 'string') {
        walk(value, currentPath);
      }
    }
  })(ast, []);

  // Add entry/caller candidate hooks.
  const hooks = candidateHooks(source, ast);
  for (const h of hooks) {
    if (h.offset !== undefined) {
      edits.push({ start: h.offset, end: h.offset, text: h.text });
    } else {
      edits.push({ start: h.start, end: h.end, text: h.text });
    }
  }

  return edits;
}

function instrument(source) {
  const edits = buildEdits(source);

  // Apply all edits against the ORIGINAL AST offsets in a single coordinated
  // descending pass (zero-width insertions and range replacements together).
  const ranges = edits.map((e) => ({ start: e.start, end: e.end, text: e.text }));
  ranges.sort((a, b) => b.start - a.start || b.end - a.end);
  let out = source;
  for (const r of ranges) {
    out = out.slice(0, r.start) + r.text + out.slice(r.end);
  }

  return { code: PROBE_RECORDER + out, callCount: edits.length };
}

function main() {
  const args = process.argv.slice(2);
  if (args.length < 1) {
    process.stderr.write('usage: node probe-instrument.cjs <raw.js> -o <out.js>\n');
    process.exit(2);
  }
  const inPath = args[0];
  const outIdx = args.indexOf('-o');
  const outPath = outIdx >= 0 ? args[outIdx + 1] : inPath.replace(/\.js$/, '') + '.probe.js';
  const source = fs.readFileSync(inPath, 'utf8');
  const { code, callCount } = instrument(source);
  fs.mkdirSync(path.dirname(outPath), { recursive: true });
  fs.writeFileSync(outPath, code);
  process.stderr.write(`probe-instrumented ${callCount} hooks -> ${outPath}\n`);
}

if (require.main === module) main();
module.exports = { instrument, buildEdits, PROBE_RECORDER };
