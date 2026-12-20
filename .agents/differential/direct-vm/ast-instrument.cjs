#!/usr/bin/env node
/**
 * ast-instrument.cjs — AST/span-based instrumentation of the BuyTea VM for
 * opcode43 state capture, independent of obfuscated identifier names.
 *
 * Replaces state-instrument.cjs (exact string anchors) with structural discovery
 * (discover.cjs) + span edits. Works on runner variants that rename functions,
 * registers, the handler table, and the machine class.
 *
 * For each discovered structure we inject a hook using the *actual* identifier
 * names found in the source:
 *   - entry (pV):        recordPV(arguments)            at function-body start
 *   - caller (gbb):      recordGBB(<params...>)         at function-body start
 *   - dispatch pi:       recordPiEntry(<params...>)     at function-body start
 *   - dispatch pi call:  wrap the register index -> recordPiDispatch(op, keyReg)
 *   - dispatch pR:       recordPrEntry(<params...>)     at function-body start
 *   - dispatch pR call:  wrap the register index -> recordPrDispatch(op, keyReg)
 *
 * The key-register argument for the dispatch hooks is the dispatch function's
 * second parameter (f6 in the fixed artifact), discovered from its params.
 *
 * Output = RECORDER + edited source. If any required structure is missing,
 * discovery throws UnsupportedAnchor (bounded, no source leak) before any edit.
 *
 * Usage: node ast-instrument.cjs <raw.js> -o <out.js>
 */

'use strict';

const fs = require('node:fs');
const path = require('node:path');
const { discover, UnsupportedAnchor } = require('./discover.cjs');

// The recorder + serializer (same runtime as state-instrument.cjs). It defines
// window.__vmState with recordPV/recordGBB/recordPiEntry/recordPiDispatch/
// recordPrEntry/recordPrDispatch and the snap/toBytes/machineSummary helpers.
const RECORDER = require('./recorder.cjs');

// Return the offset just past the opening `{` of a function's body.
function bodyOpenOffset(fnNode) {
  const body = fnNode.body;
  if (!body || body.type !== 'BlockStatement') {
    throw new UnsupportedAnchor('function_body', { hasBlock: !!body });
  }
  // body.start points at `{`; inject right after it.
  return body.start + 1;
}

// Build the param-name list for a function (identifiers only; defaults to []).
function paramNames(fnNode) {
  return (fnNode.params || []).map((p) => (p.type === 'Identifier' ? p.name : null));
}

function instrument(source) {
  // STATIC-FIRST: try the structural discovery on the ORIGINAL code. When it
  // fails (e.g. `arrayTables: 0`, or a handler table built with `new Array()` /
  // `.push()` and thus no ArrayExpression), fall back to the RUNTIME probe
  // instrumenter, which wraps every detached computed call so the real dispatch
  // can be identified at runtime by function elements + single machine arg +
  // actual VM caller.

  // --- sendAnchor: wrap xhr.send(payload) to capture payload field shapes ---
  // This runs in BOTH static and runtime-fallback paths. We look for
  // CallExpression nodes where the callee is a MemberExpression with property
  // name 'send'. The first argument is the payload object.
  const acorn = require('acorn');
  const ast = acorn.parse(source, { ecmaVersion: 2020, sourceType: 'script' });
  const sendCalls = [];
  function walk(node) {
    if (!node || typeof node !== 'object') return;
    if (node.type === 'CallExpression' &&
        node.callee.type === 'MemberExpression' &&
        node.callee.property.type === 'Identifier' &&
        node.callee.property.name === 'send' &&
        node.arguments.length >= 1) {
      sendCalls.push(node);
    }
    for (const key of Object.keys(node)) {
      if (key === 'type' || key === 'start' || key === 'end') continue;
      const child = node[key];
      if (Array.isArray(child)) {
        for (const c of child) walk(c);
      } else {
        walk(child);
      }
    }
  }
  walk(ast);
  // Wrap the first send call's argument to record the payload shape.
  const sendAnchorEdits = [];
  if (sendCalls.length > 0) {
    const sendCall = sendCalls[0];
    const arg = sendCall.arguments[0];
    const argText = source.slice(arg.start, arg.end);
    // Use an IIFE to evaluate the argument exactly once, record its shape,
    // and pass the original value through to xhr.send().
    // The argument text is wrapped in parentheses so that sequence expressions
    // like `(count++, payload)` are treated as a single argument, not two.
    sendAnchorEdits.push({
      start: arg.start,
      end: arg.end,
      text: `(function(p){window.__vmState.recordSendAnchor(p);return p;})((${argText}))`,
    });
  }

  let discovered;
  try {
    discovered = discover(source);
  } catch (err) {
    if (err && err.code === 'unsupported_anchor' && err.structure === 'handler_table_dispatch') {
      // RUNTIME FALLBACK: instrument all detached computed calls + entry/caller
      // candidates and identify the dispatch at runtime (see probe-instrument.cjs
      // and runtime-identify.cjs). This is the only path for arrayTables:0.
      const { instrument: probeInstrument } = require('./probe-instrument.cjs');
      // Apply sendAnchor edits to the source BEFORE probe instrumentation,
      // so the offsets are correct.
      let editedSource = source;
      for (const e of sendAnchorEdits) {
        editedSource = editedSource.slice(0, e.start) + e.text + editedSource.slice(e.end);
      }
      const { code, callCount } = probeInstrument(editedSource);
      return { code: RECORDER + code, report: { runtimeFallback: true, callCount } };
    }
    throw err;
  }
  const { dispatch, caller, entry } = discovered;

  // ALWAYS run probe.instrument on ORIGINAL code first, then apply static
  // instrument edits on the probe output. The probe hook sequence ends in the
  // index identifier, so static discovery should not wrap it again. This
  // preserves detached receiver/index and avoids double recordCall recursion/
  // timeout.
  const { instrument: probeInstrument } = require('./probe-instrument.cjs');
  const { code: probeCode } = probeInstrument(source);

  const edits = [];
  const push = (offset, text) => edits.push({ offset, text });

  // --- entry (pV): recordPV(arguments) ---
  push(bodyOpenOffset(entry.node), `try{window.__vmState.recordPV(arguments);}catch(e){}`);

  // --- caller (gbb): recordGBB(<params>) ---
  const callerParams = paramNames(caller.node);
  // pR is OPTIONAL (pi-only variants have no pR dispatcher). When pR is absent we
  // inject only the caller + pi hooks and skip all pR hooks.
  const hasPR = !!dispatch.pR;
  const pRParams = hasPR ? paramNames(dispatch.pR.node) : [];
  const pRKeyReg = hasPR ? pRParams[1] : null; // f6 in the fixed artifact (K_: Y7 in the live one)

  // INLINE-pR: when the caller and the pR dispatcher are the SAME function (a
  // unified state machine), we must not emit two body-start injections at the
  // same offset. Instead emit one combined hook that records both the caller
  // args (recordGBB) and the pR entry (recordPrEntry). When they are separate
  // functions (the fixed artifact), emit the two hooks independently. (inlinePR
  // is always false for pi-only variants, which have no pR dispatcher.)
  const inlinePR = hasPR && caller.node === dispatch.pR.node;

  if (inlinePR) {
    push(
      bodyOpenOffset(caller.node),
      `try{window.__vmState.recordGBB(${callerParams.join(',')});}catch(e){}` +
        `try{window.__vmState.recordPrEntry(${pRParams.join(',')});}catch(e){}`,
    );
  } else {
    push(
      bodyOpenOffset(caller.node),
      `try{window.__vmState.recordGBB(${callerParams.join(',')});}catch(e){}`,
    );
    if (hasPR) {
      // --- dispatch pR: recordPrEntry(<params>) at body start ---
      push(
        bodyOpenOffset(dispatch.pR.node),
        `try{window.__vmState.recordPrEntry(${pRParams.join(',')});}catch(e){}`,
      );
    }
  }

  // --- dispatch pi: recordPiEntry(<params>) at body start ---
  const piParams = paramNames(dispatch.pi.node);
  const piKeyReg = piParams[1]; // f6 in the fixed artifact
  push(
    bodyOpenOffset(dispatch.pi.node),
    `try{window.__vmState.recordPiEntry(${piParams.join(',')});}catch(e){}`,
  );

  // --- dispatch pi call: wrap the register index to record the opcode ---
  // Original: (f7, IY[f5[0]])(fP). We replace the index expression `f5[0]`
  // with `(window.__vmState.recordPiDispatch(f5[0], <machineArg>), f5[0])`.
  // The second value is the dispatch call's machine argument (arguments[0] of
  // the call), which is ALWAYS the VM machine and is decomposition-independent
  // (a separate pi function's fP, or the unified state machine's machine). The
  // decode-cursor keyReg, when it is a clean parameter, is captured separately
  // by the entry hooks (which record the full parameter list).
  const piIndex = dispatch.piIndexNode;
  const piIndexText = source.slice(piIndex.start, piIndex.end);
  const piMachineText = dispatch.piMachineArg
    ? source.slice(dispatch.piMachineArg.start, dispatch.piMachineArg.end)
    : piKeyReg;
  edits.push({
    start: piIndex.start,
    end: piIndex.end,
    text: `(window.__vmState.recordPiDispatch(${piIndexText},${piMachineText}),${piIndexText})`,
  });

  // --- dispatch pR call: wrap the register index (only when pR exists) ---
  if (hasPR) {
    const pRIndex = dispatch.pRIndexNode;
    const pRIndexText = source.slice(pRIndex.start, pRIndex.end);
    const pRMachineText = dispatch.pRMachineArg
      ? source.slice(dispatch.pRMachineArg.start, dispatch.pRMachineArg.end)
      : pRKeyReg;
    edits.push({
      start: pRIndex.start,
      end: pRIndex.end,
      text: `(window.__vmState.recordPrDispatch(${pRIndexText},${pRMachineText}),${pRIndexText})`,
    });
  }

  // Add sendAnchor edits to the static path.
  edits.push(...sendAnchorEdits);

  // Merge static edits with probe edits on ORIGINAL source. For same zero-width
  // body-start offset, concatenate hook statements directly. For same replacement
  // range (index), join the two wrapper texts with `,` so both recorders execute
  // in a sequence. For other ranges apply descending offset order once.
  const { buildEdits } = require('./probe-instrument.cjs');
  const probeEdits = buildEdits(source);

  // Normalize static edits to ranges
  const staticRanges = edits.map((e) =>
    e.offset !== undefined
      ? { start: e.offset, end: e.offset, text: e.text }
      : { start: e.start, end: e.end, text: e.text },
  );

  // Merge ranges: combine same ranges, apply descending offset order
  const mergedRanges = [];
  const usedProbe = new Set();

  for (const sr of staticRanges) {
    let merged = false;
    for (let i = 0; i < probeEdits.length; i++) {
      const pr = probeEdits[i];
      if (usedProbe.has(i)) continue;

      // Same zero-width body-start offset: concatenate hook statements
      if (sr.start === sr.end && pr.start === pr.end && sr.start === pr.start) {
        mergedRanges.push({ start: sr.start, end: sr.end, text: sr.text + pr.text });
        usedProbe.add(i);
        merged = true;
        break;
      }
      // Same replacement range: join wrapper texts with `,`
      if (sr.start === pr.start && sr.end === pr.end && sr.start !== sr.end) {
        mergedRanges.push({ start: sr.start, end: sr.end, text: `(${sr.text},${pr.text})` });
        usedProbe.add(i);
        merged = true;
        break;
      }
    }
    if (!merged) {
      mergedRanges.push(sr);
    }
  }

  // Add remaining probe edits
  for (let i = 0; i < probeEdits.length; i++) {
    if (!usedProbe.has(i)) {
      mergedRanges.push(probeEdits[i]);
    }
  }

  // Apply descending offset order once
  mergedRanges.sort((a, b) => b.start - a.start || b.end - a.end);

  let out = source;
  for (const r of mergedRanges) {
    out = out.slice(0, r.start) + r.text + out.slice(r.end);
  }

  const report = {
    table: dispatch.table.name,
    pR: hasPR ? dispatch.pR.name : null,
    pi: dispatch.pi.name,
    caller: caller.name,
    inlinePR,
    entry: entry.name,
    machineClass: entry.machineClass,
    piKeyReg,
    pRKeyReg,
  };

  return { code: RECORDER + require('./probe-instrument.cjs').PROBE_RECORDER + out, report };
}

function main() {
  const args = process.argv.slice(2);
  if (args.length < 1) {
    process.stderr.write('usage: node ast-instrument.cjs <raw.js> -o <out.js>\n');
    process.exit(2);
  }
  const inPath = args[0];
  const outIdx = args.indexOf('-o');
  const outPath = outIdx >= 0 ? args[outIdx + 1] : inPath.replace(/\.js$/, '') + '.aststate.js';
  const source = fs.readFileSync(inPath, 'utf8');
  try {
    const { code, report } = instrument(source);
    fs.mkdirSync(path.dirname(outPath), { recursive: true });
    fs.writeFileSync(outPath, code);
    process.stderr.write(
      `ast-instrumented -> ${outPath}\n` + JSON.stringify(report, null, 2) + '\n',
    );
  } catch (err) {
    if (err && err.code === 'unsupported_anchor') {
      // Bounded, non-source diagnostic.
      process.stderr.write(
        `unsupported_anchor: ${err.structure} ${JSON.stringify(err.detail)}\n`,
      );
      process.exit(3);
    }
    throw err;
  }
}

if (require.main === module) main();
module.exports = { instrument };
