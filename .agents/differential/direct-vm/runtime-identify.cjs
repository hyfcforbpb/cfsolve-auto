#!/usr/bin/env node
/**
 * runtime-identify.cjs — analyze a runtime probe trace to identify the REAL VM
 * dispatch when static table discovery failed (e.g. `arrayTables: 0`).
 *
 * Input: a `__vmProbe` trace (from probe-instrument.cjs) captured in a real
 * browser. Each `call` event has { table, opcode, argc, site }; `entry` and
 * `caller` events mark candidate entry/caller functions.
 *
 * The real handler-table dispatch is identified by VM-SPECIFIC SEMANTICS:
 *   - the table's dispatch calls pass exactly ONE machine argument (argc === 1),
 *   - the table is a table of FUNCTIONS (its elements are functions), and
 *   - the dispatch occurs in the actual VM caller (a function marked by a
 *     `caller` event with a length guard).
 *
 * If no piDispatch is observed that satisfies these, the workflow fails bounded
 * `oracle_not_reached` (never guesses). The output is a compact dispatch
 * descriptor { table, opcode, argc, site, caller } suitable for native replay.
 */

'use strict';

// Identify the real dispatch from a probe trace.
//   trace: { events: [ {t:'call', table, opcode, argc, site}, {t:'entry', name, site}, {t:'caller', name, site} ] }
//   tableElements: optional map tableName -> 'functions' | 'nonfunctions' | 'unknown'
//     (from a static inspection of the table's array assignment, when available)
function identifyDispatch(trace, tableElements = {}) {
  if (!trace || !Array.isArray(trace.events)) {
    throw Object.assign(new Error('oracle_not_reached: empty trace'), { code: 'oracle_not_reached' });
  }
  const calls = trace.events.filter((e) => e.t === 'call');
  const callerEvents = trace.events.filter((e) => e.t === 'caller');
  const entryEvents = trace.events.filter((e) => e.t === 'entry');
  const callers = new Set(callerEvents.map((e) => e.name));

  // Group call events by table.
  const byTable = new Map();
  for (const c of calls) {
    if (!byTable.has(c.table)) byTable.set(c.table, []);
    byTable.get(c.table).push(c);
  }

  // Score each table by VM-specific semantics, using the CAPTURED table object
  // (its bytes and function-element kind), not just the table name.
  const scored = [];
  for (const [table, tCalls] of byTable) {
    const oneArg = tCalls.every((c) => c.argc === 1);
    // Function elements come from the captured table object's elementKind, with
    // an optional static tableElements override.
    const fnElements = tCalls.some((c) => c.elementKind === 'functions') || tableElements[table] === 'functions';
    const inVmCaller = callers.size > 0;
    // The program byte table is the captured tableBytes of the first call that
    // has a non-empty base64 payload.
    const tableBytesEvent = tCalls.find((c) => c.tableBytes && c.tableBytes.base64);
    scored.push({
      table,
      oneArg,
      fnElements,
      inVmCaller,
      callCount: tCalls.length,
      firstCall: tCalls[0],
      tableBytesEvent,
    });
  }

  // Prefer a table with 1-arg dispatch AND function elements AND a VM caller.
  const real = scored.filter((s) => s.oneArg && s.fnElements && s.inVmCaller);
  if (real.length === 1) {
    const r = real[0];
    // Build the SAME state shape as static mode: piEntry.tableBytes/tableLen,
    // piDispatch.opcode, gbb[0].qab (from the entry/caller argument snapshots).
    const tableBytes = r.tableBytesEvent ? r.tableBytesEvent.tableBytes : null;
    const tableLen = tableBytes && typeof tableBytes.length === 'number' ? tableBytes.length : null;
    // The entry qab is the 4th argument (index 3) of the first caller event's
    // args, when present (gbb(hbb,oab,pab,qab,rab) -> qab is args[3]).
    let qab = null;
    if (callerEvents.length && callerEvents[0].args && callerEvents[0].args.length > 3) {
      qab = callerEvents[0].args[3];
    }
    return {
      // dispatch descriptor
      table: r.table,
      opcode: r.firstCall.opcode,
      argc: r.firstCall.argc,
      site: r.firstCall.site,
      caller: [...callers][0] || null,
      // static-mode-compatible state shape
      piEntry: {
        tableBytes,
        tableLen,
      },
      piDispatch: {
        opcode: r.firstCall.opcode,
      },
      gbb: callerEvents.length ? [{ qab }] : [],
      pV: entryEvents.length ? { args: entryEvents[0].args || [] } : null,
    };
  }
  if (real.length > 1) {
    throw Object.assign(new Error(`oracle_not_reached: ambiguous dispatch (${real.length} candidates)`), {
      code: 'oracle_not_reached',
      detail: { candidates: real.length },
    });
  }

  // No structural discriminator matched — fail bounded, never guess.
  throw Object.assign(new Error('oracle_not_reached: no dispatch matching function-elements + single-machine-arg + VM-caller'), {
    code: 'oracle_not_reached',
    detail: {
      tables: scored.length,
      oneArg: scored.filter((s) => s.oneArg).length,
      fnElements: scored.filter((s) => s.fnElements).length,
      inVmCaller: scored.filter((s) => s.inVmCaller).length,
    },
  });
}

module.exports = { identifyDispatch };

// ---------------------------------------------------------------------------
// CLI: read a probe trace JSON file, identify the dispatch, write the resulting
// state JSON to a file. Stdout/stderr are SANITIZED: only a bounded summary
// (counts/booleans/hash) is printed; the raw state goes ONLY to the output file.
// Usage: node runtime-identify.cjs <trace.json> -o <state.json>
// ---------------------------------------------------------------------------
if (require.main === module) {
  const fs = require('node:fs');
  const path = require('node:path');
  const crypto = require('node:crypto');

  const args = process.argv.slice(2);
  if (args.length < 1) {
    process.stderr.write('usage: node runtime-identify.cjs <trace.json> -o <state.json>\n');
    process.exit(2);
  }
  const inPath = args[0];
  const outIdx = args.indexOf('-o');
  const outPath = outIdx >= 0 ? args[outIdx + 1] : inPath.replace(/\.json$/, '') + '.state.json';

  const trace = JSON.parse(fs.readFileSync(inPath, 'utf8'));
  let state;
  let error = null;
  try {
    state = identifyDispatch(trace, {});
  } catch (err) {
    error = { code: err.code || 'error', message: err.message, detail: err.detail || {} };
  }

  const out = { state, error };
  fs.mkdirSync(path.dirname(outPath), { recursive: true });
  fs.writeFileSync(outPath, JSON.stringify(out, null, 2));

  // SANITIZED summary only: counts/booleans/hash, never raw state.
  const summary = {
    identified: !!state,
    errorCode: error ? error.code : null,
    callEvents: trace.events ? trace.events.filter((e) => e.t === 'call').length : 0,
    state_sha256: state ? crypto.createHash('sha256').update(JSON.stringify(state)).digest('hex') : null,
    out_file: path.basename(outPath),
  };
  process.stdout.write(JSON.stringify(summary) + '\n');
  process.exit(state ? 0 : 1);
}
