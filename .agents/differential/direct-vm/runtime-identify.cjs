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
  // (its bytes and function-element kind), not just the table name. The caller
  // must be the ACTUAL call's lexical caller (from recordCall's caller field),
  // and that caller must be a VM caller (a function with a length guard), not
  // just any caller that happens to exist.
  const scored = [];
  for (const [table, tCalls] of byTable) {
    // VM dispatch passes a small, consistent number of machine arguments.
    // Different variants may use argc=1 or argc=2. We check the DOMINANT argc
    // (>=80% of calls) rather than requiring ALL calls to match, because the
    // same table may also be called from non-VM contexts with different argcs.
    const argcCounts = {};
    for (const c of tCalls) argcCounts[c.argc] = (argcCounts[c.argc] || 0) + 1;
    const dominantArgc = Object.entries(argcCounts).sort((a, b) => b[1] - a[1])[0];
    const oneArg = dominantArgc && (Number(dominantArgc[0]) === 1 || Number(dominantArgc[0]) === 2)
      && dominantArgc[1] / tCalls.length >= 0.8;
    // Function elements come from the captured table object's elementKind, with
    // an optional static tableElements override.
    const fnElements = tCalls.some((c) => c.elementKind === 'functions') || tableElements[table] === 'functions';
    // The actual call's caller must be a VM caller (a function with a length
    // guard). A table qualifies as a VM-caller candidate if it is dispatched by
    // a VM caller AT LEAST ONCE with the DOMINANT argc. If dominant-argc calls
    // occur only outside the VM caller, the table is NOT a valid candidate —
    // a minority-argc VM-caller call must not substitute for the real dispatch.
    // When no dominant argc is known (e.g. hand-authored trace), fall back to
    // accepting any VM-caller call.
    const dominantArgcNum = dominantArgc ? Number(dominantArgc[0]) : null;
    // Check if any path element matches a VM caller (for nested dispatcher lineage)
    const hasVmCaller = (c) => {
      if (c.callerPath && Array.isArray(c.callerPath)) {
        return c.callerPath.some((name) => callers.has(name));
      }
      return c.caller && callers.has(c.caller);
    };
    const inVmCaller = dominantArgcNum !== null
      ? tCalls.some((c) => hasVmCaller(c) && c.argc === dominantArgcNum)
      : tCalls.some((c) => hasVmCaller(c));
    // The MAXIMUM observed table length across ALL dispatch calls on this table.
    // A dynamic handler table may be observed at length 1 early and grow (e.g.
    // 1 -> 256) as handlers are registered; using the max accepts such growing
    // tables instead of rejecting them on a single small early observation.
    // null when no call captured a numeric table length.
    let maxTableLen = null;
    for (const c of tCalls) {
      const tb = c.tableBytes;
      if (tb && typeof tb.length === 'number') {
        if (maxTableLen === null || tb.length > maxTableLen) maxTableLen = tb.length;
      }
    }
    scored.push({
      table,
      oneArg,
      fnElements,
      inVmCaller,
      callCount: tCalls.length,
      firstCall: tCalls[0],
      allCalls: tCalls,
      maxTableLen,
      dominantArgc: dominantArgc ? Number(dominantArgc[0]) : null,
    });
  }

  // Prefer a table with consistent small-argc dispatch AND function elements AND a VM caller.
  const real = scored.filter((s) => s.oneArg && s.fnElements && s.inVmCaller);

  // Tiebreak ambiguity: a real VM handler table dispatches MANY unique opcodes;
  // decoy tables (small utility arrays) dispatch only 1-2. When multiple
  // candidates match, prefer the one with strictly the most unique opcodes.
  if (real.length > 1) {
    const withOpcodes = real.map((s) => ({
      ...s,
      uniqueOpcodes: new Set(s.allCalls.map((c) => c.opcode)).size,
    }));
    withOpcodes.sort((a, b) => b.uniqueOpcodes - a.uniqueOpcodes);
    if (withOpcodes[0].uniqueOpcodes > withOpcodes[1].uniqueOpcodes) {
      // Clear winner by opcode diversity — narrow to just the winner.
      real.length = 0;
      real.push(withOpcodes[0]);
    }
  }

  // A LONE candidate is accepted only when it is a CREDIBLE VM handler table.
  // Function elements + a single machine argument + a VM caller are insufficient
  // on their own when the dispatched table is POSITIVELY known to hold at most
  // one element AT ITS LARGEST observation: a one-element function array is
  // indistinguishable from an ordinary callback-through-array, so it does not
  // establish that the caller is really a VM caller. We use the MAXIMUM observed
  // table length across all calls so a dynamic table that grows (1 -> 256) is
  // accepted. When the table length is unknown (e.g. a hand-authored trace with
  // no captured tableBytes) we do not reject on this basis. Ambiguity (2+
  // candidates) is handled separately below and is raised regardless of table
  // sizes.
  const loneTooSmall = real.length === 1 && real[0].maxTableLen !== null && real[0].maxTableLen <= 1;
  if (real.length === 1 && !loneTooSmall) {
    const r = real[0];

    // Helper: check if a byte table is valid (non-empty, non-all-zero, not handler table).
    function isValidProgramBytes(bytes, handlerB64) {
      if (!bytes || typeof bytes.length !== 'number' || bytes.length === 0) return false;
      if (handlerB64 && bytes.base64 === handlerB64) return false;
      // Reject native code strings
      if (bytes.type === 'string' && bytes.sample && bytes.sample.includes('[native code]')) return false;
      if (bytes.base64) {
        try {
          const binary = atob(bytes.base64);
          for (let i = 0; i < binary.length; i++) {
            if (binary.charCodeAt(i) !== 0) return true;
          }
          return false;
        } catch (e) {
          return true;
        }
      }
      return true;
    }

    // Helper: pick program bytes from args, preferring Uint8Array/Array over strings
    function pickProgramFromArgs(args, handlerB64) {
      if (!args) return null;
      const typed = [];
      const strings = [];
      for (const a of args) {
        if (!a || typeof a !== 'object' || !a.base64 || typeof a.length !== 'number' || a.length === 0) continue;
        if (handlerB64 && a.base64 === handlerB64) continue;
        if (!isValidProgramBytes(a, handlerB64)) continue;
        if (a.type === '[object Uint8Array]' || a.type === 'Uint8Array' || a.type === 'Array') {
          typed.push(a);
        } else if (a.type === 'string') {
          strings.push(a);
        }
      }
      if (typed.length) return typed[typed.length - 1];
      if (strings.length) return strings[strings.length - 1];
      return null;
    }

    // Helper: extract qab from caller args, with 0..255 range validation.
    // Prefer named qab/key/dispatchKey params when available, otherwise shape fallback
    // args[3] (4+ args) or args[1] (3 args) ONLY if in range.
    // If a named qab/key/dispatchKey parameter exists but its value is invalid
    // (>255 or nonnumeric), fail closed with qab=null; do NOT fall back to other args.
    function extractQab(callerEvent) {
      if (!callerEvent || !callerEvent.args) return null;
      const args = callerEvent.args;
      // Named-param preference: if the caller event has a paramNames array, look for
      // qab/key/dispatchKey by name and use that arg's value when in range.
      const paramNames = callerEvent.paramNames || callerEvent.params || null;
      if (paramNames && Array.isArray(paramNames)) {
        for (let i = 0; i < paramNames.length && i < args.length; i++) {
          const name = paramNames[i];
          if (name === 'qab' || name === 'key' || name === 'dispatchKey' || name === 'keyReg') {
            const v = args[i];
            // Named param exists: fail closed if invalid, do NOT fall back.
            if (typeof v === 'number' && v >= 0 && v <= 255) return v;
            return null; // Invalid named qab: fail closed
          }
        }
      }
      // Shape fallback: args[3] for 4+ arg callers, args[1] for 3-arg callers.
      if (args.length > 3 && typeof args[3] === 'number' && args[3] >= 0 && args[3] <= 255) {
        return args[3];
      } else if (args.length === 3 && typeof args[1] === 'number' && args[1] >= 0 && args[1] <= 255) {
        return args[1];
      }
      return null;
    }

    // Helper: find the nearest caller event for a dispatch call, matching any path element
    // Prioritize callers with valid program bytes and qab over inner nested callers
    function findBoundCaller(call) {
      const dispatchIdx = trace.events.indexOf(call);
      // Build the set of caller names to match (from callerPath or caller)
      const callerNames = call.callerPath && Array.isArray(call.callerPath)
        ? call.callerPath
        : (call.caller ? [call.caller] : []);

      // Collect all matching caller events (nearest first)
      const matchingCallers = [];
      for (let i = dispatchIdx - 1; i >= 0; i--) {
        const ev = trace.events[i];
        if (ev.t === 'caller' && callerNames.includes(ev.name)) {
          matchingCallers.push(ev);
        }
      }

      // If no matching callers found, fallback to first caller event matching any path element
      if (matchingCallers.length === 0) {
        for (const name of callerNames) {
          const found = callerEvents.find((e) => e.name === name);
          if (found) matchingCallers.push(found);
        }
      }

      // Prioritize callers with valid program bytes and qab
      const handlerB64 = call.tableBytes && call.tableBytes.base64;
      for (const caller of matchingCallers) {
        const qab = extractQab(caller);
        const programBytes = pickProgramFromArgs(caller.args, handlerB64);
        if (qab !== null && programBytes) {
          return caller;
        }
      }

      // Fallback: return the nearest matching caller
      return matchingCallers[0] || callerEvents[0] || null;
    }

    // Score each dominant-argc VM-caller call by its nearest caller evidence
    const candidateCalls = r.allCalls.filter((c) => {
      if (c.argc !== r.dominantArgc) return false;
      // Check if any path element matches a VM caller
      if (c.callerPath && Array.isArray(c.callerPath)) {
        return c.callerPath.some((name) => callers.has(name));
      }
      return c.caller && callers.has(c.caller);
    });
    let dispatchCall = null;
    let boundCaller = null;
    let tableBytes = null;
    let qab = null;

    for (const call of candidateCalls) {
      const caller = findBoundCaller(call);
      const handlerB64 = call.tableBytes && call.tableBytes.base64;

      // Try to find valid program bytes
      let candidateBytes = null;
      if (call.machine) {
        if (call.machine.da && isValidProgramBytes(call.machine.da, handlerB64)) {
          candidateBytes = call.machine.da;
        } else {
          const machineKeys = Object.keys(call.machine);
          for (let i = 0; i < Math.min(machineKeys.length, 60); i++) {
            const key = machineKeys[i];
            if (key === 'da') continue;
            const candidate = call.machine[key];
            if (isValidProgramBytes(candidate, handlerB64)) {
              candidateBytes = candidate;
              break;
            }
          }
        }
      }
      if (!candidateBytes && caller) {
        candidateBytes = pickProgramFromArgs(caller.args, handlerB64);
      }
      if (!candidateBytes && caller) {
        for (const ev of callerEvents) {
          if (ev.name !== caller.name) continue;
          candidateBytes = pickProgramFromArgs(ev.args, handlerB64);
          if (candidateBytes) break;
        }
      }

      const candidateQab = extractQab(caller);
      const candidateTableLen = candidateBytes && typeof candidateBytes.length === 'number' ? candidateBytes.length : null;
      const hasValidProgramBytes = candidateBytes && candidateTableLen > 0 && candidateBytes.base64 && candidateBytes.base64.length > 0;
      const hasValidQab = candidateQab !== null && typeof candidateQab === 'number';

      // Select the first VALID dispatch call
      if (hasValidProgramBytes && hasValidQab) {
        dispatchCall = call;
        boundCaller = caller;
        tableBytes = candidateBytes;
        qab = candidateQab;
        break;
      }
    }

    // If no valid dispatch call found, fail bounded
    if (!dispatchCall) {
      throw Object.assign(new Error('oracle_not_reached: no valid dispatch call with program bytes and qab'), {
        code: 'oracle_not_reached',
        detail: {
          table: r.table,
          candidateCalls: candidateCalls.length,
        },
      });
    }

    const tableLen = tableBytes && typeof tableBytes.length === 'number' ? tableBytes.length : null;

    return {
      // dispatch descriptor
      table: r.table,
      opcode: dispatchCall.opcode,
      argc: dispatchCall.argc,
      site: dispatchCall.site,
      caller: dispatchCall.caller || (boundCaller && boundCaller.name) || null,
      // static-mode-compatible state shape
      piEntry: {
        tableBytes,
        tableLen,
      },
      piDispatch: {
        opcode: dispatchCall.opcode,
      },
      gbb: boundCaller ? [{ qab }] : [],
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
