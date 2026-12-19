// dynamic-pi-only.js — synthetic fixture mirroring the CURRENT live variant's
// PI-ONLY, DYNAMIC-TABLE decomposition. Used to prove (a) the handler table is
// discovered even when it is DYNAMICALLY CONSTRUCTED (a 1-element initial array
// `zI=[wF]`, not a 256-element static ArrayExpression), (b) only the pi-form
// dispatch exists (no literal-0-prefix pR form anywhere), and (c) the pi
// dispatcher is an ANONYMOUS FunctionExpression whose caller is its lexical
// parent. Committed (synthetic, no secret material).
//
// Structural requirements mirrored:
//   - handler table `zI` starts as a 1-element array `zI=[wF]` (dynamic),
//   - a string-constant table `wH` (251 entries) with CONSTANT-index detached
//     calls (so the handler table is NOT misselected as the string table),
//   - a builtin/global table `bv` (256 entries) with variable-index method calls
//     (so `candidateTables: 2` must resolve by form, not by size),
//   - an ANONYMOUS pi dispatcher (a FunctionExpression object method) with a
//     non-literal prefix and a variable index,
//   - a caller (lexical parent) with a length===0 guard,
//   - an entry that constructs the machine and references the caller indirectly.

var zI;
var wH;
var bv;

class Machine {
  constructor(a, b, c, d) { this.l = a; this.S = b; this.i = c; this.da = d; }
}

// wF is a placeholder first handler; zI is extended to 256 handlers at runtime.
function wF() {}

// DYNAMIC handler table: starts as a 1-element array (extended later).
zI = [wF];

// string-constant table (251 entries) with CONSTANT-index detached calls.
function s0() {}
wH = [
  s0, s0, s0, s0, s0, s0, s0, s0, s0, s0, s0, s0, s0, s0, s0, s0,
  s0, s0, s0, s0, s0, s0, s0, s0, s0, s0, s0, s0, s0, s0, s0, s0,
  s0, s0, s0, s0, s0, s0, s0, s0, s0, s0, s0, s0, s0, s0, s0, s0,
  s0, s0, s0, s0, s0, s0, s0, s0, s0, s0, s0, s0, s0, s0, s0, s0,
  s0, s0, s0, s0, s0, s0, s0, s0, s0, s0, s0, s0, s0, s0, s0, s0,
  s0, s0, s0, s0, s0, s0, s0, s0, s0, s0, s0, s0, s0, s0, s0, s0,
  s0, s0, s0, s0, s0, s0, s0, s0, s0, s0, s0, s0, s0, s0, s0, s0,
  s0, s0, s0, s0, s0, s0, s0, s0, s0, s0, s0, s0, s0, s0, s0, s0,
  s0, s0, s0, s0, s0, s0, s0, s0, s0, s0, s0, s0, s0, s0, s0, s0,
  s0, s0, s0, s0, s0, s0, s0, s0, s0, s0, s0, s0, s0, s0, s0, s0,
  s0, s0, s0, s0, s0, s0, s0, s0, s0, s0, s0, s0, s0, s0, s0, s0,
  s0, s0, s0, s0, s0, s0, s0, s0, s0, s0, s0, s0, s0, s0, s0, s0,
  s0, s0, s0, s0, s0, s0, s0, s0, s0, s0, s0, s0, s0, s0, s0, s0,
  s0, s0, s0, s0, s0, s0, s0, s0, s0, s0, s0, s0, s0, s0, s0, s0,
  s0, s0, s0, s0, s0, s0, s0, s0, s0, s0, s0, s0, s0, s0, s0, s0,
  s0, s0, s0, s0, s0, s0, s0, s0, s0, s0, s0, s0, s0
];

// builtin/global table (256 entries) with variable-index method calls — this is
// the OTHER candidate that must NOT be chosen as the handler table.
function b0() {}
bv = [
  b0, b0, b0, b0, b0, b0, b0, b0, b0, b0, b0, b0, b0, b0, b0, b0,
  b0, b0, b0, b0, b0, b0, b0, b0, b0, b0, b0, b0, b0, b0, b0, b0,
  b0, b0, b0, b0, b0, b0, b0, b0, b0, b0, b0, b0, b0, b0, b0, b0,
  b0, b0, b0, b0, b0, b0, b0, b0, b0, b0, b0, b0, b0, b0, b0, b0,
  b0, b0, b0, b0, b0, b0, b0, b0, b0, b0, b0, b0, b0, b0, b0, b0,
  b0, b0, b0, b0, b0, b0, b0, b0, b0, b0, b0, b0, b0, b0, b0, b0,
  b0, b0, b0, b0, b0, b0, b0, b0, b0, b0, b0, b0, b0, b0, b0, b0,
  b0, b0, b0, b0, b0, b0, b0, b0, b0, b0, b0, b0, b0, b0, b0, b0,
  b0, b0, b0, b0, b0, b0, b0, b0, b0, b0, b0, b0, b0, b0, b0, b0,
  b0, b0, b0, b0, b0, b0, b0, b0, b0, b0, b0, b0, b0, b0, b0, b0,
  b0, b0, b0, b0, b0, b0, b0, b0, b0, b0, b0, b0, b0, b0, b0, b0,
  b0, b0, b0, b0, b0, b0, b0, b0, b0, b0, b0, b0, b0, b0, b0, b0,
  b0, b0, b0, b0, b0, b0, b0, b0, b0, b0, b0, b0, b0, b0, b0, b0,
  b0, b0, b0, b0, b0, b0, b0, b0, b0, b0, b0, b0, b0, b0, b0, b0,
  b0, b0, b0, b0, b0, b0, b0, b0, b0, b0, b0, b0, b0, b0, b0, b0,
  b0, b0, b0, b0, b0, b0, b0, b0, b0, b0, b0, b0, b0, b0, b0, b0
];

// string-table usage: constant-index detached calls (NOT the handler dispatch).
function useStringTable() {
  return (0, wH[3])(1) + (0, wH[7])(2);
}

// builtin-table usage: variable-index method calls (NOT the handler dispatch).
function useBuiltin(m) {
  return (0, bv[m])(m);
}

// The caller (gbb): a state machine that contains the anonymous pi dispatcher
// and selects it with a length===0 guard. The pi dispatcher is an ANONYMOUS
// FunctionExpression assigned as an object method (no bare `pi(...)` call).
function runVM(pc, machine, prog, q, r) {
  var table = machine.da;
  var keyReg = machine.i;
  var dispatcher = {
    // ANONYMOUS pi dispatcher (a FunctionExpression object method).
    go: function (m, k, p) {
      var regs = [0, 0];
      for (; p.length === 0;) {
        regs[0] = k.m ^ k.v;
        if (regs[0] < 0 || regs[0] >= table.length) throw Error();
        // pi-form: non-literal prefix (a local = 0) + variable index.
        (regs[1], zI[regs[0]])(m);
      }
      return true;
    }
  };
  for (;;) {
    if (prog.length === 0) {
      if (dispatcher.go(machine, keyReg, prog)) return 1;
    } else {
      // no pR form in this variant — the pi dispatcher handles everything.
      if (dispatcher.go(machine, keyReg, prog)) return 2;
    }
  }
}

// wrapper: entry references this, NOT runVM directly (indirect-entry).
function boot(machine, prog) {
  return runVM(1, machine, prog, 0, []);
}

// entry: constructs the machine and references `boot` (the wrapper).
function startVM(programString, glob, opts, cb1, cb2) {
  var machine = new Machine(glob, opts, {}, programString);
  try {
    return boot(machine, 0);
  } finally {
    machine.l = null;
  }
}

startVM("AA==", this, {}, wF, wF);
