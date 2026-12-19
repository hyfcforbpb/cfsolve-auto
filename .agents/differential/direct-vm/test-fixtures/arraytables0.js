// arraytables0.js — synthetic fixture with NO static ArrayExpression handler
// table. The handler table is built via `new Array()` + `.push()` + element
// writes, so static table discovery (findArrayTables / findAllArrayTableNames)
// finds ZERO array tables. This forces the RUNTIME fallback: instrument all
// detached computed calls and identify the real dispatch at runtime by function
// elements + single machine arg + actual VM caller.
//
// Structural requirements mirrored:
//   - handler table `zI` built with `new Array()` + `.push()` (no ArrayExpression),
//   - a string-constant table `wH` built with an ArrayExpression (so the runtime
//     fallback must not misselect it),
//   - an ANONYMOUS pi dispatcher with a non-literal prefix and a variable index,
//   - a caller with a length===0 guard,
//   - an entry that constructs the machine and references the caller indirectly.

var zI;
var wH;

class Machine {
  constructor(a, b, c, d) { this.l = a; this.S = b; this.i = c; this.da = d; }
}

function wF() {}

// DYNAMIC handler table: built with new Array() + push (NO ArrayExpression).
zI = new Array();
zI.push(wF);
zI.push(wF);
zI.push(function (GR) { return GR; });

// string-constant table (ArrayExpression) with CONSTANT-index detached calls.
function s0() {}
wH = [s0, s0, s0, s0, s0, s0, s0, s0];

function useStringTable() {
  return (0, wH[3])(1);
}

// The caller (gbb): contains the anonymous pi dispatcher and selects it with a
// length===0 guard. The pi dispatcher is an ANONYMOUS FunctionExpression object
// method with a non-literal prefix and a variable index.
function runVM(pc, machine, prog, q, r) {
  var table = machine.da;
  var keyReg = machine.i;
  var dispatcher = {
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
