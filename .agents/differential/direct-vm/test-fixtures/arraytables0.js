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
var programBytes;

class Machine {
  constructor(a, b, c, d) { this.l = a; this.S = b; this.i = c; this.da = d; }
}

function wF() {}

// DYNAMIC handler table: built with new Array() + push (NO ArrayExpression).
zI = new Array();
zI.push(wF);
zI.push(wF);
zI.push(function (GR) { return GR; });

// The VM PROGRAM table: a Uint8Array of program bytes that the VM decodes. This
// is the table whose bytes piEntry.tableBytes must capture (NOT the handler
// function table). Passed as an argument to the caller.
programBytes = new Uint8Array([0x73, 0x21, 0x1e, 0x15, 0xbc, 0xe2, 0x0d, 0x5a]);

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
        // Advance the program so the loop terminates (the real VM advances the
        // decode cursor; here we just push a byte to end the empty-program loop).
        p.push(1);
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

// wrapper: entry references this, NOT runVM directly (indirect-entry). Pass the
// program byte table as the last argument so the runtime identifier can select
// it from the caller args.
function boot(machine, prog) {
  return runVM(1, machine, prog, 0, programBytes);
}

// entry: constructs the machine and references `boot` (the wrapper). Pass an
// EMPTY program array so the pi-form dispatch (prog.length === 0) executes.
function startVM(programString, glob, opts, cb1, cb2) {
  var machine = new Machine(glob, opts, {}, programBytes);
  try {
    return boot(machine, []);
  } finally {
    machine.l = null;
  }
}

startVM("AA==", this, {}, wF, wF);
