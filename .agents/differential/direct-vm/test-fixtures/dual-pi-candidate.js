// dual-pi-candidate.js — synthetic fixture mirroring the LIVE variant's DUAL
// PURE-PI candidate tables. Two tables both dispatch via the pi-form (non-literal
// prefix + variable index), and NO table has a pR-form. Discovery must pick the
// REAL handler table by VM-SPECIFIC SEMANTICS, not by first match:
//   - the real handler table `wU` has FUNCTION elements and its dispatch calls
//     pass exactly ONE machine argument `(loc, wU[reg])(machine)`;
//   - the decoy `Ci` has NON-function elements and its calls pass THREE args.
// The real pi dispatcher is the function whose loop guard is `prog.length === 0`
// (pi-form), invoked indirectly through a wrapper `i(..., piName, ...)`.

var wU;
var Ci;
var wH;

class Machine {
  constructor(a, b, c, d) { this.l = a; this.S = b; this.i = c; this.da = d; }
}

function j8() {}
function j6() {}

// REAL handler table: repeated function refs + an inline function (handler fns).
wU = [
  j8, j8, j8, j8, j8, j8,
  function (GR) { return GR; }
];

// decoy table: a single non-function value (not a table of handlers).
Ci = [j6[0]];

// string-constant table with constant-index detached calls (not a candidate).
function s0() {}
wH = [s0, s0, s0, s0, s0, s0, s0, s0];

function useStringTable() {
  return (0, wH[3])(1);
}

// decoy dispatcher: uses Ci with THREE arguments (not the 1-machine-arg form).
function decoyDispatch(m, keyReg, prog) {
  var regs = [0, 0];
  for (; prog.length === 0;) {
    regs[0] = keyReg.m ^ keyReg.v;
    (regs[1], Ci[regs[0]])(m, keyReg, [prog]);
  }
  return true;
}

// REAL pi dispatcher: loop guard `prog.length === 0` (pi-form), 1 machine arg.
function piDispatch(m, keyReg, prog, table) {
  var regs = [0, 0];
  for (; prog.length === 0;) {
    regs[0] = keyReg.m ^ keyReg.v;
    if (regs[0] < 0 || regs[0] >= table.length) throw Error();
    (regs[1], wU[regs[0]])(m);
  }
  return false;
}

// pR dispatcher (separate function, non-empty program loop) — also uses wU, so
// wU has both a pR and a pi dispatcher, but only the pi-form call prefix.
function pRDispatch(m, keyReg, prog, table) {
  var regs = [0, 0];
  for (; prog.length !== 0;) {
    regs[1] = keyReg.m ^ keyReg.v;
    (regs[1], wU[regs[1]])(m);
  }
  return true;
}

// wrapper: invokes the dispatcher indirectly (i(..., piDispatch, ...)).
function i(pc, fn, a, b, c, d) {
  return fn(a, b, c, d);
}

// caller (gbb): selects the pi dispatcher with a length===0 guard and invokes it
// through the wrapper `i(..., piDispatch, ...)`.
function runVM(pc, machine, prog, q, r) {
  var table = machine.da;
  var keyReg = machine.i;
  for (;;) {
    if (prog.length === 0) {
      if (i(560008, piDispatch, machine, keyReg, prog, table)) return 1;
    } else {
      if (i(560008, pRDispatch, machine, keyReg, prog, table)) return 2;
    }
  }
}

// entry: constructs the machine and references `boot` (the wrapper).
function boot(machine, prog) {
  return runVM(1, machine, prog, 0, []);
}
function startVM(programString, glob, opts, cb1, cb2) {
  var machine = new Machine(glob, opts, {}, programString);
  try {
    return boot(machine, 0);
  } finally {
    machine.l = null;
  }
}

startVM("AA==", this, {}, j8, j8);
