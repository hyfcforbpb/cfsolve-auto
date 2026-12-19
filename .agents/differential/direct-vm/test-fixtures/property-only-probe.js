// property-only-probe.js — the entry references the caller ONLY as a property
// (`obj.caller`), never as a variable. This must NOT count as a reference to the
// caller, so entry discovery must FAIL with a bounded `entry` (candidates: 0)
// rather than accepting the property access as a caller reference.

var ht;

class Machine {
  constructor(a, b, c, d) { this.l = a; this.S = b; this.i = c; this.da = d; }
}

function doPi(m, keyReg, prog, table) {
  var regs = [0, 0];
  var zero = 0;
  for (; prog.length === zero;) {
    regs[0] = keyReg.m ^ keyReg.v;
    (zero, ht[regs[0]])(m);
  }
  return false;
}

// unified caller + inline pR dispatcher
function runVM(pc, machine, prog, q, r) {
  var regs = [0, 0];
  var table = machine.da;
  var keyReg = machine.i;
  for (;;) {
    if (prog.length === 0) {
      if (doPi(machine, keyReg, prog, table)) return 1;
    } else {
      regs[1] = keyReg.m ^ keyReg.v;
      (0, ht[regs[1]])(machine);
    }
  }
}

// entry: constructs the machine but references the caller ONLY as a property
// NAME (`obj.runVM`), never as a variable reference. The object is built with a
// non-shorthand value so the ONLY `runVM` token is the property key / member
// property, which is NOT a variable reference. This must not count as reaching
// the caller.
function startVM(s, g, o, c1, c2) {
  var machine = new Machine(g, o, {}, s);
  var obj = { runVM: 12345 };
  // property-only access: obj.runVM reads a property NAME, not the variable runVM
  return obj.runVM;
}

function handlerNop() {}
ht = [
  handlerNop, handlerNop, handlerNop, handlerNop, handlerNop, handlerNop, handlerNop, handlerNop,
  handlerNop, handlerNop, handlerNop, handlerNop, handlerNop, handlerNop, handlerNop, handlerNop,
  handlerNop, handlerNop, handlerNop, handlerNop, handlerNop, handlerNop, handlerNop, handlerNop,
  handlerNop, handlerNop, handlerNop, handlerNop, handlerNop, handlerNop, handlerNop, handlerNop,
  handlerNop, handlerNop, handlerNop, handlerNop, handlerNop, handlerNop, handlerNop, handlerNop,
  handlerNop, handlerNop, handlerNop, handlerNop, handlerNop, handlerNop, handlerNop, handlerNop,
  handlerNop, handlerNop, handlerNop, handlerNop, handlerNop, handlerNop, handlerNop, handlerNop,
  handlerNop, handlerNop, handlerNop, handlerNop, handlerNop, handlerNop, handlerNop, handlerNop,
  handlerNop, handlerNop, handlerNop, handlerNop, handlerNop, handlerNop, handlerNop, handlerNop,
  handlerNop, handlerNop, handlerNop, handlerNop, handlerNop, handlerNop, handlerNop, handlerNop,
  handlerNop, handlerNop, handlerNop, handlerNop, handlerNop, handlerNop, handlerNop, handlerNop,
  handlerNop, handlerNop, handlerNop, handlerNop, handlerNop, handlerNop, handlerNop, handlerNop,
  handlerNop, handlerNop, handlerNop, handlerNop, handlerNop, handlerNop, handlerNop, handlerNop,
  handlerNop, handlerNop, handlerNop, handlerNop, handlerNop, handlerNop, handlerNop, handlerNop,
  handlerNop, handlerNop, handlerNop, handlerNop, handlerNop, handlerNop, handlerNop, handlerNop,
  handlerNop, handlerNop, handlerNop, handlerNop, handlerNop, handlerNop, handlerNop, handlerNop,
  handlerNop, handlerNop, handlerNop, handlerNop, handlerNop, handlerNop, handlerNop, handlerNop,
  handlerNop, handlerNop, handlerNop, handlerNop, handlerNop, handlerNop, handlerNop, handlerNop,
  handlerNop, handlerNop, handlerNop, handlerNop, handlerNop, handlerNop, handlerNop, handlerNop,
  handlerNop, handlerNop, handlerNop, handlerNop, handlerNop, handlerNop, handlerNop, handlerNop,
  handlerNop, handlerNop, handlerNop, handlerNop, handlerNop, handlerNop, handlerNop, handlerNop,
  handlerNop, handlerNop, handlerNop, handlerNop, handlerNop, handlerNop, handlerNop, handlerNop,
  handlerNop, handlerNop, handlerNop, handlerNop, handlerNop, handlerNop, handlerNop, handlerNop,
  handlerNop, handlerNop, handlerNop, handlerNop, handlerNop, handlerNop, handlerNop, handlerNop,
  handlerNop, handlerNop, handlerNop, handlerNop, handlerNop, handlerNop, handlerNop, handlerNop,
  handlerNop, handlerNop, handlerNop, handlerNop, handlerNop, handlerNop, handlerNop, handlerNop,
  handlerNop, handlerNop, handlerNop, handlerNop, handlerNop, handlerNop, handlerNop, handlerNop,
  handlerNop, handlerNop, handlerNop, handlerNop, handlerNop, handlerNop, handlerNop, handlerNop,
  handlerNop, handlerNop, handlerNop, handlerNop, handlerNop, handlerNop, handlerNop, handlerNop,
  handlerNop, handlerNop, handlerNop, handlerNop, handlerNop, handlerNop, handlerNop, handlerNop,
  handlerNop, handlerNop, handlerNop, handlerNop, handlerNop, handlerNop, handlerNop, handlerNop,
  handlerNop, handlerNop, handlerNop, handlerNop, handlerNop, handlerNop, handlerNop, handlerNop
];

startVM("AA==", this, {}, handlerNop, handlerNop);
