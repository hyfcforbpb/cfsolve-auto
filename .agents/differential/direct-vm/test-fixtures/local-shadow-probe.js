// local-shadow-probe.js — the entry declares a LOCAL function `runVM` that
// shadows the outer caller `runVM`. The entry's `runVM(...)` call resolves to the
// INNER (local) declaration, NOT the outer caller. Entry discovery must NOT
// count this as reaching the outer caller, so it must FAIL with a bounded
// `entry` (candidates: 0).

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

// OUTER unified caller + inline pR dispatcher (the real gbb)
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

// entry: declares a LOCAL runVM that shadows the outer caller. The call
// `runVM(...)` here resolves to the INNER declaration, not the outer caller.
function startVM(s, g, o, c1, c2) {
  var machine = new Machine(g, o, {}, s);
  // local shadow: this runVM is NOT the outer caller
  function runVM() {
    return { notTheOuterCaller: true };
  }
  return runVM(); // resolves to the INNER runVM, not the outer caller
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
