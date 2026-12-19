// inline-pr-vm.js — synthetic fixture mirroring the LIVE variant's INLINE-pR
// decomposition: the pR dispatch is inlined into the gbb caller (a single unified
// state machine), and the entry reaches the caller through a wrapper (H2->gP->K_
// in the live artifact). Used to test inline-pR + indirect-entry discovery.
//
// Structural requirements mirrored:
//   - a 256-entry handler table (here: `ht`),
//   - a UNIFIED caller/dispatcher `runVM` that contains BOTH the inline pR
//     dispatch `(0, ht[reg[1]])(m)` AND the pi call + length===0 guard,
//   - a separate pi dispatcher `doPi` with a non-literal prefix,
//   - a wrapper `boot` that calls `runVM`,
//   - an entry `startVM` that does `new Machine(...)` and references `boot`
//     (NOT `runVM` directly), exercising the indirect-entry path.

var ht;

class Machine {
  constructor(a, b, c, d) {
    this.l = a;
    this.S = b;
    this.i = c;
    this.da = d;
  }
}

// separate pi dispatcher (non-literal prefix, register index)
function doPi(m, keyReg, prog, table) {
  var regs = [0, 0];
  var zero = 0;
  for (; prog.length === zero;) {
    regs[0] = keyReg.m ^ keyReg.v;
    if (regs[0] < 0 || regs[0] >= table.length) throw Error();
    (zero, ht[regs[0]])(m);
  }
  return false;
}

// UNIFIED caller + inline pR dispatcher (the gbb state machine).
function runVM(pc, machine, prog, q, r) {
  var regs = [0, 0];
  var table = machine.da;
  var keyReg = machine.i;
  switch (pc) {
    case 1: {
      for (;;) {
        if (prog.length === 0) {
          // empty program -> pi
          if (doPi(machine, keyReg, prog, table)) return 1;
        } else {
          // non-empty -> inline pR dispatch
          regs[1] = keyReg.m ^ keyReg.v;
          if (regs[1] < 0 || regs[1] >= table.length) throw Error();
          regs[0] = keyReg.m ^ keyReg.A;
          regs[1] = (table[regs[1]] & 255) ^ regs[0];
          (0, ht[regs[1]])(machine);
        }
      }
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
