// shadowed-caller.js — the gbb caller name `runVM` is declared TWICE (duplicate
// function declarations), so a bare-identifier reference closure cannot tell
// which declaration a reference resolves to. Entry discovery must FAIL with a
// bounded entry_scope error (caller_not_unique), not follow the bare name.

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

// FIRST declaration of runVM (the real unified caller + inline pR dispatcher)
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

// SECOND declaration of runVM (a different, zero-arg duplicate -> shadowing)
function runVM() {
  return { notTheCaller: true };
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

function startVM(s, g, o, c1, c2) {
  var machine = new Machine(g, o, {}, s);
  return runVM(1, machine, 0, 0, []);
}
startVM("AA==", this, {}, handlerNop, handlerNop);
