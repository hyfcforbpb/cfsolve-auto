// ambiguous-caller.js — TWO functions that both look like the gbb caller (each
// references pR and calls pi with the correct arity AND has a length===0 guard).
// Discovery must FAIL with a bounded caller_ambiguous error, never pick first.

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

// caller candidate A (separate pR dispatcher referenced + length guard)
function callerA(pc, machine, prog, q, r) {
  var table = machine.da;
  var keyReg = machine.i;
  for (;;) {
    if (prog.length === 0) {
      if (doPi(machine, keyReg, prog, table)) return 1;
    } else {
      if (pRDispatcher(machine, keyReg, prog, table)) return 2;
    }
  }
}

// caller candidate B (ALSO references pRDispatcher + pi + length guard)
function callerB(pc, machine, prog, q, r) {
  var table = machine.da;
  var keyReg = machine.i;
  for (;;) {
    if (prog.length === 0) {
      if (doPi(machine, keyReg, prog, table)) return 1;
    } else {
      if (pRDispatcher(machine, keyReg, prog, table)) return 2;
    }
  }
}

// the separate pR dispatcher
function pRDispatcher(m, keyReg, prog, table) {
  var regs = [0, 0];
  for (; prog.length !== 0;) {
    regs[1] = keyReg.m ^ keyReg.v;
    (0, ht[regs[1]])(m);
  }
  return true;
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
  return callerA(1, machine, 0, 0, []);
}
startVM("AA==", this, {}, handlerNop, handlerNop);
