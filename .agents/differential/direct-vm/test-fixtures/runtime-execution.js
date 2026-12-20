// Synthetic dynamic-table VM. No network, browser, or captured challenge data.
// The real handler table is constructed without an ArrayExpression; the program
// is a separate byte array passed to the VM caller. A function-table decoy runs
// outside the VM caller and must not be mistaken for handler dispatch.

var handlers = new Array();
var decoyHandlers = new Array();
var program = new Uint8Array([17, 34, 51, 68]);
var executionLog = [];

function Machine(key) {
  this.key = key;
  this.da = program;
}

handlers.push(function (machine) {
  executionLog.push('handler:' + machine.key);
  machine.done = true;
});
handlers.push(function (machine) {
  executionLog.push('unused-handler');
});

decoyHandlers.push(function (machine) {
  executionLog.push('decoy:' + machine.key);
});

function runVM(pc, machine, bytes, qab, extra) {
  var opcode = 0;
  if (bytes.length === 0) return 'empty';
  (pc, handlers[opcode])(machine);
  return qab;
}

function unrelatedCaller(machine) {
  var opcode = 0;
  (0, decoyHandlers[opcode])(machine);
}

function startVM(input, options) {
  var machine = new Machine(input.key);
  unrelatedCaller({ key: 'outside-vm' });
  return runVM(1, machine, program, 73, options);
}

window.executionResult = startVM({ key: 'real-vm' }, {});
