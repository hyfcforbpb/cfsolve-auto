const machine = { value: 2, get() { return this.value; } };
globalThis.result = machine.get();
