//! One parsed, deobfuscated iframe or orchestrator script shared across session extractors.

use anyhow::{Result, anyhow, bail, ensure};
use self_cell::self_cell;

use crate::js::ast::{ParsedScript, Script};
use crate::vm::{CapturedDefinition, CapturedEntry, Definition, Listing, Machine, Position};

/// The VM a script defines, or why recovery failed. Recovery runs with the parse because the
/// definition borrows the tree; the error surfaces only when the VM is requested.
struct Recovered<'a>(Option<Result<Definition<'a>>>);

self_cell!(
    struct Cell {
        owner: ParsedScript,
        #[covariant]
        dependent: Recovered,
    }
);

/// A parsed iframe script shared by encoder extraction, parameter merging, scene recovery, and
/// VM analysis. Rejects scripts with recoverable parse errors.
pub struct Source(Cell);

// SAFETY: The definition holds only shared references into the tree the `ParsedScript` owns, and
// plain data. `ParsedScript` is `Send` and `Sync` because the tree is immutable once built; see
// its implementations.
unsafe impl Send for Source {}
// SAFETY: See `Send` above.
unsafe impl Sync for Source {}

impl Source {
    /// Parses `text` and recovers its VM. Errors from VM recovery are deferred until the VM is
    /// requested.
    pub fn try_new(text: &str) -> Result<Self> {
        let parsed = ParsedScript::parse("deobfuscated script", text)?;
        Ok(Self(Cell::new(parsed, |parsed| {
            Recovered(Some(Definition::from_script(parsed.script())))
        })))
    }

    /// Parses source for a captured definition without running static VM recovery.
    ///
    /// A captured-only source cannot create a legacy [`Machine`](crate::vm::Machine); use
    /// [`Self::machine_from_captured`] with the capture bound to this exact parse.
    pub fn try_new_captured(text: &str) -> Result<Self> {
        let parsed = ParsedScript::parse("captured script", text)?;
        Ok(Self(Cell::new(parsed, |_| Recovered(None))))
    }

    #[must_use]
    pub(crate) fn script(&self) -> Script<'_> {
        self.0.borrow_owner().script()
    }

    /// The VM the script defines, ready to decode one program.
    pub fn machine(&self) -> Result<Machine<'_>> {
        match &self.0.borrow_dependent().0 {
            Some(Ok(definition)) => Machine::try_new(definition),
            Some(Err(error)) => Err(anyhow!("{error:#}")),
            None => bail!("this source requires a captured definition"),
        }
    }

    /// Constructs from a capture whose AST nodes belong to this exact source parse.
    pub fn machine_from_captured<'source>(
        &'source self,
        captured: &'source CapturedDefinition<'source>,
        program: &[u8],
    ) -> Result<Machine<'source>> {
        ensure!(
            captured.is_bound_to(self.script()),
            "captured definition belongs to a different source parse"
        );
        Machine::from_captured(captured, program)
    }

    /// Disassembles `program` from its entry using [`Machine::disassemble`]. Probe analysis
    /// uses separate settings; see [`crate::stage2::analysis::analyze()`].
    pub fn disassemble(&self, program: &[u8]) -> Result<Listing> {
        self.machine()?.disassemble(program)
    }

    /// Disassembles from a captured initialization root without bypassing machine construction
    /// or instruction decoding. The static entry remains a secondary root.
    pub fn disassemble_from_entry(&self, program: &[u8], entry: Position) -> Result<Listing> {
        self.machine()?
            .disassemble_from_entry(program, entry, &[], &[])
    }

    /// Validates a captured `(pc, key, opcode)` and uses its position as the initialization root.
    /// Machine construction and all constructor/layout guards still run first.
    pub fn disassemble_from_captured_entry(
        &self,
        program: &[u8],
        entry: CapturedEntry,
    ) -> Result<Listing> {
        self.machine()?
            .disassemble_from_captured_entry(program, entry, &[], &[])
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn captured_entry_does_not_bypass_missing_constructor_layout() {
        let source = Source::try_new(
            "function f(O) { \
               class M { constructor() { \
                 this.R = [0, 0, 0]; \
                 this.mask = 0; this.pcField = 0; this.keyField = 1; \
                 this.programField = 2; this.cellsField = 3; this.P = 2; this.C = 3; \
               } } \
               var IY = [(m) => { m.answer = 23; }]; \
               function run(m, pc, key, cells) { \
                 var regs, index, program; \
                 regs = m.R; index = m.P; \
                 write(regs, m.C, cells); \
                 program = read(regs, index); \
                 dispatch(m, regs, program); \
               } \
               function dispatch(m, regs, program) { \
                 for (;;) { (0, IY[program])(m); } \
               } \
               function read(regs, index) { return regs[index]; } \
               function write(regs, index, value) { regs[index] = value; } \
               O.vlJM8 = function(p) { return run(new M(p), 0, 238, []); }; \
             }",
        )
        .unwrap();
        let entry = CapturedEntry {
            position: Position::new(0, 238),
            opcode: 0,
        };

        let error = source
            .disassemble_from_captured_entry(&[0], entry)
            .unwrap_err();

        assert!(
            error
                .to_string()
                .contains("constructor sets no program counter register")
        );
    }
}
