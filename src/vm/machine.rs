//! A session's VM, found in its script and ready to decode instructions.

use std::rc::Rc;

use anyhow::ensure;
use anyhow::{Context, Result};
use oxc::ast::ast::{Class, Function, FunctionBody, Statement};
use oxc::semantic::SymbolId;
use sha2::{Digest, Sha256};

use self::continuation::{ContinuationCapsule, ContinuationStep};
use super::HashMap;
use super::captured::CapturedDefinition;
use super::dispatch::{Decoded, Dispatch};
use super::extract::{self, RunFunction};
use super::interpret::{self, Decrypted, Invocation, MAXIMUM_PATHS, NativeDispatch, Run, Way};
use super::output::{Cause, Failure, Instruction, Position};
use super::session::Session;
use super::value::Value;
use crate::js::ast::Script;

#[path = "captured/continuation.rs"]
#[allow(dead_code)]
pub(crate) mod continuation;

/// The VM class, enclosing function body, run function layout, opcode decoder, and statements
/// executed before its scope is entered, in the script that defines them.
pub struct Definition<'a> {
    pub(super) script: Script<'a>,
    pub(super) body: &'a FunctionBody<'a>,
    pub(super) class: &'a Class<'a>,
    pub(super) prelude: Vec<&'a Statement<'a>>,
    /// Functions declared beside the class: handlers and their helpers.
    pub(super) functions: HashMap<SymbolId, &'a Function<'a>>,
    pub(super) run: RunFunction<'a>,
    /// Where the program runner starts a program.
    pub(super) entry: Position,
    pub(super) arguments: Vec<(
        crate::js::ast::Binding<'a>,
        &'a oxc::ast::ast::Expression<'a>,
    )>,
    pub(super) dispatch: Dispatch<'a>,
}

impl<'a> Definition<'a> {
    /// Finds the VM in `script` from its program runner. Fails unless the run function's
    /// dispatch loop has the expected shape.
    pub(crate) fn from_script(script: Script<'a>) -> Result<Self> {
        let found = extract::find(script).context("finding the VM")?;
        let functions = if found.is_realm {
            extract::realm_functions(script, found.body)
        } else {
            extract::functions(&found.body.statements)
        };
        let run = extract::run_function(script, &functions, found.run)?;
        let dispatch = Dispatch::from_loop(script, &run.dispatch)?;
        Ok(Self {
            script,
            body: found.body,
            class: found.class,
            prelude: extract::prelude(script, found.body),
            functions,
            run,
            entry: found.entry,
            arguments: found.arguments,
            dispatch,
        })
    }
}

/// One session's VM, ready to decode instructions.
pub struct Machine<'definition> {
    definition: &'definition Definition<'definition>,
    pub(super) session: Session<'definition>,
    /// The opcode decoder, run natively, if it has the recognized shape.
    pub(super) native_dispatch: Option<NativeDispatch<'definition>>,
    /// The only program a captured machine may decode.
    captured_program: Option<[u8; 32]>,
    /// The only position whose captured register/tag/cell state may be used.
    captured_position: Option<Position>,
}

/// A program, with the instance fields the constructor derives from it and the strings
/// decrypted from it so far. Decryption depends only on the program, so copies share the
/// decrypted strings.
#[derive(Clone)]
pub(super) struct Loaded<'program, 'definition> {
    program: &'program [u8],
    pub(super) fields: HashMap<String, Value<'definition>>,
    decrypted: Rc<Decrypted<'definition>>,
}

impl<'definition> Machine<'definition> {
    /// Evaluates the VM's setup code and constructor.
    pub fn try_new(definition: &'definition Definition<'_>) -> Result<Self> {
        let definition: &'definition Definition<'definition> = definition;
        let session = Session::try_new(definition)?;
        let dispatch = &definition.dispatch;
        let native_dispatch =
            NativeDispatch::recognize(&session, &dispatch.decoder, &dispatch.arguments);
        Ok(Self {
            definition,
            session,
            native_dispatch,
            captured_program: None,
            captured_position: None,
        })
    }

    /// Constructs a machine from one source-bound definition and atomic runtime capture.
    ///
    /// This path never invokes static extraction, setup evaluation, constructor-state recovery,
    /// or native recognizers. The captured entry is executed once to prove its opcode before the
    /// machine is returned.
    pub fn from_captured(
        captured: &'definition CapturedDefinition<'definition>,
        program: &[u8],
    ) -> Result<Self> {
        let definition = &captured.definition;
        ensure!(
            Sha256::digest(definition.script.source.as_bytes()).as_slice()
                == captured.source_sha256,
            "captured source hash does not match the captured definition"
        );
        ensure!(
            Sha256::digest(program).as_slice() == captured.program_sha256,
            "program does not match the captured program hash"
        );
        ensure!(
            captured.entry.position == definition.entry,
            "captured entry position disagrees with the captured definition entry"
        );
        ensure!(
            captured
                .session
                .handlers
                .contains_key(&captured.entry.opcode),
            "captured entry opcode {} has no captured handler",
            captured.entry.opcode
        );
        let session = Session::from_captured(definition, &captured.session)?;
        let Position { pc, key } = captured.entry.position;
        if let Some(native) = &captured.native_dispatch {
            let expected = definition
                .dispatch
                .decode(&session, program, pc, key)
                .map_err(|reason| anyhow::anyhow!(reason))
                .context("validating the captured dispatch interpreter")?;
            let actual = native
                .decode(&session, program, pc, key)
                .context("captured native dispatch cannot decode the captured entry")?;
            ensure!(
                actual == expected,
                "captured native dispatch disagrees with interpreted decoding at {pc}:{key}"
            );
        }
        let machine = Self {
            definition,
            session,
            native_dispatch: captured.native_dispatch.clone(),
            captured_program: Some(captured.program_sha256),
            captured_position: Some(captured.entry.position),
        };
        let instruction = machine.instruction(program, pc, key)?;
        ensure!(
            instruction.opcode == captured.entry.opcode,
            "captured entry opcode {} does not match decoded opcode {} at pc {pc} under key {key}",
            captured.entry.opcode,
            instruction.opcode
        );
        Ok(machine)
    }

    pub(super) fn load<'program>(
        &self,
        program: &'program [u8],
    ) -> Result<Loaded<'program, 'definition>, Cause> {
        if self
            .captured_program
            .is_some_and(|expected| Sha256::digest(program).as_slice() != expected)
        {
            return Err(Cause::Undecoded {
                reason: "program does not match the captured program".into(),
            });
        }
        Ok(Loaded {
            program,
            fields: self.session.constructed(program),
            decrypted: Rc::default(),
        })
    }

    /// Where the program runner starts a program.
    #[must_use]
    pub fn entry(&self) -> Position {
        self.session.entry
    }

    pub fn instruction(&self, program: &[u8], pc: u32, key: u8) -> Result<Instruction, Failure> {
        let loaded = self
            .load(program)
            .map_err(|cause| Failure { pc, key, cause })?;
        self.decode(&loaded, pc, key, &[])
    }

    /// Executes one concrete captured instruction and materializes its selected continuation.
    #[allow(dead_code)]
    pub(crate) fn native_instruction(
        &self,
        program: &[u8],
        pc: u32,
        key: u8,
    ) -> Result<ContinuationStep<'definition>, Failure> {
        let fail = |cause| Failure { pc, key, cause };
        let Some(program_sha256) = self.captured_program else {
            return Err(fail(Cause::Undecoded {
                reason: "native continuation requires captured state".into(),
            }));
        };
        if self.captured_position != Some(Position::new(pc, key)) {
            return Err(fail(Cause::Undecoded {
                reason: "captured state is only valid at its captured entry position".into(),
            }));
        }
        let loaded = self.load(program).map_err(fail)?;
        if pc as usize >= loaded.program.len() {
            return Err(fail(Cause::PastEnd));
        }
        let Decoded {
            pc: handler_pc,
            opcode,
            key: next,
        } = self.decode_bytes(&loaded, pc, key)?;
        let handler = self
            .session
            .handlers
            .get(&opcode)
            .ok_or_else(|| fail(Cause::NoHandler { opcode }))?;
        let invocation = Invocation {
            session: &self.session,
            program: loaded.program,
            fields: &loaded.fields,
            decrypted: &loaded.decrypted,
            pc: handler_pc,
            key: next,
            handler: handler.function,
            handler_arguments: &handler.arguments,
            known: &[],
        };
        Run::native_continuation(
            &invocation,
            Position::new(pc, key),
            opcode,
            Position::new(handler_pc, next),
            program_sha256,
        )
        .map_err(|reason| {
            fail(Cause::Faults {
                opcode,
                reasons: vec![reason],
            })
        })
    }

    /// Transitions to exactly the state produced by a previous native instruction.
    #[allow(dead_code)]
    pub(crate) fn continue_native(
        &mut self,
        program: &[u8],
        capsule: ContinuationCapsule<'definition>,
    ) -> Result<ContinuationStep<'definition>> {
        let expected = self
            .captured_program
            .context("native continuation requires a captured program")?;
        ensure!(
            capsule.provenance.program_sha256 == expected
                && Sha256::digest(program).as_slice() == expected,
            "continuation program does not match the captured program"
        );
        ensure!(
            self.captured_position == Some(capsule.provenance.source),
            "continuation source {} is not the machine's current captured position",
            capsule.provenance.source
        );
        let position = capsule.position;
        let layout = self.session.layout;
        let state = [layout.pc, layout.key, layout.program, layout.cells];
        let mut initial: Vec<_> = capsule
            .registers
            .iter()
            .filter(|(register, _)| !state.contains(register))
            .map(|(register, value)| (*register, value.clone()))
            .collect();
        initial.sort_unstable_by_key(|(register, _)| *register);
        self.session.initial = initial;
        self.session.captured_tags = Some(capsule.tags.clone());
        self.session.captured_register_descriptors = capsule.register_descriptors.clone();
        self.session.captured_function_properties = capsule.function_properties.clone();
        self.session.captured_function_roots = capsule.function_roots.clone();
        self.session.captured_function_owner_values = capsule.function_owner_values.clone();
        self.session.captured_cells = Some(capsule.cells.clone());
        self.session.fields = capsule.fields.clone();
        self.session.bindings.extend(capsule.globals.clone());
        self.captured_position = Some(position);
        self.native_instruction(program, position.pc, position.key)
            .map_err(anyhow::Error::new)
    }

    /// Returns the post-decode handler position without exploring beyond the captured entry.
    pub(crate) fn decoder_position(
        &self,
        program: &[u8],
        pc: u32,
        key: u8,
    ) -> Result<Position, Failure> {
        let loaded = self
            .load(program)
            .map_err(|cause| Failure { pc, key, cause })?;
        self.decode_bytes(&loaded, pc, key)
            .map(|decoded| Position::new(decoded.pc, decoded.key))
    }

    pub(super) fn decode(
        &self,
        loaded: &Loaded<'_, 'definition>,
        pc: u32,
        key: u8,
        known: &[(u8, Value<'definition>)],
    ) -> Result<Instruction, Failure> {
        let (opcode, ways) = self.ways(loaded, pc, key, known)?;
        // The listing retains these paths, so release unused vector capacity.
        let mut paths: Vec<_> = ways.into_iter().map(|way| way.path).collect();
        paths.shrink_to_fit();
        Ok(Instruction {
            pc,
            key,
            opcode,
            paths,
        })
    }

    /// Returns the opcode at `pc` and each feasible handler path with its resulting instance
    /// fields.
    pub(super) fn ways(
        &self,
        loaded: &Loaded<'_, 'definition>,
        pc: u32,
        key: u8,
        known: &[(u8, Value<'definition>)],
    ) -> Result<(u8, Vec<Way<'definition>>), Failure> {
        let fail = |cause| Failure { pc, key, cause };
        if self
            .captured_position
            .is_some_and(|captured| captured != Position::new(pc, key))
        {
            return Err(fail(Cause::Undecoded {
                reason: "captured state is only valid at its captured entry position".into(),
            }));
        }
        if pc as usize >= loaded.program.len() {
            return Err(fail(Cause::PastEnd));
        }
        let Decoded { pc: handler_pc, opcode, key: next } = self.decode_bytes(loaded, pc, key)?;
        let handler = self
            .session
            .handlers
            .get(&opcode)
            .ok_or_else(|| fail(Cause::NoHandler { opcode }))?;
        let invocation = Invocation {
            session: &self.session,
            program: loaded.program,
            fields: &loaded.fields,
            decrypted: &loaded.decrypted,
            pc: handler_pc,
            key: next,
            handler: handler.function,
            handler_arguments: &handler.arguments,
            known,
        };
        let ways = interpret::explore(&invocation).ok_or_else(|| {
            fail(Cause::TooManyPaths {
                opcode,
                limit: MAXIMUM_PATHS,
            })
        })?;
        // Paths where the handler throws reject these operands. If every path throws, the bytes
        // do not form an instruction.
        if ways.taken.is_empty() {
            return Err(fail(Cause::Faults {
                opcode,
                reasons: ways.faults,
            }));
        }
        Ok((opcode, ways.taken))
    }

    fn decode_bytes(
        &self,
        loaded: &Loaded<'_, 'definition>,
        pc: u32,
        key: u8,
    ) -> Result<Decoded, Failure> {
        let fail = |cause| Failure { pc, key, cause };
        let native = self
            .native_dispatch
            .as_ref()
            .and_then(|native| native.decode(&self.session, loaded.program, pc, key));
        match native {
            Some(decoded) => Ok(decoded),
            None => self
                .definition
                .dispatch
                .decode(&self.session, loaded.program, pc, key)
                .map_err(|reason| fail(Cause::Undecoded { reason })),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::js::ast::ParsedScript;
    use oxc::ast::ast::Expression;

    const CAPTURED_ENTRY_SOURCE: &str = "function f(O) { \
           class M { constructor() { \
             this.R = [0, 0, 0]; var regs = this.R; \
             this.mask = 0; this.pcField = 0; this.keyField = 1; \
             this.programField = 2; this.cellsField = 3; this.P = 2; this.C = 3; \
             regs.D = this.pcField; regs.F = this.keyField; \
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
         }";

    const DECODED_CAPTURED_ENTRY_SOURCE: &str = "function f(O) { \
           class M { constructor() { \
             this.R = [0, 0, 0]; var regs = this.R; \
             this.mask = 0; this.pcField = 0; this.keyField = 1; \
             this.programField = 2; this.cellsField = 3; this.P = 2; this.C = 3; \
             regs.D = this.pcField; regs.F = this.keyField; \
           } } \
           var IY = [(m) => { m.answer = 23; }, (m) => { m.other = 24; }]; \
           function run(m, pc, key, cells) { \
             var regs, index, program; \
             regs = m.R; index = m.P; \
             write(regs, m.C, cells); \
             program = read(regs, index); \
             dispatch(m, regs, program); \
           } \
           function dispatch(m, regs, program) { \
             var opcode; \
             for (;;) { \
               opcode = program[regs[m.pcField]] ^ regs[m.keyField]; \
               (0, IY[opcode])(m); \
             } \
           } \
           function read(regs, index) { return regs[index]; } \
           function write(regs, index, value) { regs[index] = value; } \
           O.vlJM8 = function(p) { return run(new M(p), 0, 0, []); }; \
         }";

    #[test]
    fn definition_accepts_pr_style_arrow_array_dispatch() {
        let parsed = ParsedScript::parse(
            "t",
            "function f(O) { \
               class M {} \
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
        let definition = Definition::from_script(parsed.script())
            .expect("pR-style detached array dispatch must produce a definition");
        assert!(matches!(
            definition.dispatch.decoder.opcode,
            Expression::Identifier(name) if name.name == "program"
        ));
    }

    #[test]
    fn definition_selects_pi_fast_path_and_executes_its_initializer() {
        let parsed = ParsedScript::parse(
            "t",
            "function f(O) { \
               class M {} \
               var IY = [(m) => { m.answer = 23; }]; \
               function run(m, pc, key, cells) { \
                 var regs, index, program; \
                 regs = m.R; index = m.P; \
                 write(regs, m.C, cells); \
                 program = read(regs, index); \
                 if (program.length === 0) { pi(m, regs, program); } \
                 else { try { pR(m, regs, program); } catch (e) {} } \
               } \
               function pR(m, regs, program) { \
                 for (program = 1;;) { (0, IY[program])(m); } \
               } \
               function pi(m, regs, program) { \
                 for (program = 0;;) { var zero = 0; (zero, IY[program])(m); } \
               } \
               function read(regs, index) { return regs[index]; } \
               function write(regs, index, value) { regs[index] = value; } \
               O.vlJM8 = function(p) { return run(new M(p), 0, 238, []); }; \
             }",
        )
        .unwrap();
        let definition = Definition::from_script(parsed.script())
            .expect("pi fast path must win over the try-guarded pR slow path");
        assert_eq!(
            definition.run.dispatch.function.id.as_ref().unwrap().name,
            "pi"
        );
        assert!(definition.dispatch.decoder.initializer.is_some());
        assert!(matches!(
            definition.dispatch.decoder.opcode,
            Expression::Identifier(name) if name.name == "program"
        ));
    }

    #[test]
    fn captured_entry_replaces_the_static_initialization_root() {
        let parsed = ParsedScript::parse("t", CAPTURED_ENTRY_SOURCE).unwrap();
        let definition = Definition::from_script(parsed.script()).unwrap();
        let machine = Machine::try_new(&definition).unwrap();
        let start = machine.entry();
        let captured = Position::new(99, 17);
        let listing = machine
            .disassemble_from_entry(&[0, 0], captured, &[], &[])
            .unwrap();
        assert_eq!(listing.functions.first(), Some(&captured));
        let failure = listing
            .failures
            .iter()
            .find(|failure| failure.pc == captured.pc)
            .expect("the captured entry should be attempted");
        assert_eq!(failure.key, captured.key);
        let static_failure = listing
            .failures
            .iter()
            .find(|failure| failure.pc == start.pc)
            .expect("the static entry should also be attempted");
        assert_eq!(static_failure.key, start.key);
    }

    #[test]
    fn captured_entry_decodes_with_its_position_and_matching_opcode() {
        let parsed = ParsedScript::parse("t", DECODED_CAPTURED_ENTRY_SOURCE).unwrap();
        let definition = Definition::from_script(parsed.script()).unwrap();
        let machine = Machine::try_new(&definition).unwrap();
        let entry = crate::vm::CapturedEntry {
            position: Position::new(0, 0),
            opcode: 0,
        };

        let listing = machine
            .disassemble_from_captured_entry(&[0], entry, &[], &[])
            .unwrap();

        assert_eq!(listing.functions.first(), Some(&entry.position));
        let instruction = listing.instructions.get(&0).unwrap();
        assert_eq!((instruction.key, instruction.opcode), (0, 0));
    }

    #[test]
    fn captured_entry_rejects_a_wrong_opcode_before_disassembly() {
        let parsed = ParsedScript::parse("t", DECODED_CAPTURED_ENTRY_SOURCE).unwrap();
        let definition = Definition::from_script(parsed.script()).unwrap();
        let machine = Machine::try_new(&definition).unwrap();
        let entry = crate::vm::CapturedEntry {
            position: Position::new(0, 0),
            opcode: 1,
        };

        let error = machine
            .disassemble_from_captured_entry(&[0], entry, &[], &[])
            .unwrap_err();

        assert!(error.to_string().contains("captured entry opcode"));
    }

    #[test]
    fn captured_entry_rejects_a_conflicting_key_at_the_static_pc() {
        let parsed = ParsedScript::parse("t", DECODED_CAPTURED_ENTRY_SOURCE).unwrap();
        let definition = Definition::from_script(parsed.script()).unwrap();
        let machine = Machine::try_new(&definition).unwrap();
        let entry = crate::vm::CapturedEntry {
            position: Position::new(0, 1),
            opcode: 1,
        };

        let error = machine
            .disassemble_from_captured_entry(&[0], entry, &[], &[])
            .unwrap_err();

        assert!(error.to_string().contains("reached under keys"));
    }
}
