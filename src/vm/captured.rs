//! Source-bound VM structure and runtime state captured together at one dispatch entry.
//!
//! Unlike [`Definition::from_script`](super::machine::Definition::from_script), this
//! representation has no recognizer fallback. Every semantic session field is supplied by the
//! capture. Maps of caches used only to speed up interpretation are initialized empty.

use anyhow::{Context, Result, bail, ensure};
use oxc::ast::ast::Function;

use super::disassemble;
use super::extract::Accessors;
use super::interpret::NativeDispatch;
use super::machine::Definition;
use super::output::{CapturedEntry, Exit, Listing, Path, Position, Term};
use super::registers::Members;
use super::session::Handler;
use super::value::Value;
use super::{HashMap, HashSet};
use crate::challenge::installed;
use crate::js::ast::{Binding, Script};
use crate::script::Source;

mod binder;

/// Independent atomic snapshots that form one selected initialization path.
///
/// Each definition remains valid only at its own captured entry. The snapshots are deliberately
/// not merged into a continuous machine session.
pub struct CapturedPrefix<'ast> {
    steps: Vec<CapturedDefinition<'ast>>,
}

impl<'ast> CapturedPrefix<'ast> {
    /// Checks the cross-step identity invariants available before native instruction decoding.
    pub fn from_steps(steps: Vec<CapturedDefinition<'ast>>) -> Result<Self> {
        let Some(first) = steps.first() else {
            bail!("captured_prefix_empty: at least one captured step is required");
        };
        let mut pcs = HashSet::default();
        for (seq, step) in steps.iter().enumerate() {
            ensure!(
                step.source_sha256 == first.source_sha256,
                "captured_prefix_source_mismatch at seq {seq}"
            );
            ensure!(
                step.program_sha256 == first.program_sha256,
                "captured_prefix_program_mismatch at seq {seq}"
            );
            ensure!(
                step.session.layout == first.session.layout,
                "captured_prefix_layout_mismatch at seq {seq}"
            );
            ensure!(
                pcs.insert(step.entry.position.pc),
                "captured_prefix_duplicate_pc at seq {}: pc {}",
                seq,
                step.entry.position.pc
            );
        }
        Ok(Self { steps })
    }

    #[must_use]
    pub fn steps(&self) -> &[CapturedDefinition<'ast>] {
        &self.steps
    }

    /// Atomic per-position snapshots are not a continuous replay session.
    #[must_use]
    pub const fn continuous(&self) -> bool {
        false
    }
}

/// A complete ordered branch-condition vector observed at one captured entry.
#[derive(Clone, Debug, PartialEq)]
pub(super) struct CapturedPathWitness {
    conditions: Vec<(Term, bool)>,
}

fn witnessed_path_match(captured: &CapturedDefinition<'_>, path: &Path) -> bool {
    captured
        .path_witness
        .as_ref()
        .is_some_and(|witness| witness.conditions == path.conditions)
}

fn select_witnessed_path(
    captured: &CapturedDefinition<'_>,
    matching: Vec<Path>,
    seq: usize,
) -> Result<Path> {
    if matching.len() == 1 && captured.path_witness.is_none() {
        return Ok(matching.into_iter().next().expect("one matching path"));
    }
    if captured.path_witness.is_none() {
        bail!(
            "captured_prefix_ambiguous_path at seq {seq}: multiple native paths match the captured continuation"
        );
    }
    let mut selected = matching
        .into_iter()
        .filter(|path| witnessed_path_match(captured, path));
    let Some(path) = selected.next() else {
        bail!(
            "captured_prefix_witness_mismatch at seq {seq}: captured branch witness rejects every native path"
        );
    };
    ensure!(
        selected.next().is_none(),
        "captured_prefix_witness_ambiguous at seq {seq}: multiple native paths match the captured branch witness"
    );
    Ok(path)
}

impl Source {
    /// Assembles the one native path witnessed by a complete captured prefix.
    ///
    /// Every step constructs through [`Source::machine_from_captured`]. A nonterminal instruction
    /// must have exactly one path to the next captured entry; the final instruction must have
    /// exactly one returning path. No static machine or static entry is consulted.
    pub fn disassemble_captured_prefix<'source>(
        &'source self,
        program: &[u8],
        prefix: &'source CapturedPrefix<'source>,
    ) -> Result<Listing> {
        let first = prefix
            .steps
            .first()
            .context("captured_prefix_empty: at least one captured step is required")?;
        let mut listing = Listing::default();
        listing.functions.push(first.entry.position);

        for (seq, captured) in prefix.steps.iter().enumerate() {
            let entry = captured.entry;
            let machine = self
                .machine_from_captured(captured, program)
                .with_context(|| format!("captured_prefix_machine at seq {seq}"))?;
            let mut instruction = machine
                .instruction(program, entry.position.pc, entry.position.key)
                .with_context(|| format!("captured_prefix_instruction at seq {seq}"))?;
            ensure!(
                instruction.pc == entry.position.pc
                    && instruction.key == entry.position.key
                    && instruction.opcode == entry.opcode,
                "captured_prefix_entry_mismatch at seq {seq}"
            );
            ensure!(
                instruction
                    .paths
                    .iter()
                    .all(|path| { !matches!(path.exit, Exit::Unfollowed { .. } | Exit::Throw) }),
                "captured_prefix_invalid_exit at seq {seq}: Unfollowed and Throw paths are not complete evidence"
            );

            let successor = prefix.steps.get(seq + 1);
            let next = successor.map(|step| step.entry.position);
            let matching: Vec<_> = instruction
                .paths
                .into_iter()
                .filter(|path| match (next, path.exit.continues_at()) {
                    (Some(expected), Some(actual)) => expected == actual,
                    (None, None) => path.exit == Exit::Return,
                    _ => false,
                })
                .collect();
            if matching.is_empty() {
                if let Some(expected) = next {
                    bail!(
                        "captured_prefix_missing_continuation at seq {seq}: no native path from {} reaches {expected}",
                        entry.position
                    );
                }
                bail!(
                    "captured_prefix_incomplete at seq {seq}: final native instruction does not Return"
                );
            }
            let path = select_witnessed_path(captured, matching, seq)?;
            instruction.paths = vec![path];

            for effect in instruction.effects() {
                effect.visit_terms(&mut |term| {
                    if let super::Term::Closure { pc, key, .. } = term {
                        let entry = Position::new(*pc, *key);
                        if !listing.functions.contains(&entry) {
                            listing.functions.push(entry);
                        }
                    }
                });
            }
            ensure!(
                listing
                    .instructions
                    .insert(instruction.pc, instruction)
                    .is_none(),
                "captured_prefix_duplicate_pc at seq {seq}"
            );
        }

        validate_captured_closure_instructions(&listing)?;
        ensure!(
            listing.failures.is_empty(),
            "captured_prefix_failures: a complete prefix cannot contain failures"
        );
        disassemble::finalize_captured_listing(&mut listing);
        Ok(listing)
    }
}

/// Requires captured instructions only for closures invoked or otherwise reachable during
/// initialization. Data-only closures remain in `listing.functions` with their structural
/// pc/key/parameters/arity, but need no instruction at a non-entry position.
fn validate_captured_closure_instructions(listing: &Listing) -> Result<()> {
    let initialization = installed::initialization(listing);
    for entry in listing.functions.iter().skip(1) {
        if !initialization.contains(&entry.pc) {
            continue;
        }
        let instruction = listing.instructions.get(&entry.pc).with_context(|| {
            format!("captured_prefix_missing_closure: no captured instruction at {entry}")
        })?;
        ensure!(
            instruction.key == entry.key,
            "captured_prefix_missing_closure: captured key mismatch at {entry}"
        );
    }
    Ok(())
}

/// A complete captured VM definition and the session state observed at its entry.
///
/// The definition is assembled by a capture binder, which supplies real AST nodes rather than
/// asking the static extractor to discover them. Its fields remain crate-private until a stable
/// serialized capture schema is available.
pub struct CapturedDefinition<'ast> {
    pub(super) definition: Definition<'ast>,
    pub(super) source_sha256: [u8; 32],
    pub(super) program_sha256: [u8; 32],
    pub(super) entry: CapturedEntry,
    pub(super) path_witness: Option<CapturedPathWitness>,
    pub(super) session: CapturedSession<'ast>,
    pub(super) native_dispatch: Option<NativeDispatch<'ast>>,
}

impl<'ast> CapturedDefinition<'ast> {
    /// Assembles a capture from source-bound definition parts and one atomic session snapshot.
    #[cfg(test)]
    pub(crate) fn from_parts(
        definition: Definition<'ast>,
        source_sha256: [u8; 32],
        program_sha256: [u8; 32],
        entry: CapturedEntry,
        session: CapturedSession<'ast>,
        native_dispatch: Option<NativeDispatch<'ast>>,
    ) -> Self {
        Self::from_parts_with_witness(
            definition,
            source_sha256,
            program_sha256,
            entry,
            None,
            session,
            native_dispatch,
        )
    }

    pub(super) fn from_parts_with_witness(
        definition: Definition<'ast>,
        source_sha256: [u8; 32],
        program_sha256: [u8; 32],
        entry: CapturedEntry,
        path_witness: Option<CapturedPathWitness>,
        session: CapturedSession<'ast>,
        native_dispatch: Option<NativeDispatch<'ast>>,
    ) -> Self {
        Self {
            definition,
            source_sha256,
            program_sha256,
            entry,
            path_witness,
            session,
            native_dispatch,
        }
    }

    pub(crate) fn is_bound_to(&self, script: Script<'_>) -> bool {
        std::ptr::eq(self.definition.script.program, script.program)
    }
}

/// Captured register indices and the instance fields that establish them.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CapturedLayout {
    pub pc_field: String,
    pub key_field: String,
    pub pc: u8,
    pub key: u8,
    pub program: u8,
    pub cells: u8,
    pub special_field: Option<String>,
    pub special: Option<u8>,
    pub mask_field: Option<String>,
}

/// Runtime state observed at the captured entry.
///
/// `registers` contains decoded values returned by the captured register reader, while `tags`
/// contains the parallel raw tag slots. `cells` maps cell indices to their captured values.
/// Optional fields are explicit observations, not values inferred during native construction.
pub struct CapturedSession<'ast> {
    pub(super) members: Members,
    pub(super) handlers: HashMap<u8, Handler<'ast>>,
    pub(super) accessors: Option<Accessors<'ast>>,
    pub(super) writer: Option<&'ast Function<'ast>>,
    pub(super) layout: CapturedLayout,
    pub(super) registers: Vec<(u8, Value<'ast>)>,
    pub(super) tags: HashMap<u8, Value<'ast>>,
    pub(super) cells: HashMap<u32, Value<'ast>>,
    pub(super) state: HashMap<String, Value<'ast>>,
    pub(super) unavailable_fields: HashSet<String>,
    pub(super) unavailable_registers: HashSet<u8>,
    pub(super) register_fields: HashMap<String, Value<'ast>>,
    pub(super) special_value: Option<Value<'ast>>,
    pub(super) bindings: HashMap<Binding<'ast>, Value<'ast>>,
    pub(super) unavailable: HashMap<Binding<'ast>, String>,
    pub(super) fields: HashMap<String, Value<'ast>>,
    pub(super) constructed_fields: HashMap<String, Value<'ast>>,
    pub(super) record_decoder: Option<&'ast Function<'ast>>,
    pub(super) program_key: Option<std::rc::Rc<()>>,
    pub(super) symbol_fields: Vec<(std::rc::Rc<()>, Value<'ast>)>,
}

#[cfg(test)]
mod installation_tests;
#[cfg(test)]
mod tests;
