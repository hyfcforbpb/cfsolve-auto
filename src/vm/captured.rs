//! Source-bound VM structure and runtime state captured together at one dispatch entry.
//!
//! Unlike [`Definition::from_script`](super::machine::Definition::from_script), this
//! representation has no recognizer fallback. Every semantic session field is supplied by the
//! capture. Maps of caches used only to speed up interpretation are initialized empty.

use oxc::ast::ast::Function;

use super::extract::Accessors;
use super::interpret::NativeDispatch;
use super::machine::Definition;
use super::output::CapturedEntry;
use super::registers::Members;
use super::session::Handler;
use super::value::Value;
use super::{HashMap, HashSet};
use crate::js::ast::{Binding, Script};

mod binder;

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
    pub(super) session: CapturedSession<'ast>,
    pub(super) native_dispatch: Option<NativeDispatch<'ast>>,
}

impl<'ast> CapturedDefinition<'ast> {
    /// Assembles a capture from source-bound definition parts and one atomic session snapshot.
    pub(crate) fn from_parts(
        definition: Definition<'ast>,
        source_sha256: [u8; 32],
        program_sha256: [u8; 32],
        entry: CapturedEntry,
        session: CapturedSession<'ast>,
        native_dispatch: Option<NativeDispatch<'ast>>,
    ) -> Self {
        Self {
            definition,
            source_sha256,
            program_sha256,
            entry,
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
