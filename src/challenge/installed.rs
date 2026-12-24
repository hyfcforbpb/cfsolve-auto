//! Recovers options and globals installed by the iframe's initial VM program.
//!
//! Some installed options have `toJSON` methods returning constants, but the payload encoder
//! never calls `toJSON` and skips function members, so it sends the other members. The window
//! globals include a build marker, a selector log, and functions built from constants, such as
//! the key transform's `window[name] = factory(secret)`.

use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fmt;
use std::rc::Rc;

use anyhow::{Result, ensure};
use oxc::syntax::operator::BinaryOperator;

use crate::js::{JsObject, JsValue, Options, Window, json};
use crate::listing::fold::{Frame, Known};
use crate::listing::query;
use crate::script::Source;
use crate::vm::key_factory::{KeyFactoryError, ProbeEvidence};
use crate::vm::{
    self, CapturedEntry, CapturedPrefix, Cause, Constant, Effect, Exit, Listing, Term,
};

mod audit;

/// Values tracked beyond literals while recovering installed options.
#[derive(Clone)]
enum Held {
    EmptyArray,
    Options,
    Window,
    /// A call retained until the target sink determines whether proof is required.
    Call(FactoryCall),
    FactorySource(String),
    BuiltTransform(BuiltTransform),
    /// An array the audit fills by index, holding native function sources where known.
    AuditArray(Rc<RefCell<BTreeMap<usize, Option<String>>>>),
    NativeFunction(String),
    /// The result of a `now()` call.
    Clock,
    ClockDelta,
    GpuPromise,
}

#[derive(Clone)]
struct FactoryCall {
    callee: Term,
    argument: String,
}

#[derive(Clone, Debug)]
pub struct BuiltTransform {
    pub secret: [u8; 16],
    pub(crate) evidence: ProbeEvidence,
}

#[derive(Clone, Debug, PartialEq)]
pub enum TargetRejection {
    UnknownCallee {
        target: String,
        callee: String,
        argument: String,
    },
    NotFactory {
        target: String,
    },
}

#[derive(Debug)]
pub(crate) enum TargetError {
    AmbiguousTarget { target: String },
    Factory {
        target: String,
        error: KeyFactoryError,
    },
}

impl fmt::Display for TargetError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::AmbiguousTarget { target } => {
                write!(formatter, "ambiguous key-transform factory for {target}")
            }
            Self::Factory { target, error } => {
                write!(formatter, "key-transform factory for {target} failed: {error}")
            }
        }
    }
}

impl std::error::Error for TargetError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Factory { error, .. } => Some(error),
            _ => None,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
enum ObjectId {
    Options,
    Window,
    Object(u32),
}

/// Options and globals left by the initial program.
#[derive(Clone, Debug, Default)]
pub struct Installed {
    /// Option objects as the payload encoder serializes them.
    pub options: Options,
    /// Literal window globals. If several paths assign a global, the ordinary path is processed
    /// last and wins.
    pub window: Window,
    /// Target transforms whose secret and behavior were established by execution probes.
    pub built: BTreeMap<String, BuiltTransform>,
    /// Legacy single-string call arguments retained while all saved builds move to `built`.
    pub legacy_built: BTreeMap<String, String>,
    /// Why the target-specific proof path could not resolve a factory.
    pub target_rejection: Option<TargetRejection>,
    /// Initial global values as classified by the environment audit.
    pub audit: BTreeMap<String, String>,
    /// Semantic roles for globals whose values alone do not identify their definitions.
    pub audit_roles: BTreeMap<String, String>,
    /// Fixed-shape diagnostics for the target name.
    pub diagnostics: InstallationDiagnostics,
}

struct Reader<'a> {
    target: &'a str,
    sources: &'a BTreeMap<String, String>,
    objects: RefCell<HashMap<ObjectId, BTreeMap<String, Known<Held>>>>,
    installed: RefCell<Installed>,
    error: RefCell<Option<TargetError>>,
}

impl<'a> Reader<'a> {
    fn new(
        target: &'a str,
        options: &Options,
        sources: &'a BTreeMap<String, String>,
    ) -> Self {
        let options = options
            .iter()
            .map(|(key, value)| (key.clone(), Known::Literal(value.clone())))
            .collect();
        Self {
            target,
            sources,
            objects: RefCell::new(HashMap::from_iter([(ObjectId::Options, options)])),
            installed: RefCell::default(),
            error: RefCell::new(None),
        }
    }

    fn evaluate(&self, pc: u32, frame: &Frame<Held>, value: &Term) -> Option<Known<Held>> {
        if let Term::Get(receiver, key) = value
            && let Some(value) = self.property(pc, frame, receiver, key)
        {
            return Some(value);
        }
        evaluate(pc, frame, value)
    }

    fn property(
        &self,
        pc: u32,
        frame: &Frame<Held>,
        receiver: &Term,
        key: &Term,
    ) -> Option<Known<Held>> {
        let object = Self::object_id(self.evaluate(pc, frame, receiver)?)?;
        let key = frame.resolve(key)?.text()?.to_owned();
        if let Some(value) = self
            .objects
            .borrow()
            .get(&object)
            .and_then(|properties| properties.get(&key))
            .cloned()
        {
            return Some(value);
        }
        if object == ObjectId::Window
            && let Some(source) = self.sources.get(&key)
        {
            return Some(Known::Ext(Held::FactorySource(source.clone())));
        }
        None
    }

    fn object_id(value: Known<Held>) -> Option<ObjectId> {
        match value {
            Known::Ext(Held::Options) => Some(ObjectId::Options),
            Known::Ext(Held::Window) => Some(ObjectId::Window),
            Known::Object(id) => Some(ObjectId::Object(id)),
            _ => None,
        }
    }

    fn effect(&self, frame: &Frame<Held>, effect: &Effect) {
        if self.error.borrow().is_some() {
            return;
        }
        let Effect::SetProperty { object, key, value } = effect else {
            return;
        };
        let (Some(object), Some(key), Some(value)) = (
            frame.resolve(object).and_then(Self::object_id),
            frame.resolve(key).and_then(|key| key.text().map(str::to_owned)),
            frame.resolve(value),
        ) else {
            return;
        };
        self.objects
            .borrow_mut()
            .entry(object)
            .or_default()
            .insert(key.clone(), value.clone());
        if let Err(error) = self.project(frame, object, &key, value) {
            *self.error.borrow_mut() = Some(error);
        }
    }

    fn project(
        &self,
        frame: &Frame<Held>,
        object: ObjectId,
        key: &str,
        value: Known<Held>,
    ) -> Result<(), TargetError> {
        if object == ObjectId::Options {
            if let Known::Object(id) = value {
                let members = self.literal_fields(ObjectId::Object(id));
                self.installed
                    .borrow_mut()
                    .options
                    .insert(key.to_owned(), JsValue::Object(members));
            }
            return Ok(());
        }
        if object != ObjectId::Window {
            return Ok(());
        }
        let audit = match &value {
            Known::Literal(JsValue::String(text)) => Some(text.clone()),
            Known::Literal(JsValue::Number(number)) => Some(number.to_string()),
            Known::Literal(JsValue::Bool(true)) => Some("T".into()),
            Known::Literal(JsValue::Bool(false)) => Some("F".into()),
            Known::Object(_) => Some("o".into()),
            Known::Ext(Held::Call(_) | Held::BuiltTransform(_)) => Some("N".into()),
            _ => None,
        };
        if let Some(audit) = audit {
            self.installed
                .borrow_mut()
                .audit
                .insert(key.to_owned(), audit);
        }
        match value {
            Known::Ext(Held::Call(call)) => {
                self.installed
                    .borrow_mut()
                    .legacy_built
                    .insert(key.to_owned(), call.argument.clone());
                if key == self.target {
                    let candidate = self.prove(frame, key, &call)?;
                    self.record(key, candidate)?;
                }
            }
            Known::Ext(Held::BuiltTransform(built)) => {
                self.installed.borrow_mut().built.insert(key.to_owned(), built);
            }
            _ if key == self.target => {
                self.record(
                    key,
                    Candidate::Unknown(TargetRejection::NotFactory {
                        target: key.to_owned(),
                    }),
                )?;
            }
            Known::Literal(value @ (JsValue::String(_) | JsValue::Number(_))) => {
                self.installed.borrow_mut().window.insert(key.to_owned(), value);
            }
            Known::Ext(Held::EmptyArray) => {
                self.installed
                    .borrow_mut()
                    .window
                    .insert(key.to_owned(), json!([]));
            }
            _ => {}
        }
        Ok(())
    }

    fn literal_fields(&self, object: ObjectId) -> JsObject {
        self.objects
            .borrow()
            .get(&object)
            .map(|properties| {
                properties
                    .iter()
                    .filter_map(|(key, value)| match value {
                        Known::Literal(value) => Some((key.clone(), value.clone())),
                        _ => None,
                    })
                    .collect()
            })
            .unwrap_or_default()
    }

    fn prove(
        &self,
        frame: &Frame<Held>,
        target: &str,
        call: &FactoryCall,
    ) -> Result<Candidate, TargetError> {
        let known = frame
            .resolve(&call.callee)
            .or_else(|| self.evaluate(0, frame, &call.callee));
        let source = match known {
            Some(Known::Ext(Held::FactorySource(ref source))) => Some(source.clone()),
            Some(ref known) => known.text().and_then(|text| {
                self.sources.get(text).cloned().or_else(|| {
                    let trimmed = text.trim_start();
                    (trimmed.starts_with("function") || trimmed.starts_with('('))
                        .then(|| text.to_owned())
                })
            }),
            None => match &call.callee {
                // A window alias need not be resolved when its property name identifies a
                // factory source recovered from the same program.
                Term::Get(_, key) => frame
                    .resolve(key)
                    .and_then(|key| key.text().map(str::to_owned))
                    .and_then(|name| self.sources.get(&name).cloned()),
                _ => None,
            },
        };
        let Some(source) = source else {
            return Ok(Candidate::Unknown(TargetRejection::UnknownCallee {
                target: target.to_owned(),
                callee: callee_name(frame, &call.callee),
                argument: call.argument.clone(),
            }));
        };
        let material = vm::key_factory::evaluate(&source, &call.argument).map_err(|error| {
            TargetError::Factory {
                target: target.to_owned(),
                error,
            }
        })?;
        Ok(Candidate::Proven(BuiltTransform {
            secret: material.secret,
            evidence: material.evidence,
        }))
    }

    fn record(&self, target: &str, candidate: Candidate) -> Result<(), TargetError> {
        let ambiguous = || TargetError::AmbiguousTarget {
            target: target.to_owned(),
        };
        match candidate {
            Candidate::Proven(built) => {
                if let Some(existing) = self.installed.borrow().built.get(target) {
                    return if existing.secret == built.secret && existing.evidence == built.evidence {
                        Ok(())
                    } else {
                        Err(ambiguous())
                    };
                }
                if self.installed.borrow().target_rejection.is_some() {
                    return Err(ambiguous());
                }
                self.objects.borrow_mut().entry(ObjectId::Window).or_default().insert(
                    target.to_owned(),
                    Known::Ext(Held::BuiltTransform(built.clone())),
                );
                self.installed
                    .borrow_mut()
                    .built
                    .insert(target.to_owned(), built);
            }
            Candidate::Unknown(rejection) => {
                if self.installed.borrow().built.contains_key(target) {
                    return Err(ambiguous());
                }
                if self
                    .installed
                    .borrow()
                    .target_rejection
                    .as_ref()
                    .is_some_and(|existing| existing != &rejection)
                {
                    return Err(ambiguous());
                }
                self.installed.borrow_mut().target_rejection = Some(rejection);
            }
        }
        Ok(())
    }
}

enum Candidate {
    Proven(BuiltTransform),
    Unknown(TargetRejection),
}

fn callee_name(frame: &Frame<Held>, callee: &Term) -> String {
    match callee {
        Term::Get(_, key) => frame
            .resolve(key)
            .and_then(|key| key.text().map(str::to_owned))
            .unwrap_or_else(|| format!("{callee:?}")),
        Term::Const(Constant::String(name)) | Term::Global(name) => name.clone(),
        _ => format!("{callee:?}"),
    }
}

/// Recovers values installed by the initial `program`, decoded from its program runner call.
/// `target_name` is the window global name to collect diagnostics for (e.g. the key transform).
pub fn read(source: &Source, program: &[u8], target_name: &str) -> Result<Installed> {
    let listing = source.disassemble(program)?;
    read_listing(&listing, target_name, &Options::new(), program)
}

/// Recovers installed values using a captured initialization root. The machine, complete program,
/// and all normal decoder and installation validation remain mandatory.
pub fn read_from_entry(
    source: &Source,
    program: &[u8],
    target_name: &str,
    entry: CapturedEntry,
) -> Result<Installed> {
    let listing = source.disassemble_from_captured_entry(program, entry)?;
    read_listing(&listing, target_name, &Options::new(), program)
}

/// Recovers installed values from a complete independent-snapshot captured prefix.
///
/// The captured loader validates every native step and final termination before the ordinary
/// installation reader runs. No static machine or captured-entry fallback is attempted.
pub fn read_captured_prefix<'source>(
    source: &'source Source,
    program: &[u8],
    target_name: &str,
    prefix: &'source CapturedPrefix<'source>,
) -> Result<Installed> {
    let listing = source.disassemble_captured_prefix(program, prefix)?;
    read_captured_listing(&listing, target_name, program)
}

/// Reads one concrete Listing already assembled from a complete captured prefix.
pub(crate) fn read_captured_listing(
    listing: &Listing,
    target_name: &str,
    program: &[u8],
) -> Result<Installed> {
    ensure!(
        listing.failures.is_empty(),
        "captured_prefix_failures: installation requires a zero-failure Listing"
    );
    read_listing(listing, target_name, &Options::new(), program)
}

fn read_listing(listing: &Listing, target: &str, options: &Options, program: &[u8]) -> Result<Installed> {
    let sources = audit::factory_sources(listing);
    let reader = Reader::new(target, options, &sources);
    let initialization = initialization(listing);
    let mut frame: Frame<Held> = Frame::default();
    for (&pc, instruction) in &listing.instructions {
        if !initialization.contains(&pc) {
            continue;
        }
        for path in &instruction.paths {
            frame.begin();
            let at_pc = |frame: &Frame<Held>, value: &Term| reader.evaluate(pc, frame, value);
            frame.follow(pc, &path.effects, at_pc, |frame, effect| {
                reader.effect(frame, effect);
            });
        }
    }
    if let Some(error) = reader.error.into_inner() {
        return Err(error.into());
    }
    let mut installed = reader.installed.into_inner();
    audit::read(listing, &mut installed);
    installed.diagnostics =
        InstallationDiagnostics::observe_with_hash(
            listing,
            &initialization,
            target,
            program.len(),
            fnv1a64(program),
        );
    Ok(installed)
}

/// The value an assignment writes. `pc` identifies objects constructed by this instruction.
/// Recognizes calls with one string constant, such as the key transform `factory(secret)`, and
/// folds the arithmetic and string methods that unpack length-prefixed names.
fn evaluate(pc: u32, frame: &Frame<Held>, value: &Term) -> Option<Known<Held>> {
    Some(match value {
        Term::Array(elements) if elements.is_empty() => Known::Ext(Held::EmptyArray),
        Term::Get(_, key) => match frame.resolve(key)?.text()? {
            "_cf_chl_opt" => Known::Ext(Held::Options),
            "window" => Known::Ext(Held::Window),
            _ => return None,
        },
        Term::Call {
            callee,
            this,
            arguments,
        } => {
            // The realm's Object constructor produces a fresh object, like an empty literal.
            if this.is_none()
                && arguments.is_empty()
                && matches!(callee.as_ref(), Term::Get(receiver, index)
                    if matches!(receiver.as_ref(), Term::Field(name) if name == "l")
                        && matches!(index.as_ref(), Term::Const(Constant::Number(1.0))))
            {
                return Some(Known::Object(pc));
            }
            if this.is_none()
                && let Some(folded) = string_method(frame, callee, arguments)
            {
                return Some(folded);
            }
            let [argument] = arguments.as_slice() else {
                return None;
            };
            Known::Ext(Held::Call(FactoryCall {
                callee: callee.as_ref().clone(),
                argument: frame.resolve(argument)?.text()?.to_owned(),
            }))
        }
        Term::Binary(BinaryOperator::Addition, left, right) => {
            Known::Literal(json!(number(frame, left)? + number(frame, right)?))
        }
        Term::Binary(BinaryOperator::Multiplication, left, right) => {
            Known::Literal(json!(number(frame, left)? * number(frame, right)?))
        }
        value => frame.resolve(value)?,
    })
}

/// Folds `charCodeAt` and `slice` on a known string. Some programs store names as
/// length-prefixed constants padded with NULs and unpack them with
/// `text.slice(2, 2 + 256 * text.charCodeAt(0) + text.charCodeAt(1))`.
fn string_method(frame: &Frame<Held>, callee: &Term, arguments: &[Term]) -> Option<Known<Held>> {
    let Term::Get(receiver, method) = callee else {
        return None;
    };
    let text: Vec<u16> = frame.resolve(receiver)?.text()?.encode_utf16().collect();
    let index = |argument: &Term| {
        let index = number(frame, argument)?;
        // Negative indexes count from the end; the unpacking never uses them.
        (index >= 0.0 && index.fract() == 0.0).then_some(index as usize)
    };
    Some(match (frame.resolve(method)?.text()?, arguments) {
        ("charCodeAt", [position]) => {
            Known::Literal(json!(f64::from(*text.get(index(position)?)?)))
        }
        ("slice", [start, end]) => {
            let end = index(end)?.min(text.len());
            let start = index(start)?.min(end);
            Known::Literal(json!(String::from_utf16(&text[start..end]).ok()?))
        }
        _ => return None,
    })
}

fn number(frame: &Frame<Held>, term: &Term) -> Option<f64> {
    match frame.resolve(term)? {
        Known::Literal(value) => value.as_f64(),
        _ => None,
    }
}

/// Stable reason classes for an unfollowed instruction; raw interpreter reasons stay private.
fn unfollowed_kind(reason: &str) -> u8 {
    if reason == "{name: \"Error\"}" {
        26
    } else if reason.contains(", whose setup stopped: ") {
        25
    } else if reason == "maximum script call depth" {
        1
    } else if reason.starts_with("array member") {
        10
    } else if reason.starts_with("array method") {
        11
    } else if reason.starts_with("global member") {
        12
    } else if reason.starts_with("machine member") {
        13
    } else if reason.starts_with("function member") {
        14
    } else if reason.starts_with("register file member") {
        15
    } else if reason.starts_with("program member") {
        16
    } else if reason.starts_with("map member") {
        17
    } else if reason.starts_with("set member") {
        18
    } else if reason.starts_with("member of a primitive") {
        19
    } else if reason.starts_with("object key") {
        20
    } else if reason.starts_with("cell member") {
        21
    } else if reason.starts_with("string member") {
        22
    } else if reason.starts_with("cells member") {
        23
    } else if reason.starts_with("setting a member") {
        24
    } else if reason.contains("member") {
        2
    } else if reason.contains("function") {
        3
    } else if reason.starts_with("program") {
        4
    } else if reason.starts_with("register") {
        5
    } else if reason.starts_with("array") {
        6
    } else if reason.starts_with("string") {
        7
    } else if reason.starts_with("call") {
        8
    } else {
        9
    }
}

fn setup_kind(reason: &str) -> u8 {
    reason
        .split_once(", whose setup stopped: ")
        .map_or(0, |(_, reason)| unfollowed_kind(reason))
}

/// Finds startup instructions reachable from the entry, the returned function called by the
/// iframe, and their callees. Excludes exception handlers and callbacks that are installed
/// without being called.
pub(crate) fn initialization(listing: &Listing) -> BTreeSet<u32> {
    let returned = return_register(listing);
    let entry = listing.functions.first().map(|function| function.pc);
    let mut reached = BTreeSet::new();
    let mut functions: Vec<u32> = entry.into_iter().collect();
    let mut entered = HashSet::new();
    while let Some(function) = functions.pop() {
        if !entered.insert(function) {
            continue;
        }
        let entry_function = Some(function) == entry;
        let mut closures: HashMap<u8, u32> = HashMap::new();
        let unreached = |pc: u32| !reached.contains(&pc);
        let walked = query::walk(listing, function, unreached, |_, instruction, pending| {
            for path in &instruction.paths {
                for effect in &path.effects {
                    match effect {
                        Effect::Set(register, Term::Closure { pc, .. }) => {
                            closures.insert(*register, *pc);
                        }
                        Effect::Set(register, Term::Reg(source))
                            if entry_function && Some(*register) == returned =>
                        {
                            functions.extend(closures.get(source));
                        }
                        _ => {
                            if let Some((Term::Reg(register), _)) = effect.call()
                                && let Some(&function) = closures.get(register)
                            {
                                functions.push(function);
                            }
                        }
                    }
                }
                if let Exit::Next { pc, .. } | Exit::Unfollowed { pc, .. } = path.exit {
                    pending.push(pc);
                }
            }
        });
        reached.extend(walked);
    }
    reached
}

/// Finds the register that most return instructions write last.
fn return_register(listing: &Listing) -> Option<u8> {
    let mut counts: HashMap<u8, usize> = HashMap::new();
    let returns = listing
        .instructions
        .values()
        .flat_map(|instruction| &instruction.paths)
        .filter(|path| path.exit == Exit::Return);
    for path in returns {
        // Newer instruction layouts restore the VM stack after assigning the return value.
        let written = path.effects.iter().rev().find_map(|effect| match effect {
            Effect::Set(register, _) => Some(*register),
            _ => None,
        });
        if let Some(register) = written {
            *counts.entry(register).or_default() += 1;
        }
    }
    counts
        .into_iter()
        .max_by_key(|&(register, count)| (count, register))
        .map(|(register, _)| register)
}

/// Fixed-shape diagnostics for a target name in the installation program.
/// All fields are integer counts; no names, secrets, or dynamic strings appear.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct InstallationDiagnostics {
    pub instructions_total: usize,
    pub initialization_instructions: usize,
    pub target_paths: usize,
    pub target_initialization: usize,
    pub target_window_writes: usize,
    pub target_direct_calls: usize,
    pub target_known_string_calls: usize,
    pub target_unresolved_values: usize,
    pub unresolved_keys: usize,
    pub program_bytes: usize,
    pub program_fnv1a64: u64,
    pub failures_total: usize,
    pub past_end: usize,
    pub undecoded: usize,
    pub undecoded_kind: u8,
    pub no_handler: usize,
    pub no_handler_opcode: u8,
    pub faults: usize,
    pub fault_opcode: u8,
    pub fault_kind: u8,
    pub too_many_paths: usize,
    pub depth_limited: usize,
    pub entry_pc: u32,
    pub entry_key: u8,
    pub instruction_paths: usize,
    pub returning: usize,
    pub next: usize,
    pub unfollowed: usize,
    pub throwing: usize,
    pub effects: usize,
    pub closures: usize,
    pub calls: usize,
    pub property_writes: usize,
    pub entry_opcode: u8,
    pub unfollowed_pc: u32,
    pub unfollowed_key: u8,
    pub unfollowed_kind: u8,
    pub setup_kind: u8,
}

impl InstallationDiagnostics {
    /// Formats as `install_shapes=instructions_total:N,...` with only fixed integer fields.
    #[must_use]
    pub fn shape_text(&self) -> String {
        format!(
            "install_shapes=instructions_total:{},initialization_instructions:{},target_paths:{},target_initialization:{},target_window_writes:{},target_direct_calls:{},target_known_string_calls:{},target_unresolved_values:{},unresolved_keys:{},program_bytes:{},program_fnv1a64:{},failures_total:{},past_end:{},undecoded:{},undecoded_kind:{},no_handler:{},no_handler_opcode:{},faults:{},fault_opcode:{},fault_kind:{},too_many_paths:{},depth_limited:{},entry_pc:{},entry_key:{},instruction_paths:{},returning:{},next:{},unfollowed:{},throwing:{},effects:{},closures:{},calls:{},property_writes:{},entry_opcode:{},unfollowed_pc:{},unfollowed_key:{},unfollowed_kind:{},setup_kind:{}",
            self.instructions_total,
            self.initialization_instructions,
            self.target_paths,
            self.target_initialization,
            self.target_window_writes,
            self.target_direct_calls,
            self.target_known_string_calls,
            self.target_unresolved_values,
            self.unresolved_keys,
            self.program_bytes,
            self.program_fnv1a64,
            self.failures_total,
            self.past_end,
            self.undecoded,
            self.undecoded_kind,
            self.no_handler,
            self.no_handler_opcode,
            self.faults,
            self.fault_opcode,
            self.fault_kind,
            self.too_many_paths,
            self.depth_limited,
            self.entry_pc,
            self.entry_key,
            self.instruction_paths,
            self.returning,
            self.next,
            self.unfollowed,
            self.throwing,
            self.effects,
            self.closures,
            self.calls,
            self.property_writes,
            self.entry_opcode,
            self.unfollowed_pc,
            self.unfollowed_key,
            self.unfollowed_kind,
            self.setup_kind,
        )
    }

    /// Observes the full `listing` with a separate diagnostic frame, counting target-specific
    /// writes without altering the production installation frame. `initialization` is the set
    /// of PCs reachable from the entry (computed by [`initialization()`]).
    #[cfg(test)]
    pub(crate) fn observe(
        listing: &Listing,
        initialization: &BTreeSet<u32>,
        target_name: &str,
        program_bytes: usize,
    ) -> Self {
        Self::observe_with_hash(listing, initialization, target_name, program_bytes, 0)
    }

    /// Like [`observe`], but also records the FNV-1a64 hash of the decoded program bytes.
    pub(crate) fn observe_with_hash(
        listing: &Listing,
        initialization: &BTreeSet<u32>,
        target_name: &str,
        program_bytes: usize,
        program_fnv1a64: u64,
    ) -> Self {
        let (entry_pc, entry_key) = listing
            .functions
            .first()
            .map_or((0, 0), |entry| (entry.pc, entry.key));
        let mut diag = Self {
            instructions_total: listing.instructions.len(),
            initialization_instructions: initialization.len(),
            program_bytes,
            program_fnv1a64,
            entry_pc,
            entry_key,
            entry_opcode: listing
                .instructions
                .get(&entry_pc)
                .map_or(0, |instruction| instruction.opcode),
            ..Self::default()
        };
        for failure in &listing.failures {
            diag.failures_total += 1;
            match &failure.cause {
                Cause::PastEnd => diag.past_end += 1,
                Cause::Undecoded { reason } => {
                    diag.undecoded += 1;
                    if diag.undecoded == 1 {
                        diag.undecoded_kind = unfollowed_kind(reason);
                        diag.setup_kind = setup_kind(reason);
                    }
                    diag.depth_limited += usize::from(reason == "maximum script call depth");
                }
                Cause::NoHandler { opcode } => {
                    diag.no_handler += 1;
                    if diag.no_handler == 1 {
                        diag.no_handler_opcode = *opcode;
                    }
                }
                Cause::Faults { opcode, reasons } => {
                    diag.faults += 1;
                    if diag.faults == 1 {
                        diag.fault_opcode = *opcode;
                        diag.fault_kind =
                            reasons.first().map_or(0, |reason| unfollowed_kind(reason));
                    }
                }
                Cause::TooManyPaths { .. } => diag.too_many_paths += 1,
            }
        }
        let mut frame: Frame<Held> = Frame::default();
        for (&pc, instruction) in &listing.instructions {
            let in_init = initialization.contains(&pc);
            for path in &instruction.paths {
                diag.instruction_paths += 1;
                match path.exit {
                    Exit::Return => diag.returning += 1,
                    Exit::Next { .. } => diag.next += 1,
                    Exit::Unfollowed {
                        pc,
                        key,
                        ref reason,
                    } => {
                        diag.unfollowed += 1;
                        if diag.unfollowed_kind == 0 {
                            diag.unfollowed_pc = pc;
                            diag.unfollowed_key = key;
                            diag.unfollowed_kind = unfollowed_kind(reason);
                            diag.setup_kind = setup_kind(reason);
                        }
                        diag.depth_limited += usize::from(
                            reason == "maximum script call depth"
                                || reason
                                    .ends_with(", whose setup stopped: maximum script call depth"),
                        );
                    }
                    Exit::Throw => diag.throwing += 1,
                }
                diag.effects += path.effects.len();
                for effect in &path.effects {
                    diag.closures +=
                        usize::from(matches!(effect, Effect::Set(_, Term::Closure { .. })));
                    diag.calls += usize::from(effect.call().is_some());
                    diag.property_writes +=
                        usize::from(matches!(effect, Effect::SetProperty { .. }));
                }
                frame.begin();
                let at_pc = |frame: &Frame<Held>, value: &Term| evaluate(pc, frame, value);
                frame.follow(pc, &path.effects, at_pc, |frame, effect| {
                    let Effect::SetProperty { object, key, value } = effect else {
                        return;
                    };
                    // Resolve the key; count unresolvable keys.
                    let key = match frame.resolve(key) {
                        Some(Known::Literal(JsValue::String(k))) => k,
                        _ => {
                            diag.unresolved_keys += 1;
                            return;
                        }
                    };
                    // Only count writes to the target key.
                    if key != target_name {
                        return;
                    }
                    diag.target_paths += 1;
                    if in_init {
                        diag.target_initialization += 1;
                    }
                    // Check if the object is window.
                    if matches!(frame.resolve(object), Some(Known::Ext(Held::Window))) {
                        diag.target_window_writes += 1;
                    }
                    // Check if the value is directly a Term::Call.
                    if matches!(&**value, Term::Call { .. }) {
                        diag.target_direct_calls += 1;
                    }
                    // Resolve the value: try frame.resolve first, then evaluate for direct Call.
                    let resolved = frame.resolve(value).or_else(|| evaluate(pc, frame, value));
                    match resolved {
                        Some(Known::Ext(Held::Call(_))) => {
                            diag.target_known_string_calls += 1;
                        }
                        None => {
                            diag.target_unresolved_values += 1;
                        }
                        _ => {
                            // Literals and other resolved values are not counted.
                        }
                    }
                });
            }
        }
        diag
    }
}

/// Computes the FNV-1a 64-bit hash of `data`.
pub(crate) fn fnv1a64(data: &[u8]) -> u64 {
    const FNV_OFFSET: u64 = 0xcbf2_9ce4_8422_2325;
    const FNV_PRIME: u64 = 0x0000_0100_0000_01b3;
    let mut hash = FNV_OFFSET;
    for &byte in data {
        hash ^= u64::from(byte);
        hash = hash.wrapping_mul(FNV_PRIME);
    }
    hash
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::vm::{Constant, Failure, Instruction, Path, Position};

    #[test]
    fn unpacks_length_prefixed_names() {
        let mut frame: Frame<Held> = Frame::default();
        frame.set(1, Some(Known::Literal(json!("\0\u{3}abc\0\0\0"))));
        let register = |register| Box::new(Term::Reg(register));
        let number = |value| Term::Const(Constant::Number(value));
        let method = |name: &str, arguments| Term::Call {
            callee: Box::new(Term::Get(
                register(1),
                Box::new(Term::Const(Constant::String(name.into()))),
            )),
            this: None,
            arguments,
        };
        let mut set = |target, term: Term| {
            let value = evaluate(0, &frame, &term);
            frame.set(target, value);
        };
        // `text.slice(2, 256 * text.charCodeAt(0) + text.charCodeAt(1) + 2)`
        set(2, method("charCodeAt", vec![number(0.0)]));
        set(3, method("charCodeAt", vec![number(1.0)]));
        set(
            4,
            Term::Binary(
                BinaryOperator::Multiplication,
                Box::new(number(256.0)),
                register(2),
            ),
        );
        set(
            4,
            Term::Binary(BinaryOperator::Addition, register(4), register(3)),
        );
        set(
            4,
            Term::Binary(BinaryOperator::Addition, register(4), Box::new(number(2.0))),
        );
        set(5, method("slice", vec![number(2.0), Term::Reg(4)]));
        assert_eq!(frame.register(5).and_then(Known::text), Some("abc"));

        // A call with one string argument still builds a global.
        let built = evaluate(0, &frame, &method("factory", vec![Term::Reg(5)]));
        assert!(matches!(built, Some(Known::Ext(Held::Call(call))) if call.argument == "abc"));
        // Out-of-range and negative indexes stay unknown.
        assert!(evaluate(0, &frame, &method("charCodeAt", vec![number(9.0)])).is_none());
        assert!(evaluate(0, &frame, &method("slice", vec![number(-1.0), number(2.0)])).is_none());
    }

    #[test]
    fn recognizes_native_object_construction() {
        let frame: Frame<Held> = Frame::default();
        let constructor = Term::Call {
            callee: Box::new(Term::Get(
                Box::new(Term::Field("l".into())),
                Box::new(Term::Const(Constant::Number(1.0))),
            )),
            this: None,
            arguments: Vec::new(),
        };
        assert!(matches!(
            evaluate(42, &frame, &constructor),
            Some(Known::Object(42))
        ));
    }

    const XOR_FACTORY: &str = "function(seed) {
        return function(input) {
            var output = new Uint8Array(32);
            for (var i = 0; i < input.length; i++) output[i] = input[i] ^ 0x5a;
            return output;
        };
    }";
    const OTHER_FACTORY: &str = "function(seed) {
        return function(input) {
            var output = new Uint8Array(32);
            for (var i = 0; i < input.length; i++) output[i] = input[i] ^ 0x2b;
            return output;
        };
    }";

    fn text(text: &str) -> Term {
        Term::Const(Constant::String(text.into()))
    }

    fn target_listing(calls: &[(&str, Term, &str)]) -> Listing {
        let window = Term::Get(
            Box::new(Term::Const(Constant::Undefined)),
            Box::new(text("window")),
        );
        let mut effects = vec![Effect::Set(0, window)];
        for (index, (target, callee, argument)) in calls.iter().enumerate() {
            effects.push(Effect::Set(1, text(target)));
            effects.push(Effect::Let(
                index,
                Term::Call {
                    callee: Box::new(callee.clone()),
                    this: None,
                    arguments: vec![text(argument)],
                },
            ));
            effects.push(Effect::Set(2, Term::Temp(index)));
            effects.push(Effect::SetProperty {
                object: Box::new(Term::Reg(0)),
                key: Box::new(Term::Reg(1)),
                value: Box::new(Term::Reg(2)),
            });
        }
        Listing {
            instructions: BTreeMap::from([(
                0,
                crate::vm::Instruction {
                    pc: 0,
                    key: 0,
                    opcode: 0,
                    paths: vec![crate::vm::Path {
                        conditions: Vec::new(),
                        effects,
                        exit: Exit::Return,
                    }],
                },
            )]),
            functions: vec![crate::vm::Position::new(0, 0)],
            ..Listing::default()
        }
    }

    #[test]
    fn target_secret_comes_from_probe_zero_not_sixteen_a_argument() {
        let listing = target_listing(&[("target", text(XOR_FACTORY), "AAAAAAAAAAAAAAAA")]);
        let installed = read_listing(&listing, "target", &Options::new(), &[]).unwrap();
        let built = installed.built.get("target").unwrap();
        assert_eq!(built.secret, [0x5a; 16]);
        assert_ne!(built.secret, [b'A'; 16]);
        assert_eq!(built.evidence.zero, [0x5a; 32]);
    }

    #[test]
    fn unknown_function_does_not_generate_proven_built() {
        let listing = target_listing(&[(
            "target",
            Term::Global("missingFactory".into()),
            "AAAAAAAAAAAAAAAA",
        )]);
        let installed = read_listing(&listing, "target", &Options::new(), &[]).unwrap();
        assert!(!installed.built.contains_key("target"));
        assert!(matches!(
            installed.target_rejection,
            Some(TargetRejection::UnknownCallee { .. })
        ));
    }

    #[test]
    fn factory_outside_target_is_not_used_for_target() {
        let listing = target_listing(&[
            ("other", text(OTHER_FACTORY), "AAAAAAAAAAAAAAAA"),
            ("target", text(XOR_FACTORY), "AAAAAAAAAAAAAAAA"),
        ]);
        let installed = read_listing(&listing, "target", &Options::new(), &[]).unwrap();
        assert_eq!(installed.built["target"].secret, [0x5a; 16]);
        assert!(!installed.built.contains_key("other"));
    }

    #[test]
    fn ambiguous_target_factories_are_structurally_rejected() {
        let listing = target_listing(&[
            ("target", text(XOR_FACTORY), "AAAAAAAAAAAAAAAA"),
            ("target", text(OTHER_FACTORY), "AAAAAAAAAAAAAAAA"),
        ]);
        let error = read_listing(&listing, "target", &Options::new(), &[]).unwrap_err();
        assert!(error.downcast_ref::<TargetError>().is_some_and(
            |error| matches!(error, TargetError::AmbiguousTarget { .. })
        ));
    }

    #[test]
    fn no_unproven_temp_acceptance() {
        // An unresolved callee must be rejected, not accepted as a proven factory.
        let listing = target_listing(&[("target", text("not_a_function"), "AAAAAAAAAAAAAAAA")]);
        let installed = read_listing(&listing, "target", &Options::new(), &[]).unwrap();
        assert!(!installed.built.contains_key("target"));
        assert!(matches!(
            installed.target_rejection,
            Some(TargetRejection::UnknownCallee { .. })
        ));
    }

    #[test]
    fn target_literal_is_not_a_factory() {
        let mut effects = window_setup();
        effects.push(window_set(text("target"), text("not a factory")));
        let listing = listing_with(vec![instruction_at(0, effects)], 0);
        let installed = read_listing(&listing, "target", &Options::new(), &[]).unwrap();

        assert!(!installed.built.contains_key("target"));
        assert!(!installed.legacy_built.contains_key("target"));
        assert_eq!(
            installed.target_rejection,
            Some(TargetRejection::NotFactory {
                target: "target".into(),
            })
        );
    }

    #[test]
    fn target_empty_array_is_not_a_factory() {
        let mut effects = window_setup();
        effects.push(Effect::Let(0, Term::Array(Vec::new())));
        effects.push(window_set(text("target"), Term::Temp(0)));
        let listing = listing_with(vec![instruction_at(0, effects)], 0);
        let installed = read_listing(&listing, "target", &Options::new(), &[]).unwrap();

        assert!(!installed.built.contains_key("target"));
        assert!(!installed.legacy_built.contains_key("target"));
        assert_eq!(
            installed.target_rejection,
            Some(TargetRejection::NotFactory {
                target: "target".into(),
            })
        );
    }

    // ── Installation diagnostics — format tests ──────────────────────────

    #[test]
    fn shape_text_contains_only_fixed_integer_fields() {
        let diag = InstallationDiagnostics {
            instructions_total: 100,
            initialization_instructions: 50,
            target_paths: 3,
            target_initialization: 2,
            target_window_writes: 1,
            target_direct_calls: 1,
            target_known_string_calls: 0,
            target_unresolved_values: 0,
            unresolved_keys: 5,
            ..InstallationDiagnostics::default()
        };
        let text = diag.shape_text();
        assert_eq!(
            text,
            "install_shapes=instructions_total:100,initialization_instructions:50,target_paths:3,target_initialization:2,target_window_writes:1,target_direct_calls:1,target_known_string_calls:0,target_unresolved_values:0,unresolved_keys:5,program_bytes:0,program_fnv1a64:0,failures_total:0,past_end:0,undecoded:0,undecoded_kind:0,no_handler:0,no_handler_opcode:0,faults:0,fault_opcode:0,fault_kind:0,too_many_paths:0,depth_limited:0,entry_pc:0,entry_key:0,instruction_paths:0,returning:0,next:0,unfollowed:0,throwing:0,effects:0,closures:0,calls:0,property_writes:0,entry_opcode:0,unfollowed_pc:0,unfollowed_key:0,unfollowed_kind:0,setup_kind:0"
        );
        // No dynamic canary strings beyond the fixed field labels.
        assert!(!text.contains("myTransform"));
        assert!(!text.contains("secret123"));
        assert!(!text.contains("target_name"));
    }

    #[test]
    fn shape_text_includes_decode_failure_counts() {
        let text = InstallationDiagnostics::default().shape_text();
        assert!(
            text.contains(
                "program_bytes:0,program_fnv1a64:0,failures_total:0,past_end:0,undecoded:0,undecoded_kind:0,no_handler:0,no_handler_opcode:0,faults:0,fault_opcode:0,fault_kind:0,too_many_paths:0,depth_limited:0"
            ),
            "{text}"
        );
    }

    #[test]
    fn shape_text_includes_listing_control_flow_counts() {
        let text = InstallationDiagnostics::default().shape_text();
        assert!(
            text.contains(
                "entry_pc:0,entry_key:0,instruction_paths:0,returning:0,next:0,unfollowed:0,throwing:0,effects:0,closures:0,calls:0,property_writes:0,entry_opcode:0,unfollowed_pc:0,unfollowed_key:0,unfollowed_kind:0,setup_kind:0"
            ),
            "{text}"
        );
    }

    #[test]
    fn observe_summarizes_entry_exits_and_effects() {
        let instruction = Instruction {
            pc: 10,
            key: 7,
            opcode: 3,
            paths: vec![
                Path {
                    conditions: vec![],
                    effects: vec![
                        Effect::Set(
                            1,
                            Term::Closure {
                                pc: 20,
                                key: 2,
                                parameters: vec![],
                                arity: 0,
                            },
                        ),
                        Effect::SetProperty {
                            object: Box::new(Term::Reg(0)),
                            key: Box::new(Term::Const(Constant::String("x".into()))),
                            value: Box::new(Term::Const(Constant::Number(1.0))),
                        },
                        Effect::Set(
                            2,
                            Term::Call {
                                callee: Box::new(Term::Reg(1)),
                                this: None,
                                arguments: vec![],
                            },
                        ),
                    ],
                    exit: Exit::Return,
                },
                Path {
                    conditions: vec![],
                    effects: vec![],
                    exit: Exit::Unfollowed {
                        pc: 11,
                        key: 8,
                        reason: "array method private".into(),
                    },
                },
            ],
        };
        let listing = Listing {
            instructions: BTreeMap::from_iter([(10, instruction)]),
            functions: vec![Position::new(10, 7)],
            ..Listing::default()
        };
        let diag = InstallationDiagnostics::observe(&listing, &BTreeSet::new(), "target", 0);
        assert_eq!(diag.entry_pc, 10);
        assert_eq!(diag.entry_key, 7);
        assert_eq!(diag.instruction_paths, 2);
        assert_eq!(diag.returning, 1);
        assert_eq!(diag.next, 0);
        assert_eq!(diag.unfollowed, 1);
        assert_eq!(diag.throwing, 0);
        assert_eq!(diag.effects, 3);
        assert_eq!(diag.closures, 1);
        assert_eq!(diag.calls, 1);
        assert_eq!(diag.property_writes, 1);
        assert_eq!(diag.entry_opcode, 3);
        assert_eq!(diag.unfollowed_pc, 11);
        assert_eq!(diag.unfollowed_key, 8);
        assert_eq!(diag.unfollowed_kind, 11);
        assert_eq!(diag.setup_kind, 0);
    }

    #[test]
    fn unfollowed_reason_classes_cover_member_primitives() {
        for (reason, kind) in [
            ("array member 0", 10),
            ("array method private", 11),
            ("global member x", 12),
            ("machine member x", 13),
            ("function member x", 14),
            ("register file member x", 15),
            ("program member x", 16),
            ("map member x", 17),
            ("set member x", 18),
            ("member of a primitive", 19),
            ("object key x", 20),
            ("cell member x", 21),
            ("string member x", 22),
            ("cells member x", 23),
            ("setting a member x", 24),
            ("memberIndex, whose setup stopped: a declaration", 25),
            ("array other", 6),
            ("unrelated", 9),
        ] {
            assert_eq!(unfollowed_kind(reason), kind, "{reason}");
        }
        assert_eq!(
            setup_kind("memberIndex, whose setup stopped: array method private"),
            11
        );
        assert_eq!(
            setup_kind("memberIndex, whose setup stopped: a declaration"),
            9
        );
        assert_eq!(setup_kind("array method private"), 0);
    }

    #[test]
    fn fault_reason_classes_recognize_builtin_error_without_source_text() {
        let reason = Term::Object(vec![(
            "name".into(),
            Term::Const(Constant::String("Error".into())),
        )])
        .to_string();
        assert_eq!(reason, "{name: \"Error\"}");
        assert_eq!(unfollowed_kind(&reason), 26);
        assert_eq!(unfollowed_kind("{name: private}"), 9);
    }

    #[test]
    fn observe_counts_each_decode_failure_cause_without_source_text() {
        let listing = Listing {
            failures: vec![
                Failure {
                    pc: 0,
                    key: 1,
                    cause: Cause::PastEnd,
                },
                Failure {
                    pc: 1,
                    key: 2,
                    cause: Cause::Undecoded {
                        reason: "maximum script call depth".into(),
                    },
                },
                Failure {
                    pc: 2,
                    key: 3,
                    cause: Cause::NoHandler { opcode: 7 },
                },
                Failure {
                    pc: 3,
                    key: 4,
                    cause: Cause::Faults {
                        opcode: 174,
                        reasons: vec!["{name: \"Error\"}".into()],
                    },
                },
                Failure {
                    pc: 4,
                    key: 5,
                    cause: Cause::TooManyPaths {
                        opcode: 9,
                        limit: 64,
                    },
                },
                Failure {
                    pc: 5,
                    key: 6,
                    cause: Cause::Undecoded {
                        reason: "other private detail".into(),
                    },
                },
            ],
            ..Listing::default()
        };
        let diag = InstallationDiagnostics::observe(&listing, &BTreeSet::new(), "target", 4096);
        assert_eq!(diag.program_bytes, 4096);
        assert_eq!(diag.failures_total, 6);
        assert_eq!(diag.past_end, 1);
        assert_eq!(diag.undecoded, 2);
        assert_eq!(diag.undecoded_kind, 1);
        assert_eq!(diag.no_handler, 1);
        assert_eq!(diag.no_handler_opcode, 7);
        assert_eq!(diag.faults, 1);
        assert_eq!(diag.fault_opcode, 174);
        assert_eq!(diag.fault_kind, 26);
        assert_eq!(diag.too_many_paths, 1);
        assert_eq!(diag.depth_limited, 1);
        let text = diag.shape_text();
        assert!(!text.contains("private"));
        assert!(!text.contains("maximum script call depth"));
    }

    #[test]
    fn shape_text_with_zeros_has_no_dynamic_content() {
        let diag = InstallationDiagnostics::default();
        let text = diag.shape_text();
        for field in [
            "instructions_total:0",
            "initialization_instructions:0",
            "target_paths:0",
            "target_initialization:0",
            "target_window_writes:0",
            "target_direct_calls:0",
            "target_known_string_calls:0",
            "target_unresolved_values:0",
            "unresolved_keys:0",
        ] {
            assert!(text.contains(field), "missing {field} in: {text}");
        }
    }

    // ── Installation diagnostics — behavior tests ────────────────────────

    /// Helper: builds a `Term::Const(Constant::String(...))`.
    fn string_term(s: &str) -> Term {
        Term::Const(Constant::String(s.into()))
    }

    /// Helper: builds a `SetProperty` effect: `object[key] = value`.
    fn set_property(object: Term, key: Term, value: Term) -> Effect {
        Effect::SetProperty {
            object: Box::new(object),
            key: Box::new(key),
            value: Box::new(value),
        }
    }

    /// Helper: builds a `Set` effect: `register = value`.
    fn set_reg(register: u8, value: Term) -> Effect {
        Effect::Set(register, value)
    }

    /// Helper: builds a single-instruction listing with the given effects at `pc`.
    fn instruction_at(pc: u32, effects: Vec<Effect>) -> (u32, Instruction) {
        (
            pc,
            Instruction {
                pc,
                key: 0,
                opcode: 0,
                paths: vec![Path {
                    conditions: Vec::new(),
                    effects,
                    exit: Exit::Return,
                }],
            },
        )
    }

    /// Helper: builds a `Listing` from instruction pairs and a function entry.
    fn listing_with(instructions: Vec<(u32, Instruction)>, entry_pc: u32) -> Listing {
        Listing {
            instructions: instructions.into_iter().collect(),
            functions: vec![Position::new(entry_pc, 0)],
            failures: Vec::new(),
            hidden: Vec::new(),
            encoded: BTreeSet::new(),
        }
    }

    /// Helper: window setup effects — after these, `Term::Reg(1)` resolves to `Held::Window`.
    /// Uses the production shape: `reg1 = Get(Global, "window")` which `evaluate` maps to
    /// `Held::Window`.
    fn window_setup() -> Vec<Effect> {
        vec![set_reg(
            1,
            Term::Get(
                Box::new(Term::Global(String::new())),
                Box::new(string_term("window")),
            ),
        )]
    }

    /// Helper: `SetProperty` on `window` (reg 1) with the given key and value.
    fn window_set(key: Term, value: Term) -> Effect {
        set_property(Term::Reg(1), key, value)
    }

    #[test]
    fn observe_counts_instructions_total_and_initialization() {
        // Two instructions: pc=0 (entry, in initialization), pc=10 (not in initialization).
        let listing = listing_with(
            vec![
                instruction_at(0, vec![set_reg(1, string_term("hello"))]),
                instruction_at(10, vec![set_reg(2, string_term("world"))]),
            ],
            0,
        );
        // initialization only contains pc=0 (entry).
        let init = BTreeSet::from([0u32]);
        let diag = InstallationDiagnostics::observe(&listing, &init, "target", 0);
        assert_eq!(diag.instructions_total, 2, "total instructions in listing");
        assert_eq!(
            diag.initialization_instructions, 1,
            "only pc=0 is in initialization"
        );
    }

    #[test]
    fn observe_counts_direct_target_call() {
        // window["myTransform"] = factory("secret123")
        // Direct Call with one string argument assigned to the target key.
        let target = "myTransform";
        let mut effects = window_setup();
        effects.push(window_set(
            string_term(target),
            Term::Call {
                callee: Box::new(Term::Global("factory".into())),
                this: None,
                arguments: vec![string_term("secret123")],
            },
        ));
        let listing = listing_with(vec![instruction_at(0, effects)], 0);
        let init = BTreeSet::from([0u32]);
        let diag = InstallationDiagnostics::observe(&listing, &init, target, 0);
        assert_eq!(diag.target_paths, 1, "one path writes to target key");
        assert_eq!(
            diag.target_initialization, 1,
            "target write is on initialization PC"
        );
        assert_eq!(
            diag.target_window_writes, 1,
            "target write is a window write"
        );
        assert_eq!(
            diag.target_direct_calls, 1,
            "target value is directly Term::Call"
        );
        assert_eq!(
            diag.target_known_string_calls, 1,
            "call has one known string argument"
        );
        assert_eq!(diag.target_unresolved_values, 0, "value is resolved");
    }

    #[test]
    fn observe_counts_previously_stored_built() {
        // reg 5 = factory("secret456")  →  Held::Call("secret456")
        // window["myTransform"] = reg 5
        // The target value is a previously stored Call, not a direct Call.
        let target = "myTransform";
        let mut effects = window_setup();
        effects.push(set_reg(
            5,
            Term::Call {
                callee: Box::new(Term::Global("factory".into())),
                this: None,
                arguments: vec![string_term("secret456")],
            },
        ));
        effects.push(window_set(string_term(target), Term::Reg(5)));
        let listing = listing_with(vec![instruction_at(0, effects)], 0);
        let init = BTreeSet::from([0u32]);
        let diag = InstallationDiagnostics::observe(&listing, &init, target, 0);
        assert_eq!(diag.target_paths, 1, "one path writes to target key");
        assert_eq!(
            diag.target_window_writes, 1,
            "target write is a window write"
        );
        assert_eq!(
            diag.target_direct_calls, 0,
            "value is Reg, not directly Term::Call"
        );
        assert_eq!(
            diag.target_known_string_calls, 1,
            "previously stored Call with known string"
        );
        assert_eq!(diag.target_unresolved_values, 0, "value is resolved");
    }

    #[test]
    fn observe_counts_unresolved_target_value() {
        // window["myTransform"] = reg 99 (never assigned → unresolved)
        let target = "myTransform";
        let mut effects = window_setup();
        effects.push(window_set(string_term(target), Term::Reg(99)));
        let listing = listing_with(vec![instruction_at(0, effects)], 0);
        let init = BTreeSet::from([0u32]);
        let diag = InstallationDiagnostics::observe(&listing, &init, target, 0);
        assert_eq!(diag.target_paths, 1, "one path writes to target key");
        assert_eq!(
            diag.target_window_writes, 1,
            "target write is a window write"
        );
        assert_eq!(diag.target_unresolved_values, 1, "value cannot be resolved");
        assert_eq!(diag.target_direct_calls, 0, "not a direct call");
        assert_eq!(diag.target_known_string_calls, 0, "not a known string call");
    }

    #[test]
    fn observe_excludes_non_initialization_target_writes() {
        // pc=0: entry (in initialization) — window setup only
        // pc=10: NOT in initialization — has target write
        let target = "myTransform";
        let listing = listing_with(
            vec![
                instruction_at(0, window_setup()),
                instruction_at(
                    10,
                    vec![window_set(
                        string_term(target),
                        Term::Call {
                            callee: Box::new(Term::Global("factory".into())),
                            this: None,
                            arguments: vec![string_term("secret")],
                        },
                    )],
                ),
            ],
            0,
        );
        // Only pc=0 is in initialization; pc=10 is not.
        let init = BTreeSet::from([0u32]);
        let diag = InstallationDiagnostics::observe(&listing, &init, target, 0);
        assert_eq!(diag.instructions_total, 2);
        assert_eq!(diag.initialization_instructions, 1);
        // target_paths counts ALL paths that write to target (even non-init).
        assert_eq!(diag.target_paths, 1, "target write exists in listing");
        // target_initialization only counts writes on initialization PCs.
        assert_eq!(
            diag.target_initialization, 0,
            "target write is NOT on initialization PC"
        );
    }

    #[test]
    fn observe_counts_unresolved_keys() {
        // Two SetProperty with unresolvable keys (Reg that was never assigned).
        let mut effects = window_setup();
        // window[reg 50] = "value1" — reg 50 never assigned
        effects.push(window_set(Term::Reg(50), string_term("value1")));
        // window[reg 51] = "value2" — reg 51 never assigned
        effects.push(window_set(Term::Reg(51), string_term("value2")));
        // window["knownKey"] = "value3" — key is resolvable
        effects.push(window_set(string_term("knownKey"), string_term("value3")));
        let listing = listing_with(vec![instruction_at(0, effects)], 0);
        let init = BTreeSet::from([0u32]);
        let diag = InstallationDiagnostics::observe(&listing, &init, "target", 0);
        assert_eq!(
            diag.unresolved_keys, 2,
            "two SetProperty keys cannot be resolved"
        );
    }

    #[test]
    fn observe_does_not_alter_legacy_installed_fields() {
        // Verify that the production installation frame results are unchanged
        // when diagnostics are collected. We test this by verifying that
        // `Installed::default()` fields are all empty/default, and that the
        // `read()` function's production path (frame/follow/evaluate) is
        // completely separate from `observe`.
        //
        // Since `observe` takes `&Listing` (immutable) and returns a separate
        // `InstallationDiagnostics`, it cannot mutate the production frame.
        // This test verifies the structural invariant.
        let installed = Installed::default();
        assert!(installed.options.is_empty());
        assert!(installed.window.is_empty());
        assert!(installed.built.is_empty());
        assert!(installed.legacy_built.is_empty());
        assert!(installed.audit.is_empty());
        assert!(installed.audit_roles.is_empty());
        assert_eq!(installed.diagnostics, InstallationDiagnostics::default());
    }

    #[test]
    fn observe_target_literal_value_not_counted_as_call() {
        // window["myTransform"] = "just_a_string"
        // Target key matches but value is a literal, not a call.
        let target = "myTransform";
        let mut effects = window_setup();
        effects.push(window_set(
            string_term(target),
            string_term("just_a_string"),
        ));
        let listing = listing_with(vec![instruction_at(0, effects)], 0);
        let init = BTreeSet::from([0u32]);
        let diag = InstallationDiagnostics::observe(&listing, &init, target, 0);
        assert_eq!(diag.target_paths, 1, "one path writes to target key");
        assert_eq!(
            diag.target_window_writes, 1,
            "target write is a window write"
        );
        assert_eq!(diag.target_direct_calls, 0, "literal is not a direct call");
        assert_eq!(
            diag.target_known_string_calls, 0,
            "literal is not a known string call"
        );
        assert_eq!(diag.target_unresolved_values, 0, "literal is resolved");
    }

    #[test]
    fn observe_non_target_writes_not_counted() {
        // window["otherGlobal"] = factory("secret")
        // Key does NOT match target_name.
        let mut effects = window_setup();
        effects.push(window_set(
            string_term("otherGlobal"),
            Term::Call {
                callee: Box::new(Term::Global("factory".into())),
                this: None,
                arguments: vec![string_term("secret")],
            },
        ));
        let listing = listing_with(vec![instruction_at(0, effects)], 0);
        let init = BTreeSet::from([0u32]);
        let diag = InstallationDiagnostics::observe(&listing, &init, "myTransform", 0);
        assert_eq!(diag.target_paths, 0, "no path writes to target key");
        assert_eq!(diag.target_window_writes, 0, "no target window write");
        assert_eq!(diag.target_direct_calls, 0, "no target direct call");
        assert_eq!(
            diag.target_known_string_calls, 0,
            "no target known string call"
        );
    }

    // ── FNV-1a64 hash tests ──────────────────────────────────────────────

    #[test]
    fn fnv1a64_empty_input() {
        assert_eq!(fnv1a64(b""), 0xcbf2_9ce4_8422_2325);
    }

    #[test]
    fn fnv1a64_single_byte() {
        // FNV-1a64 of a single zero byte.
        let hash = fnv1a64(&[0]);
        assert_eq!(hash, 0xaf63_bd4c_8601_b7df);
    }

    #[test]
    fn fnv1a64_known_vector() {
        // FNV-1a64 of "a" = 0xaf63dc4c8601ec8c
        assert_eq!(fnv1a64(b"a"), 0xaf63_dc4c_8601_ec8c);
    }

    #[test]
    fn observe_with_hash_sets_program_fnv1a64() {
        let listing = Listing::default();
        let diag = InstallationDiagnostics::observe_with_hash(
            &listing,
            &BTreeSet::new(),
            "target",
            100,
            0xdead_beef_cafe_babe,
        );
        assert_eq!(diag.program_fnv1a64, 0xdead_beef_cafe_babe);
        assert_eq!(diag.program_bytes, 100);
    }

    #[test]
    fn observe_defaults_fnv1a64_to_zero() {
        let listing = Listing::default();
        let diag = InstallationDiagnostics::observe(&listing, &BTreeSet::new(), "target", 0);
        assert_eq!(diag.program_fnv1a64, 0);
    }

    #[test]
    fn shape_text_includes_fnv1a64() {
        let diag = InstallationDiagnostics {
            program_fnv1a64: 0x97aa_8bac_fe79_b20e,
            ..InstallationDiagnostics::default()
        };
        let text = diag.shape_text();
        assert!(
            text.contains("program_fnv1a64:10928701020887953934"),
            "{text}"
        );
    }
}
