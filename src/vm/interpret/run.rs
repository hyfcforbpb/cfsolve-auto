//! Mutable state of one handler, setup, or constructor run: symbolic branches, effects, and the
//! journal that undoes speculative attempts.

use std::borrow::Cow;
use std::cell::RefCell;
use std::hash::Hash;
use std::mem;
use std::rc::Rc;

use oxc::syntax::operator::{BinaryOperator, UnaryOperator};

use super::builtin;
use super::copies::{self, Copies, Fork};
use super::explore::Invocation;
use super::frozen::{self, Frozen};
use super::trace::Trace;
use crate::js::ast::{Binding, Script};
use crate::vm::machine::continuation::{ContinuationCapsule, ContinuationState, ContinuationStep};
use crate::vm::output::ContinuationProvenance;
use crate::vm::output::{Constant, Effect, Exit, Path, Position, Term};
pub(super) use crate::vm::session::{FunctionProperties, RegisterDescriptor};
use crate::vm::session::{self, Session};
use crate::vm::value::{Callable, Env, Scope, Value};
use crate::vm::{HashMap, convert, disassemble};

/// Why evaluation stopped before completing normally.
pub(crate) enum Stop<'ast> {
    /// A JavaScript exception: a `throw`, or an error such as reading a property of `undefined`.
    Throw(Value<'ast>),
    /// Code this interpreter does not follow, and why.
    Unsupported(String),
}

impl<'ast> Stop<'ast> {
    pub(super) fn throw(value: Value<'ast>) -> Box<Self> {
        Box::new(Self::Throw(value))
    }

    pub(super) fn unsupported(reason: &str) -> Box<Self> {
        Box::new(Self::Unsupported(reason.to_owned()))
    }
}

/// Boxes error details to keep successful results small enough to return in registers.
pub(super) type Evaluation<'ast, T> = Result<T, Box<Stop<'ast>>>;

/// How a statement completed: normally, or with a control-flow jump.
pub(super) enum Flow<'ast> {
    Normal,
    Return(Value<'ast>),
    Break(Option<&'ast str>),
    Continue(Option<&'ast str>),
}

pub(crate) struct Run<'ast, 'session> {
    pub(super) session: &'session Session<'ast>,
    pub(super) program: &'session [u8],
    /// Instance fields derived from program bytes by the constructor, once known.
    constructed: Option<&'session HashMap<String, Value<'ast>>>,
    /// Strings decrypted from the program's records, once a program is loaded.
    pub(super) decrypted: Option<&'session Decrypted<'ast>>,
    pub(super) registers: HashMap<u8, Value<'ast>>,
    /// Tags written before their register values; see [`crate::vm::registers`].
    pub(super) tags: HashMap<u8, Value<'ast>>,
    /// Actual tags consumed by value writes, retained for continuation restoration.
    pub(super) consumed_tags: HashMap<u8, Value<'ast>>,
    /// Accessor properties defined on the register file by `Reflect.defineProperty`.
    pub(super) register_descriptors: HashMap<u8, RegisterDescriptor<'ast>>,
    /// Data properties defined on function objects by `Reflect.defineProperty`.
    pub(super) function_properties: FunctionProperties<'ast>,
    /// Current function allocation to its original allocation across continuations.
    pub(super) function_roots: HashMap<usize, Rc<()>>,
    /// Retained function values backing every current/original allocation against address reuse.
    pub(super) function_owner_values: HashMap<usize, Value<'ast>>,
    /// Instance fields this run has read or written.
    pub(super) fields: HashMap<String, Value<'ast>>,
    /// Session bindings this run has read or written.
    pub(super) globals: HashMap<Binding<'ast>, Value<'ast>>,
    /// Bindings unavailable after interrupted setup, with their errors. Setup copies the
    /// session's map when it changes it.
    pub(super) unavailable: Cow<'session, HashMap<Binding<'ast>, String>>,
    /// Copies isolate session objects; absent while building the session.
    copies: Option<Copies<'ast>>,
    pub(super) frames: Vec<Frame<'ast>>,
    /// Nested invocations, bounded to prevent recursion from overflowing the native stack.
    pub(super) call_depth: usize,
    /// Maximum call depth for isolated runs; `None` means unbounded.
    pub(super) max_call_depth: Option<usize>,
    /// Remaining execution fuel for isolated runs; `None` means unbounded.
    pub(super) fuel: Option<usize>,
    /// Scope of setup and of functions declared beside the class. After setup, those functions
    /// resolve through session bindings.
    pub(super) setup: Option<Scope<'ast>>,
    /// Scopes captured by functions created in this run.
    closed: Vec<Scope<'ast>>,
    pub(super) effects: Vec<Effect>,
    temps: usize,
    pub(super) branches: Branches,
    /// Register-dependent expressions known to equal constants on the current branch path.
    facts: Vec<(Term, Value<'ast>)>,
    journal: Journal<'ast>,
    pub(super) spare: Spare<'ast>,
    /// Whether the run shares [`Frozen`] session objects instead of copying them.
    pub(super) sharing: bool,
    /// Whether the run wrote to a shared object, thawing it. Its results are discarded.
    pub(super) thawed: bool,
    /// Bounded execution trace for differential comparison.
    pub(super) trace: Trace,
    /// Setup bindings whose writes completed or were attempted in the current statement.
    pub(super) setup_writes: Vec<Binding<'ast>>,
    pub(super) setup_attempted: Vec<Binding<'ast>>,
}

/// Strings decrypted from a program's string records, by record contents (see
/// [`RecordKey`]).
pub(crate) type Decrypted<'ast> = RefCell<HashMap<RecordKey, Value<'ast>>>;

/// The contents of a string record after the program: numbers and arrays of numbers, as bits.
pub(crate) type RecordKey = Vec<RecordPart>;

#[derive(Clone, PartialEq, Eq, Hash)]
pub(crate) enum RecordPart {
    Number(u64),
    Numbers(Vec<u64>),
}

/// Cleared buffers from completed calls. Handler runs take them from the session and
/// return them when they finish.
#[derive(Default)]
pub(crate) struct Spare<'ast> {
    pub(super) locals: Vec<Vec<Option<Value<'ast>>>>,
    pub(super) arguments: Vec<Vec<Value<'ast>>>,
}

#[derive(Default)]
pub(super) struct Branches {
    /// Branch directions in encounter order: choices from [`explore`](fn@super::explore), then
    /// true for newly reached branches.
    pub(super) decisions: Vec<bool>,
    /// How many of `decisions` are consumed.
    pub(super) decided: usize,
    /// Encountered branch conditions and the direction taken for each.
    conditions: Vec<(Term, bool)>,
}

impl Branches {
    /// Chooses the direction for `condition`, reusing earlier choices for the same condition or
    /// its negation. Otherwise consumes the next decision.
    fn decide(&mut self, condition: &Term) -> bool {
        let polarity = Polarity::of(condition);
        let earlier = self.conditions.iter().find_map(|(earlier, decision)| {
            let earlier = Polarity::of(earlier);
            (earlier.base == polarity.base)
                .then_some(*decision != (polarity.negated != earlier.negated))
        });
        if let Some(decision) = earlier {
            return decision;
        }
        if self.decided == self.decisions.len() {
            self.decisions.push(true);
        }
        let decision = self.decisions[self.decided];
        self.decided += 1;
        self.conditions.push((condition.clone(), decision));
        decision
    }
}

/// Splits a condition into its base expression and polarity. Treats `!c` as negated `c`, and
/// inequalities as negated equalities.
struct Polarity<'term> {
    base: Base<'term>,
    negated: bool,
}

#[derive(PartialEq)]
enum Base<'term> {
    Binary(BinaryOperator, &'term Term, &'term Term),
    Other(&'term Term),
}

impl<'term> Polarity<'term> {
    fn of(mut term: &'term Term) -> Self {
        let mut negated = false;
        while let Term::Unary(UnaryOperator::LogicalNot, inner) = term {
            term = inner;
            negated = !negated;
        }
        let base = match term {
            Term::Binary(operator, left, right) => {
                let (operator, inequality) = match operator {
                    BinaryOperator::StrictInequality => (BinaryOperator::StrictEquality, true),
                    BinaryOperator::Inequality => (BinaryOperator::Equality, true),
                    operator => (*operator, false),
                };
                negated ^= inequality;
                Base::Binary(operator, left, right)
            }
            term => Base::Other(term),
        };
        Self { base, negated }
    }
}

/// Values overwritten in `registers`, `fields` and `globals` while an attempt is open (see
/// [`Run::checkpoint`]).
#[derive(Default)]
struct Journal<'ast> {
    undo: Vec<Undo<'ast>>,
    /// Number of active speculative attempts.
    attempts: usize,
}

impl<'ast> Journal<'ast> {
    fn recording(&self) -> bool {
        self.attempts > 0
    }

    fn record(&mut self, undo: Undo<'ast>) {
        if self.recording() {
            self.undo.push(undo);
        }
    }
}

/// Lengths and counters to restore when an attempt is abandoned.
pub(super) struct Checkpoint {
    undo: usize,
    frames: usize,
    effects: usize,
    temps: usize,
    decisions: usize,
    decided: usize,
    conditions: usize,
    facts: usize,
}

/// The value held at a map key before a write.
enum Undo<'ast> {
    Register(u8, Option<Value<'ast>>),
    Tag(u8, Option<Value<'ast>>),
    ConsumedTag(u8, Option<Value<'ast>>),
    #[allow(dead_code)] // Reflect.defineProperty is added by the following builtin commit.
    Descriptor(u8, Option<RegisterDescriptor<'ast>>),
    FunctionProperty(usize, String, Option<Value<'ast>>),
    Field(String, Option<Value<'ast>>),
    Global(Binding<'ast>, Option<Value<'ast>>),
}

/// Active call receiver and local scope.
pub(super) struct Frame<'ast> {
    pub(super) this: Value<'ast>,
    pub(super) scope: CallScope<'ast>,
}

/// A call's own scope. Most slot-plan calls never store a variable in it, so it is created
/// on first use. Until then, the call sees exactly the variables of the scope it would enclose.
pub(super) enum CallScope<'ast> {
    Own(Scope<'ast>),
    /// Not yet created; it would enclose this scope.
    Deferred(Option<Scope<'ast>>),
}

impl<'ast> CallScope<'ast> {
    fn fork(&self, fork: &mut Fork<'_, 'ast>) -> Self {
        match self {
            Self::Own(scope) => Self::Own(fork.scope(scope)),
            Self::Deferred(outer) => Self::Deferred(outer.as_ref().map(|outer| fork.scope(outer))),
        }
    }
}

impl<'ast> Frame<'ast> {
    pub(super) fn new(this: Value<'ast>) -> Self {
        Self {
            this,
            scope: CallScope::Deferred(None),
        }
    }

    /// The call's own scope, creating it if needed.
    pub(super) fn own_scope(&mut self) -> &Scope<'ast> {
        if let CallScope::Deferred(outer) = &mut self.scope {
            self.scope = CallScope::Own(Env::scope(HashMap::default(), outer.take()));
        }
        let CallScope::Own(scope) = &self.scope else {
            unreachable!("the scope was just created");
        };
        scope
    }

    /// The scope enclosing the call's own variables, if the call has any.
    fn visible(&self) -> Option<&Scope<'ast>> {
        match &self.scope {
            CallScope::Own(scope) => Some(scope),
            CallScope::Deferred(outer) => outer.as_ref(),
        }
    }

    pub(super) fn find(&self, binding: Binding<'ast>) -> Option<Value<'ast>> {
        Env::find(self.visible()?, binding)
    }

    /// Assigns `binding` in the nearest scope containing it, as [`Env::assign`] does.
    pub(super) fn assign(&self, binding: Binding<'ast>, value: Value<'ast>) -> Option<Value<'ast>> {
        match self.visible() {
            Some(scope) => Env::assign(scope, binding, value),
            None => Some(value),
        }
    }

    /// Whether the call itself declares `binding`.
    pub(super) fn declares(&self, binding: Binding<'ast>) -> bool {
        matches!(&self.scope, CallScope::Own(scope)
            if scope.borrow().variables.contains_key(&binding))
    }
}

impl<'ast, 'session> Run<'ast, 'session> {
    pub(super) fn new(
        session: &'session Session<'ast>,
        program: &'session [u8],
        decisions: Vec<bool>,
        copies: Option<Copies<'ast>>,
    ) -> Self {
        let mut run = Self {
            session,
            program,
            constructed: None,
            decrypted: None,
            registers: HashMap::default(),
            tags: HashMap::default(),
            consumed_tags: HashMap::default(),
            register_descriptors: HashMap::default(),
            function_properties: HashMap::default(),
            function_roots: session.captured_function_roots.clone(),
            function_owner_values: session.captured_function_owner_values.clone(),
            fields: HashMap::default(),
            globals: HashMap::default(),
            unavailable: Cow::Borrowed(&session.unavailable),
            copies,
            frames: Vec::new(),
            call_depth: 0,
            fuel: None,
            max_call_depth: None,
            setup: None,
            closed: Vec::new(),
            effects: Vec::new(),
            temps: 0,
            branches: Branches {
                decisions,
                ..Branches::default()
            },
            facts: Vec::new(),
            journal: Journal::default(),
            spare: Spare::default(),
            sharing: false,
            thawed: false,
            trace: Trace::new(false),
            setup_writes: Vec::new(),
            setup_attempted: Vec::new(),
        };
        for (register, (getter, setter)) in session.captured_register_descriptors.clone() {
            let getter = getter.map(|value| run.isolate(&value));
            let setter = setter.map(|value| run.isolate(&value));
            run.register_descriptors.insert(register, (getter, setter));
        }
        for (address, properties) in session.captured_function_properties.clone() {
            let properties = properties
                .into_iter()
                .map(|(name, value)| {
                    let value = run.isolate(&value);
                    (name, value)
                })
                .collect();
            run.function_properties.insert(address, properties);
        }
        run
    }

    /// A run for isolated dynamic-source evaluation with step and call-depth budgets.
    pub(in crate::vm) fn new_for_isolated(
        session: &'session Session<'ast>,
        max_steps: usize,
        max_call_depth: usize,
    ) -> Self {
        let mut run = Self::new(session, &[], Vec::new(), None);
        // Dynamic factory evaluation starts with a real root frame so function
        // expressions and closures can resolve their lexical this/scope.
        run.frames.push(Frame::new(Value::Undefined));
        run.fuel = Some(max_steps);
        run.max_call_depth = Some(max_call_depth);
        run
    }

    /// Consumes one unit of fuel. Returns `true` if fuel remains, `false` if exhausted.
    pub(super) fn consume_fuel(&mut self) -> bool {
        match &mut self.fuel {
            Some(fuel) => {
                if *fuel == 0 {
                    false
                } else {
                    *fuel -= 1;
                    true
                }
            }
            None => true,
        }
    }

    /// Checks whether the current call depth exceeds the maximum.
    pub(super) fn call_depth_exceeded(&self) -> bool {
        self.max_call_depth
            .is_some_and(|max| self.call_depth >= max)
    }

    /// A handler run that follows `decisions`, then takes any further symbolic branch as true.
    pub(super) fn handler(invocation: &Invocation<'session, 'ast>, decisions: Vec<bool>) -> Self {
        let mut run = Self::invoked(invocation, decisions, Some(Copies::default()));
        for (register, value) in &invocation.session.initial {
            let value = run.isolate(value);
            run.registers.insert(*register, value);
        }
        if let Some(tags) = &invocation.session.captured_tags {
            for (register, tag) in tags {
                let tag = run.isolate(tag);
                run.tags.insert(*register, tag);
            }
        }
        run.start_at(invocation.pc, invocation.key);
        run.registers.extend(invocation.known.iter().cloned());
        run
    }

    /// A run of `invocation`'s handler with no registers set, sharing frozen session objects.
    fn invoked(
        invocation: &Invocation<'session, 'ast>,
        decisions: Vec<bool>,
        copies: Option<Copies<'ast>>,
    ) -> Self {
        let mut run = Self::new(invocation.session, invocation.program, decisions, copies);
        run.constructed = Some(invocation.fields);
        run.decrypted = Some(invocation.decrypted);
        run.spare = invocation.session.spare.take();
        run.sharing = true;
        run
    }

    /// Sets the program counter to `pc` and the dispatch key to `key`.
    pub(super) fn start_at(&mut self, pc: u32, key: u8) {
        let layout = self.session.layout;
        self.registers.extend([
            (layout.pc, Value::Number(f64::from(pc))),
            (layout.key, Value::Number(f64::from(key))),
            (layout.program, Value::Program),
            (layout.cells, Value::Cells),
        ]);
    }

    /// A run inside a method of the instance, while the session is built.
    pub(in crate::vm) fn method(session: &'session Session<'ast>) -> Self {
        let mut run = Self::new(session, &[], Vec::new(), None);
        run.frames.push(Frame::new(Value::Machine));
        run
    }

    /// A run of the constructor over `program`, after the session is built.
    pub(in crate::vm) fn constructor(
        session: &'session Session<'ast>,
        program: &'session [u8],
    ) -> Self {
        let mut run = Self::new(session, program, Vec::new(), Some(Copies::default()));
        run.frames.push(Frame::new(Value::Machine));
        run
    }

    /// The script whose code the run interprets.
    pub(in crate::vm) fn source(&self) -> Script<'ast> {
        self.session.script
    }

    /// The session whose state this run interprets.
    pub(in crate::vm) fn session(&self) -> &'session Session<'ast> {
        self.session
    }

    /// The path this run took, or why the handler rejected its operands.
    pub(super) fn finish(mut self, outcome: Evaluation<'ast, Value<'ast>>) -> Result<Path, String> {
        self.session.spare.replace(mem::take(&mut self.spare));
        let exit = match outcome {
            Ok(_) => match self.position()? {
                None => Exit::Return,
                Some(Position { pc, key }) => Exit::Next { pc, key },
            },
            Err(stop) => match *stop {
                Stop::Throw(value) if value.is_symbolic() => {
                    self.effects.push(Effect::Throw(value.expr()));
                    Exit::Throw
                }
                Stop::Throw(value) => return Err(value.expr().to_string()),
                Stop::Unsupported(reason) => match self.position()? {
                    Some(Position { pc, key }) => Exit::Unfollowed { pc, key, reason },
                    None => return Err(format!("{reason}, with no position to continue from")),
                },
            },
        };
        // A catch handler can be pushed onto a constructor-created register stack.
        // Native array operations mutate that stack without producing an effect; retain
        // its frame so disassembly can also visit the exception continuation.
        for (register, _) in &self.session.initial {
            if let Some(value @ Value::Array(elements)) = self.registers.get(register)
                && elements.borrow().iter().any(|element| {
                    matches!(element.expr(), Term::Array(ref frame)
                        if disassemble::catch_frame(frame).is_some())
                })
            {
                self.effects.push(Effect::Set(*register, value.expr()));
            }
        }
        // The listing retains every path, so release unused vector capacity.
        let mut conditions = self.branches.conditions;
        conditions.shrink_to_fit();
        self.effects.shrink_to_fit();
        Ok(Path {
            conditions,
            effects: self.effects,
            exit,
        })
    }

    /// Accepts one uniquely emitted continuation without using an expected destination to select it.
    #[allow(dead_code)]
    pub(in crate::vm) fn native_continuation(
        invocation: &Invocation<'session, 'ast>,
        source: Position,
        opcode: u8,
        decoder: Position,
        program_sha256: [u8; 32],
    ) -> Result<ContinuationStep<'ast>, String> {
        let handler = match invocation.handler {
            session::HandlerFunction::Function(function) => Callable::Script {
                name: None,
                function,
                scope: None,
            },
            session::HandlerFunction::Arrow(arrow) => Callable::Arrow {
                arrow,
                this: Value::Undefined,
                scope: None,
            },
        };
        let mut decisions = Vec::new();
        let mut selected: Option<ContinuationStep<'ast>> = None;
        let mut faults = Vec::new();
        for _ in 0..4096 {
            let (mut run, outcome) = loop {
                let mut run = Self::handler(invocation, decisions.clone());
                let outcome = run.invoke(
                    &handler,
                    Value::Undefined,
                    invocation.handler_arguments.to_vec(),
                );
                if run.thawed {
                    for scope in run.scopes() {
                        scope.borrow_mut().variables.clear();
                    }
                    continue;
                }
                break (run, outcome);
            };
            decisions = mem::take(&mut run.branches.decisions);
            decisions.truncate(run.branches.decided);
            match run.finish_continuation(outcome, source, opcode, decoder, program_sha256) {
                Ok(step) => {
                    if let Some(previous) = &selected {
                        if !previous.equivalent(&step) {
                            let difference = previous
                                .capsule
                                .first_difference(&step.capsule)
                                .or_else(|| previous.effect_difference(&step))
                                .unwrap_or_else(|| "instruction effects differ".into());
                            return Err(format!(
                                "native continuation is ambiguous at {}: {difference}; \
                                 effect-sensitive deduplication rejects the transition",
                                previous.capsule.position,
                            ));
                        }
                    } else {
                        selected = Some(step);
                    }
                }
                Err(fault) => faults.push(fault),
            }
            while decisions.last() == Some(&false) {
                decisions.pop();
            }
            let Some(last) = decisions.last_mut() else {
                if !faults.is_empty() {
                    return Err(format!(
                        "native continuation has failing paths: {}",
                        faults.join("; ")
                    ));
                }
                return selected.ok_or_else(|| "native handler produced no continuation".into());
            };
            *last = false;
        }
        Err("native continuation exceeds 4096 handler attempts".into())
    }

    /// Retains concrete state that ordinary `Path`/`Way` output drops.
    #[allow(dead_code)]
    fn finish_continuation(
        mut self,
        outcome: Evaluation<'ast, Value<'ast>>,
        source: Position,
        opcode: u8,
        decoder: Position,
        program_sha256: [u8; 32],
    ) -> Result<ContinuationStep<'ast>, String> {
        let registers = self.registers.clone();
        let register_descriptors = self.register_descriptors.clone();
        let function_properties = self.function_properties.clone();
        let mut function_roots = self.function_roots.clone();
        let mut function_owner_values = self.function_owner_values.clone();
        if let Some(copies) = &self.copies {
            for (copy, original, copied_function, original_function) in copies.function_copies() {
                let root = function_roots
                    .entry(original)
                    .or_insert_with(|| Rc::new(()))
                    .clone();
                function_roots.insert(copy, root);
                function_owner_values.insert(copy, Value::Function(copied_function));
                function_owner_values.insert(original, Value::Function(original_function));
            }
        }
        // Values writes temporarily consume a tag to decode the stored value. The raw parallel
        // tag slot still exists afterward, so restore entry tags and overlay explicit tag writes.
        let mut tags = self.session.captured_tags.clone().unwrap_or_default();
        tags.extend(self.consumed_tags.clone());
        tags.extend(self.tags.clone());
        let mut globals = self.session.bindings.clone();
        globals.extend(self.globals.clone());
        let mut fields = self.session.fields.clone();
        fields.extend(self.fields.clone());
        let captured_cells = self.session.captured_cells.clone().unwrap_or_default();
        let cells = captured_cells
            .iter()
            .map(|(cell, value)| (*cell, self.isolate(value)))
            .collect();
        let path = self.finish(outcome)?;
        if path
            .effects
            .iter()
            .any(|effect| matches!(effect, Effect::NewCell(_) | Effect::SetCell(_, _)))
        {
            return Err(
                "native continuation cannot recover a direct cell-slot write from Path effects"
                    .into(),
            );
        }
        let position = match &path.exit {
            Exit::Next { pc, key } => Position::new(*pc, *key),
            exit => {
                return Err(format!(
                    "native continuation requires Exit::Next, got {exit:?}"
                ));
            }
        };
        let provenance = ContinuationProvenance {
            source,
            selected_path: 0,
            branch_witness: path.conditions.clone(),
            program_sha256,
        };
        let capsule = ContinuationCapsule::new(
            position,
            provenance,
            ContinuationState {
                registers,
                tags,
                register_descriptors,
                function_properties,
                function_roots,
                function_owner_values,
                cells,
                fields,
                globals,
            },
        )?;
        Ok(ContinuationStep {
            instruction: crate::vm::output::Instruction {
                pc: source.pc,
                key: source.key,
                opcode,
                paths: vec![path],
            },
            decoder,
            capsule,
        })
    }

    /// Returns the continuation position. Returns `None` if a `return` leaves the program
    /// counter as NaN.
    fn position(&self) -> Result<Option<Position>, String> {
        let layout = self.session.layout;
        let pc = self
            .registers
            .get(&layout.pc)
            .expect("a handler's run starts with the program counter set");
        let key = self
            .registers
            .get(&layout.key)
            .expect("a handler's run starts with the dispatch key set");
        match (pc.number(), key.number()) {
            (Some(pc), _) if pc.is_nan() => Ok(None),
            (Some(pc), Some(key)) => match (convert::position(pc), convert::byte(key)) {
                (Some(pc), Some(key)) => Ok(Some(Position::new(pc, key))),
                _ => Err(format!("the handler leaves pc {pc} and key {key}")),
            },
            _ => Err(format!(
                "the handler leaves pc {} and key {}",
                pc.expr(),
                key.expr()
            )),
        }
    }

    pub(super) fn decide(&mut self, condition: &Value<'ast>) -> bool {
        if let Some(truth) = condition.truthy() {
            return truth;
        }
        let term = match condition {
            Value::Symbolic(term) => Cow::Borrowed(&**term),
            condition => Cow::Owned(condition.expr()),
        };
        let decision = self.branches.decide(&term);
        self.learn(&term, decision);
        decision
    }

    /// Records that an expression equals a constant after a true strict equality test or a false
    /// strict inequality test.
    fn learn(&mut self, mut condition: &Term, mut holds: bool) {
        while let Term::Unary(UnaryOperator::LogicalNot, inner) = condition {
            condition = inner;
            holds = !holds;
        }
        let Term::Binary(operator, left, right) = condition else {
            return;
        };
        let equal = match operator {
            BinaryOperator::StrictEquality => holds,
            BinaryOperator::StrictInequality => !holds,
            _ => return,
        };
        if equal
            && let (Term::Const(constant), term) | (term, Term::Const(constant)) =
                (&**left, &**right)
            && !matches!(term, Term::Const(_))
            && let Some(value) = constant_value(constant)
        {
            self.facts.push((term.clone(), value));
        }
    }

    /// Returns the known constant for `value` on the current branch path, or `value` if none is
    /// known.
    pub(super) fn refined(&self, value: &Value<'ast>) -> Value<'ast> {
        if let Value::Symbolic(term) = value
            && let Some((_, known)) = self.facts.iter().find(|(fact, _)| fact == &**term)
        {
            return known.clone();
        }
        value.clone()
    }

    pub(super) fn temp(&mut self, expr: Term) -> Value<'ast> {
        let temp = self.temps;
        self.temps += 1;
        self.effects.push(Effect::Let(temp, expr));
        Value::symbolic(Term::Temp(temp))
    }

    pub(super) fn frame(&self) -> &Frame<'ast> {
        self.frames.last().expect("code runs inside a frame")
    }

    pub(super) fn frame_mut(&mut self) -> &mut Frame<'ast> {
        self.frames.last_mut().expect("code runs inside a frame")
    }

    /// Declares `binding` in the active call's scope.
    pub(super) fn declare(&mut self, binding: Binding<'ast>, value: Value<'ast>) {
        let initialized = !matches!(value, Value::Undefined);
        self.frame_mut()
            .own_scope()
            .borrow_mut()
            .variables
            .insert(binding, value);
        if initialized {
            self.setup_complete(binding);
        }
    }

    /// Reads `binding` from the scopes, then from session bindings and functions declared
    /// beside the class. A binding none of them hold, such as a parameter of a function
    /// enclosing the VM, reads as the global of its name, as an unresolved reference does.
    pub(super) fn lookup(&mut self, binding: Binding<'ast>) -> Evaluation<'ast, Value<'ast>> {
        if let Some(value) = self.frame().find(binding) {
            if matches!(value, Value::Undefined)
                && let Some(function) = self.unresolved_function(binding)
            {
                return Ok(function);
            }
            return Ok(value);
        }
        if let Some(value) = self.globals.get(&binding).cloned() {
            if matches!(value, Value::Undefined)
                && let Some(function) = self.unresolved_function(binding)
            {
                return Ok(function);
            }
            return Ok(value);
        }
        let name = self.session.script.name(binding);
        if self.unavailable.contains_key(&binding) {
            if let Some(function) = self.unresolved_function(binding) {
                return Ok(function);
            }
            let reason = &self.unavailable[&binding];
            return Err(Stop::unsupported(&format!(
                "{name}, whose setup stopped: {reason}"
            )));
        }
        if let Some(value) = self.session.bindings.get(&binding).cloned() {
            if matches!(value, Value::Undefined)
                && let Some(function) = self.unresolved_function(binding)
            {
                return Ok(function);
            }
            let value = self.isolate(&value);
            self.set_global(binding, value.clone());
            return Ok(value);
        }
        if let Binding::Symbol(symbol) = binding
            && let Some(&function) = self.session.functions.get(&symbol)
        {
            let mut values = self.session.function_values.borrow_mut();
            let value = values.entry(symbol).or_insert_with(|| {
                Value::function(Callable::Script {
                    name: Some(name),
                    function,
                    scope: None,
                })
            });
            return Ok(value.clone());
        }
        if let Some(function) = self.unresolved_function(binding) {
            return Ok(function);
        }
        Ok(match name {
            "undefined" => Value::Undefined,
            "NaN" => Value::Number(f64::NAN),
            "Infinity" => Value::Number(f64::INFINITY),
            "globalThis" | "self" | "window" => Value::Namespace(Rc::default()),
            name => builtin::member("", name),
        })
    }

    /// Materializes an immutable lexical function left unavailable by interrupted setup.
    fn unresolved_function(&mut self, binding: Binding<'ast>) -> Option<Value<'ast>> {
        if self.session.captured {
            return None;
        }
        let Binding::Symbol(symbol) = binding else {
            return None;
        };
        let function = session::unresolved_function(self.session.script, binding)?;
        let name = self.session.script.name(binding);
        let mut values = self.session.function_values.borrow_mut();
        let value = values.entry(symbol).or_insert_with(|| {
            Value::function(Callable::Script {
                name: Some(name),
                function,
                scope: None,
            })
        });
        Some(value.clone())
    }

    /// Assigns `binding` in the nearest scope holding it, or else the session binding. Otherwise
    /// declares it in the active call's scope.
    pub(super) fn assign(&mut self, binding: Binding<'ast>, value: Value<'ast>) {
        self.setup_attempt(binding);
        let Some(value) = self.frame().assign(binding, value) else {
            self.setup_complete(binding);
            return;
        };
        if self.globals.contains_key(&binding) || self.session.bindings.contains_key(&binding) {
            self.set_global(binding, value);
            return;
        }
        self.declare(binding, value);
    }

    fn setup_binding(&self, binding: Binding<'ast>) -> bool {
        self.setup
            .as_ref()
            .is_some_and(|scope| Env::find(scope, binding).is_some())
    }

    fn setup_attempt(&mut self, binding: Binding<'ast>) {
        if self.setup_binding(binding) && !self.setup_attempted.contains(&binding) {
            self.setup_attempted.push(binding);
        }
    }

    fn setup_complete(&mut self, binding: Binding<'ast>) {
        if self.setup_binding(binding) && !self.setup_writes.contains(&binding) {
            self.setup_writes.push(binding);
        }
    }

    /// Records a member write before its value is evaluated. A later error may leave the root
    /// object changed, so setup must not mistake it for an untouched binding.
    pub(super) fn setup_mutation(&mut self, object: &Value<'ast>) {
        if self.setup.is_none() {
            return;
        }
        let Value::Symbolic(term) = object else {
            return;
        };
        let mut term = &**term;
        while let Term::Get(object, _) = term {
            term = object;
        }
        let Term::Global(name) = term else {
            return;
        };
        let binding = self.setup.as_ref().and_then(|setup| {
            setup
                .borrow()
                .variables
                .keys()
                .copied()
                .find(|binding| self.session.script.name(*binding) == name)
        });
        if let Some(binding) = binding {
            self.setup_attempt(binding);
        }
    }

    /// Returns an instance field from the current run or the constructor's initial value.
    pub(super) fn field(&mut self, name: &str) -> Value<'ast> {
        if let Some(value) = self.fields.get(name) {
            return value.clone();
        }
        let constructed = self.constructed.and_then(|fields| fields.get(name));
        match constructed.or_else(|| self.session.fields.get(name)) {
            Some(value) => {
                let value = self.isolate(value);
                self.set_field(name.to_owned(), value.clone());
                value
            }
            None => Value::symbolic(Term::Field(name.into())),
        }
    }

    pub(super) fn set_register(&mut self, register: u8, value: Value<'ast>) {
        let old = self.registers.insert(register, value);
        self.journal.record(Undo::Register(register, old));
    }

    pub(super) fn set_tag(&mut self, register: u8, value: Value<'ast>) {
        let old = self.tags.insert(register, value);
        self.journal.record(Undo::Tag(register, old));
    }

    pub(super) fn consume_tag(&mut self, register: u8) -> Option<Value<'ast>> {
        let old = self.tags.remove(&register);
        if let Some(tag) = &old {
            self.journal.record(Undo::Tag(register, old.clone()));
            let consumed = self.consumed_tags.insert(register, tag.clone());
            self.journal.record(Undo::ConsumedTag(register, consumed));
        }
        old
    }

    #[allow(dead_code)] // Reflect.defineProperty is added by the following builtin commit.
    pub(super) fn set_register_descriptor(
        &mut self,
        register: u8,
        descriptor: RegisterDescriptor<'ast>,
    ) {
        let old = self.register_descriptors.insert(register, descriptor);
        self.journal.record(Undo::Descriptor(register, old));
    }

    pub(super) fn function_property_owner_id(&mut self, callable: &Rc<Callable<'ast>>) -> Option<usize> {
        let address = Rc::as_ptr(callable).addr();
        let original = self
            .copies
            .as_ref()
            .map_or(address, |copies| copies.function_owner(address));
        if original == address {
            self.function_roots.entry(address).or_insert_with(|| Rc::new(()));
            self.function_owner_values
                .entry(address)
                .or_insert_with(|| Value::Function(callable.clone()));
        }
        if !self.function_owner_values.contains_key(&original) {
            return None;
        }
        self.function_roots
            .get(&original)
            .map(|root| Rc::as_ptr(root).addr())
    }

    pub(super) fn set_function_property(
        &mut self,
        function: &Rc<Callable<'ast>>,
        name: String,
        value: Value<'ast>,
    ) -> Evaluation<'ast, ()> {
        let address = self.function_property_owner_id(function);
        let Some(address) = address else {
            return Err(Stop::unsupported("function property owner retention is missing"));
        };
        let old = self
            .function_properties
            .entry(address)
            .or_default()
            .insert(name.clone(), value);
        self.journal
            .record(Undo::FunctionProperty(address, name, old));
        Ok(())
    }

    pub(super) fn set_field(&mut self, name: String, value: Value<'ast>) {
        if self.journal.recording() {
            let old = self.fields.insert(name.clone(), value);
            self.journal.record(Undo::Field(name, old));
        } else {
            self.fields.insert(name, value);
        }
    }

    fn set_global(&mut self, binding: Binding<'ast>, value: Value<'ast>) {
        let old = self.globals.insert(binding, value);
        self.journal.record(Undo::Global(binding, old));
    }

    /// Starts a speculative attempt. [`Run::restore`] rolls it back; [`Run::release`] commits
    /// it.
    pub(super) fn checkpoint(&mut self) -> Checkpoint {
        self.journal.attempts += 1;
        Checkpoint {
            undo: self.journal.undo.len(),
            frames: self.frames.len(),
            effects: self.effects.len(),
            temps: self.temps,
            decisions: self.branches.decisions.len(),
            decided: self.branches.decided,
            conditions: self.branches.conditions.len(),
            facts: self.facts.len(),
        }
    }

    /// Restores `checkpoint` without undoing object mutations. Such mutations can only come
    /// from calls recorded separately by the caller.
    pub(super) fn restore(&mut self, checkpoint: Checkpoint) {
        let undone = self.journal.undo.drain(checkpoint.undo..).rev();
        for undo in undone {
            match undo {
                Undo::Register(key, old) => restore(&mut self.registers, key, old),
                Undo::Tag(key, old) => restore(&mut self.tags, key, old),
                Undo::ConsumedTag(key, old) => restore(&mut self.consumed_tags, key, old),
                Undo::Descriptor(key, old) => restore(&mut self.register_descriptors, key, old),
                Undo::FunctionProperty(address, name, old) => {
                    let mut remove = old.is_none();
                    if let Some(old) = old {
                        if let Some(properties) = self.function_properties.get_mut(&address) {
                            properties.insert(name.clone(), old);
                        }
                        remove = false;
                    }
                    if remove && let Some(properties) = self.function_properties.get_mut(&address) {
                        properties.remove(&name);
                    }
                }
                Undo::Field(key, old) => restore(&mut self.fields, key, old),
                Undo::Global(key, old) => restore(&mut self.globals, key, old),
            }
        }
        self.frames.truncate(checkpoint.frames);
        self.effects.truncate(checkpoint.effects);
        self.temps = checkpoint.temps;
        let branches = &mut self.branches;
        branches.decisions.truncate(checkpoint.decisions);
        branches.decided = checkpoint.decided;
        branches.conditions.truncate(checkpoint.conditions);
        self.facts.truncate(checkpoint.facts);
        self.release(checkpoint);
    }

    /// Commits changes made since `checkpoint`.
    pub(super) fn release(&mut self, checkpoint: Checkpoint) {
        let journal = &mut self.journal;
        journal.attempts -= 1;
        // An attempt around this one may still need to undo it.
        if !journal.recording() {
            debug_assert!(
                checkpoint.undo <= journal.undo.len(),
                "an attempt's journal only grows until it is restored or released"
            );
            journal.undo.clear();
        }
    }

    /// Returns the scope that a newly created function would capture.
    pub(super) fn closure_scope(&mut self) -> Scope<'ast> {
        let scope = self.frame_mut().own_scope().clone();
        if !self
            .closed
            .last()
            .is_some_and(|last| Rc::ptr_eq(last, &scope))
        {
            self.closed.push(scope.clone());
        }
        scope
    }

    /// Returns the captured scopes this run created or copied. Parent scopes are tracked too,
    /// except the session's empty scope, because calls nest inside their function's captured
    /// scope.
    pub(super) fn scopes(&mut self) -> Vec<Scope<'ast>> {
        let mut scopes = mem::take(&mut self.closed);
        if let Some(copies) = &self.copies {
            scopes.extend(copies.scopes.values().flatten().cloned());
        }
        scopes
    }

    /// Copies a session value for use by this run, preserving run-local sharing.
    pub(super) fn isolate(&mut self, value: &Value<'ast>) -> Value<'ast> {
        let frozen = self.frozen();
        let Some(copies) = &mut self.copies else {
            return value.clone();
        };
        copies::copy(value, copies, frozen)
    }

    /// The session objects this run shares, if it shares them.
    fn frozen(&self) -> Option<&'session Frozen> {
        self.sharing.then_some(&self.session.frozen)
    }

    /// Checks that the run may write to `object`. A write to a shared session object thaws its
    /// group and stops the run, whose caller reruns the instruction with the group copied.
    pub(super) fn writable(&mut self, object: &Value<'ast>) -> Evaluation<'ast, ()> {
        if let Some(frozen) = self.frozen()
            && let Some(address) = frozen::address(object)
            && frozen.contains(address)
        {
            frozen.thaw(address);
            self.thawed = true;
            return Err(Stop::unsupported("a write to a shared session object"));
        }
        Ok(())
    }

    /// Takes a snapshot of a handler run before top-level statement `statement`, with the
    /// handler's `locals`. Returns `None` if the run is inside a speculative attempt or setup
    /// changed which names are unavailable, which a snapshot does not restore.
    pub(super) fn snapshot(
        &self,
        statement: usize,
        locals: &[Option<Value<'ast>>],
    ) -> Option<Snapshot<'ast>> {
        if self.journal.recording()
            || matches!(self.unavailable, Cow::Owned(_))
            || self.frames.len() != 1
            || self.setup.is_some()
            || self.constructed.is_none()
        {
            return None;
        }
        let mut fork = Fork::new(self.frozen());
        let frame = self.frame();
        Some(Snapshot {
            statement,
            decided: self.branches.decisions[..self.branches.decided].to_vec(),
            registers: fork.map(&self.registers),
            tags: fork.map(&self.tags),
            consumed_tags: fork.map(&self.consumed_tags),
            register_descriptors: fork.descriptors(&self.register_descriptors),
            function_properties: fork.function_properties(&self.function_properties),
            function_roots: self.function_roots.clone(),
            function_owner_values: self.function_owner_values.clone(),
            fields: fork.map(&self.fields),
            globals: fork.map(&self.globals),
            copies: self.copies.as_ref().map(|copies| fork.copies(copies)),
            closed: self.closed.iter().map(|scope| fork.scope(scope)).collect(),
            effects: self.effects.clone(),
            temps: self.temps,
            conditions: self.branches.conditions.clone(),
            facts: self
                .facts
                .iter()
                .map(|(term, value)| (term.clone(), fork.value(value)))
                .collect(),
            this: fork.value(&frame.this),
            scope: frame.scope.fork(&mut fork),
            locals: locals
                .iter()
                .map(|local| local.as_ref().map(|value| fork.value(value)))
                .collect(),
            copied: fork.copied,
        })
    }

    /// A handler run resumed from `snapshot`, following `decisions`, whose first decisions are
    /// the snapshot's. Returns the run, the handler's locals, and the scopes copied for it,
    /// which the caller clears when the run ends.
    pub(super) fn resume(
        invocation: &Invocation<'session, 'ast>,
        snapshot: &Snapshot<'ast>,
        decisions: Vec<bool>,
    ) -> (Self, Vec<Option<Value<'ast>>>, Vec<Scope<'ast>>) {
        let mut fork = Fork::new(Some(&invocation.session.frozen));
        let copies = snapshot.copies.as_ref().map(|copies| fork.copies(copies));
        let mut run = Self::invoked(invocation, decisions, copies);
        run.registers = fork.map(&snapshot.registers);
        run.tags = fork.map(&snapshot.tags);
        run.consumed_tags = fork.map(&snapshot.consumed_tags);
        run.register_descriptors = fork.descriptors(&snapshot.register_descriptors);
        run.function_properties = fork.function_properties(&snapshot.function_properties);
        run.function_roots = snapshot.function_roots.clone();
        run.function_owner_values = snapshot.function_owner_values.clone();
        run.fields = fork.map(&snapshot.fields);
        run.globals = fork.map(&snapshot.globals);
        run.closed = snapshot
            .closed
            .iter()
            .map(|scope| fork.scope(scope))
            .collect();
        run.effects = snapshot.effects.clone();
        run.temps = snapshot.temps;
        run.branches.decided = snapshot.decided.len();
        run.branches.conditions = snapshot.conditions.clone();
        run.facts = snapshot
            .facts
            .iter()
            .map(|(term, value)| (term.clone(), fork.value(value)))
            .collect();
        run.frames.push(Frame {
            this: fork.value(&snapshot.this),
            scope: snapshot.scope.fork(&mut fork),
        });
        let locals = snapshot
            .locals
            .iter()
            .map(|local| local.as_ref().map(|value| fork.value(value)))
            .collect();
        (run, locals, fork.copied)
    }
}

/// A handler run's state before one of the top-level statements of its body. Paths that share
/// the decisions made before that statement resume here instead of rerunning the statements
/// before it.
pub(super) struct Snapshot<'ast> {
    /// The top-level statement to resume at.
    pub(super) statement: usize,
    /// The decisions consumed before the statement.
    decided: Vec<bool>,
    registers: HashMap<u8, Value<'ast>>,
    tags: HashMap<u8, Value<'ast>>,
    consumed_tags: HashMap<u8, Value<'ast>>,
    register_descriptors: HashMap<u8, RegisterDescriptor<'ast>>,
    function_properties: FunctionProperties<'ast>,
    function_roots: HashMap<usize, Rc<()>>,
    function_owner_values: HashMap<usize, Value<'ast>>,
    fields: HashMap<String, Value<'ast>>,
    globals: HashMap<Binding<'ast>, Value<'ast>>,
    copies: Option<Copies<'ast>>,
    closed: Vec<Scope<'ast>>,
    effects: Vec<Effect>,
    temps: usize,
    conditions: Vec<(Term, bool)>,
    facts: Vec<(Term, Value<'ast>)>,
    this: Value<'ast>,
    scope: CallScope<'ast>,
    locals: Vec<Option<Value<'ast>>>,
    /// Every scope the snapshot holds, cleared when it is dropped to break cycles.
    copied: Vec<Scope<'ast>>,
}

impl Drop for Snapshot<'_> {
    fn drop(&mut self) {
        for scope in &self.copied {
            scope.borrow_mut().variables.clear();
        }
    }
}

impl<'ast> Snapshot<'ast> {
    /// Whether a run following `decisions` makes the same decisions before the statement.
    pub(super) fn resumes(&self, decisions: &[bool]) -> bool {
        decisions.starts_with(&self.decided)
    }
}

/// Converts a constant to a value. Excludes NaN because it is not equal to any value.
fn constant_value<'a>(constant: &Constant) -> Option<Value<'a>> {
    Some(match constant {
        Constant::Undefined => Value::Undefined,
        Constant::Null => Value::Null,
        Constant::Bool(value) => Value::Bool(*value),
        Constant::Number(number) if number.is_nan() => return None,
        Constant::Number(number) => Value::Number(*number),
        Constant::String(text) => Value::string(text),
    })
}

/// Restores `old` at `key` in `map`, removing the key if it was previously absent.
fn restore<K: Eq + Hash, V>(map: &mut HashMap<K, V>, key: K, old: Option<V>) {
    match old {
        Some(old) => map.insert(key, old),
        None => map.remove(&key),
    };
}

#[cfg(test)]
mod tests {
    use super::super::access::Key;
    use super::*;
    use crate::js::ast::ParsedScript;
    use crate::vm::registers::Slots;

    #[test]
    fn checkpoint_restores_pending_and_consumed_tag_history() {
        let parsed = ParsedScript::parse("tag-rollback", "").unwrap();
        let session = Session::empty(parsed.script());
        let mut run = Run::method(&session);
        run.tags.insert(7, Value::Number(1.0));
        run.consumed_tags.insert(7, Value::Number(2.0));
        let checkpoint = run.checkpoint();

        for register in [7, 9] {
            let key = Key::Value(Value::Number(f64::from(register)));
            let tagged = run.set(
                &Value::RegisterSlots(Slots::Tags),
                &key,
                Value::Number(8.0),
            );
            if let Err(stop) = tagged {
                match *stop {
                    Stop::Unsupported(reason) => panic!("tag write unsupported: {reason}"),
                    Stop::Throw(value) => panic!("tag write threw {}", value.expr()),
                }
            }
            let written = run.set(
                &Value::RegisterSlots(Slots::Values),
                &key,
                Value::Number(42.0),
            );
            if let Err(stop) = written {
                match *stop {
                    Stop::Unsupported(reason) => panic!("value write unsupported: {reason}"),
                    Stop::Throw(value) => panic!("value write threw {}", value.expr()),
                }
            }
            assert_eq!(run.consumed_tags.get(&register).and_then(Value::number), Some(8.0));
        }
        run.restore(checkpoint);

        assert_eq!(run.tags.get(&7).and_then(Value::number), Some(1.0));
        assert_eq!(run.consumed_tags.get(&7).and_then(Value::number), Some(2.0));
        assert!(!run.tags.contains_key(&9));
        assert!(!run.consumed_tags.contains_key(&9));
        assert!(!run.registers.contains_key(&9));
    }

    #[test]
    fn closure_function_properties_work_across_copied_owners() {
        let parsed = ParsedScript::parse("closure-owner", "var f = function () {};").unwrap();
        let function = parsed
            .script()
            .functions()
            .find(|function| function.id.is_none())
            .expect("anonymous function fixture");
        let session = Session::empty(parsed.script());
        let mut run = Run::new(&session, &[], Vec::new(), Some(Copies::default()));
        let owner = Value::function(Callable::Script {
            name: None,
            function,
            scope: Some(Env::scope(
                HashMap::from_iter([(Binding::Global("captured"), Value::Number(1.0))]),
                None,
            )),
        });
        let copied = run.isolate(&owner);
        let (Value::Function(first_rc), Value::Function(copied_rc)) = (&owner, &copied) else {
            panic!("function owners")
        };
        assert!(!Rc::ptr_eq(first_rc, copied_rc));
        assert_eq!(
            run.function_property_owner_id(first_rc),
            run.function_property_owner_id(copied_rc)
        );

        let written = run.set(&owner, &Key::name("length"), Value::Number(42.0));
        assert!(matches!(written, Ok(())));
        let read = run.get(&copied, &Key::name("length"));
        assert!(matches!(read, Ok(Value::Number(42.0))));
    }

    #[test]
    fn factory_function_instances_do_not_share_properties() {
        let parsed = ParsedScript::parse("factory-owners", "var f = function () {};").unwrap();
        let function = parsed
            .script()
            .functions()
            .find(|function| function.id.is_none())
            .expect("anonymous function fixture");
        let session = Session::empty(parsed.script());
        let mut run = Run::new(&session, &[], Vec::new(), Some(Copies::default()));
        let owner = |captured| {
            Value::function(Callable::Script {
                name: None,
                function,
                scope: Some(Env::scope(
                    HashMap::from_iter([(Binding::Global("captured"), Value::Number(captured))]),
                    None,
                )),
            })
        };
        let first = owner(1.0);
        let second = owner(2.0);

        let written = run.set(&first, &Key::name("marker"), Value::Number(42.0));
        assert!(matches!(written, Ok(())));
        let read = run.get(&second, &Key::name("marker"));
        assert!(matches!(read, Ok(Value::Undefined)));
    }
}
