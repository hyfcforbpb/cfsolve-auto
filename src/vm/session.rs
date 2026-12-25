//! VM state initialized from the script before any program runs: setup bindings, register
//! layout, instance fields, and opcode handlers. [`Session::constructed`] adds the constructor
//! fields that depend on a program.
//!
//! Each handler run copies mutable values; see [`super::interpret`]. Only lazily compiled plans
//! are cached between runs, besides the decrypted strings a loaded program caches.

use std::cell::RefCell;
use std::collections::BTreeSet;
use std::rc::Rc;

use anyhow::{Context, Result, bail, ensure};
use oxc::ast::AstKind;
use oxc::ast::ast::{
    ArrowFunctionExpression, AssignmentExpression, AssignmentTarget, BindingPattern, Expression,
    ForStatementInit, Function, IdentifierReference, MemberExpression, ObjectExpression, Statement,
};
use oxc::semantic::SymbolId;
use oxc::span::GetSpan;
use oxc::syntax::operator::{AssignmentOperator, BinaryOperator};

use super::captured::CapturedSession;
use super::extract::{self, Accessors, RegisterIndex, RunFunction};
use super::interpret::{self, Branching, Frozen, Intrinsics, Plans, Run, Spare, StringDecoder};
use super::machine::Definition;
use super::output::{Constant, Position, Term};
use super::registers::{Member, Members};
use super::value::{Callable, Value};
use super::{HashMap, HashSet, convert};
use crate::js::ast::{self, Binding, Script};

pub(in crate::vm) type RegisterDescriptor<'ast> = (Option<Value<'ast>>, Option<Value<'ast>>);
pub(in crate::vm) type FunctionProperties<'ast> = HashMap<usize, HashMap<String, Value<'ast>>>;

pub(crate) struct Session<'ast> {
    /// The script defining the VM, which resolves its bindings.
    pub script: Script<'ast>,
    /// Whether observations are authoritative and static alias rescue is forbidden.
    pub captured: bool,
    pub members: Members,
    /// Functions declared beside the class: handlers and their helpers.
    pub functions: HashMap<SymbolId, &'ast Function<'ast>>,
    /// Function values created lazily and shared across runs. Functions declared beside the
    /// class capture no state that a run can change.
    pub function_values: RefCell<HashMap<SymbolId, Value<'ast>>>,
    /// Lazily prepared handlers and helpers, including unsupported functions.
    pub compiled: Plans<'ast>,
    pub spare: RefCell<Spare<'ast>>,
    /// Session binding objects handler runs share instead of copying.
    pub frozen: Frozen,
    /// What exploration has learned about each handler's paths, by handler address.
    pub branching: RefCell<HashMap<usize, Branching>>,
    pub bindings: HashMap<Binding<'ast>, Value<'ast>>,
    /// Bindings interrupted setup statements may have written, with their errors. Reading them
    /// stops interpretation.
    pub unavailable: HashMap<Binding<'ast>, String>,
    pub layout: Layout,
    /// Handler state: registers, register mask, and state-register indices.
    pub state: HashMap<String, Value<'ast>>,
    /// Captured fields and registers whose values are unavailable; reads must stop.
    pub unavailable_fields: HashSet<String>,
    pub unavailable_registers: HashSet<u8>,
    /// Concrete `i.C` captured beside the special register index.
    pub special_value: Option<Value<'ast>>,
    /// Initial register stacks created by the constructor for handler execution.
    pub initial: Vec<(u8, Value<'ast>)>,
    /// Decoded register tags captured with the initial register values.
    pub captured_tags: Option<HashMap<u8, Value<'ast>>>,
    /// Concrete closure cells captured at the entry. `None` retains symbolic legacy cells.
    pub captured_cells: Option<HashMap<u32, Value<'ast>>>,
    /// Register accessors retained by a native continuation.
    pub captured_register_descriptors: HashMap<u8, RegisterDescriptor<'ast>>,
    /// Function data properties retained by a native continuation, keyed by same-machine identity.
    pub captured_function_properties: FunctionProperties<'ast>,
    /// Current function allocation to its original allocation across continuations.
    pub captured_function_roots: HashMap<usize, Rc<()>>,
    /// Retained function values backing every current/original allocation against address reuse.
    pub captured_function_owner_values: HashMap<usize, Value<'ast>>,
    /// Function used to decrypt string records stored in registers.
    pub record_decoder: Option<&'ast Function<'ast>>,
    /// The register file's reader and writer, which the run function calls.
    pub accessors: Option<Accessors<'ast>>,
    /// Script functions run natively.
    pub intrinsics: Intrinsics,
    /// The record decoder, run natively, if it has the recognized shape.
    pub string_decoder: Option<StringDecoder<'ast>>,
    /// The symbol the instance keeps its program under, if any.
    pub program_key: Option<Rc<()>>,
    /// Instance objects stored under the remaining symbols.
    pub symbol_fields: Vec<(Rc<()>, Value<'ast>)>,
    /// Other fields the constructor initializes, including the string-hash cache that hashed
    /// comparisons use.
    pub fields: HashMap<String, Value<'ast>>,
    /// The constructor's statements.
    constructor: Construction<'ast>,
    pub handlers: HashMap<u8, Handler<'ast>>,
    /// Where the program runner starts a program.
    pub entry: Position,
}

enum Construction<'ast> {
    Evaluate(&'ast [Statement<'ast>]),
    Captured(HashMap<String, Value<'ast>>),
}

/// One opcode's handler and the constants its dispatch case passes after the machine.
#[derive(Clone)]
pub(crate) struct Handler<'ast> {
    pub function: HandlerFunction<'ast>,
    pub arguments: Vec<Value<'ast>>,
}

/// A handler declared beside the VM class or inlined in its array-dispatch table.
#[derive(Clone, Copy)]
pub(crate) enum HandlerFunction<'ast> {
    Function(&'ast Function<'ast>),
    Arrow(&'ast ArrowFunctionExpression<'ast>),
}

/// Instance state register indices, with zero as the per-run register mask.
#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct Layout {
    pub pc: u8,
    pub key: u8,
    pub program: u8,
    pub cells: u8,
    pub special: u8,
}

impl<'ast> Session<'ast> {
    /// Evaluates the setup before and beside the VM class `definition` finds, then the
    /// constructor.
    pub(super) fn try_new(definition: &Definition<'ast>) -> Result<Self> {
        let &Definition {
            script,
            body,
            class,
            ref prelude,
            ref functions,
            ref run,
            entry,
            ref arguments,
            ..
        } = definition;
        let constructor = extract::constructor(class)?;
        let handlers = extract::handlers(script, functions, &run.dispatch)?;
        let accessors = run
            .accessors
            .context("the run function has no generic register accessors")?;
        let record_decoder = extract::record_decoder(script, accessors.read)
            .and_then(|symbol| functions.get(&symbol).copied());
        let mut session = Self {
            members: run.members,
            functions: functions.clone(),
            handlers,
            entry,
            record_decoder,
            accessors: Some(accessors),
            ..Self::unevaluated(script, constructor)
        };
        (session.bindings, session.unavailable) =
            interpret::setup(&session, prelude, &body.statements, arguments);
        session
            .state
            .insert(run.registers.clone(), Value::Registers);
        let constructed = construct(&mut Run::method(&session), constructor);
        recover_state(&mut session, run, &constructed)?;
        session.symbol_fields = constructed.objects;
        session.program_key = match &constructed.programs[..] {
            [] => None,
            [symbol] => Some(symbol.clone()),
            symbols => bail!("the VM constructor keys {} values by symbol", symbols.len()),
        };
        session.fields = concrete(constructed.fields);
        session.intrinsics = interpret::intrinsics(&session);
        session.string_decoder = StringDecoder::recognize(&session);
        session.frozen = Frozen::of(&session.bindings);
        Ok(session)
    }

    /// Builds a session entirely from one captured runtime snapshot.
    ///
    /// This deliberately shares no setup or recovery path with [`Self::try_new`]. All semantic
    /// values come from `captured`; only interpreter caches start empty.
    pub(super) fn from_captured(
        definition: &Definition<'ast>,
        captured: &CapturedSession<'ast>,
    ) -> Result<Self> {
        let run = &definition.run;
        ensure!(captured.members == run.members, "captured register member layouts disagree");
        match (captured.accessors, run.accessors) {
            (Some(captured), Some(run)) => ensure!(
                captured.members == run.members
                    && std::ptr::eq(captured.read, run.read)
                    && std::ptr::eq(captured.write, run.write),
                "captured accessors do not belong to the captured run function"
            ),
            (None, None) => ensure!(
                captured.writer.is_some(),
                "captured no-reader session has no writer role"
            ),
            _ => bail!("captured generic-reader modes disagree"),
        }
        let layout = &captured.layout;
        let state_registers = [layout.pc, layout.key, layout.program, layout.cells];
        ensure!(
            (1..state_registers.len())
                .all(|index| { !state_registers[..index].contains(&state_registers[index]) }),
            "captured pc, key, program, and cells registers must be distinct"
        );
        if let Some(special) = layout.special {
            ensure!(
                !state_registers.contains(&special),
                "captured special register must be distinct from the state registers"
            );
        }
        ensure!(
            !run.members.is_realm() || layout.special.is_some(),
            "captured realm layout has no special register"
        );
        ensure!(
            layout.special.is_some() == layout.special_field.is_some(),
            "captured special register and its state field must both be present"
        );

        let state_register = |field: &str| -> Result<u8> {
            let value = captured
                .state
                .get(field)
                .with_context(|| format!("captured state has no this.{field}"))?;
            let Value::Number(number) = value else {
                bail!("captured this.{field} is not a register number");
            };
            convert::byte(*number)
                .with_context(|| format!("captured this.{field} is not a byte register"))
        };
        ensure!(
            state_register(&layout.pc_field)? == layout.pc,
            "captured pc register disagrees with this.{}",
            layout.pc_field
        );
        ensure!(
            state_register(&layout.key_field)? == layout.key,
            "captured key register disagrees with this.{}",
            layout.key_field
        );
        ensure!(
            state_register(&run.cells)? == layout.cells,
            "captured cells register disagrees with this.{}",
            run.cells
        );
        match &run.program {
            RegisterIndex::Field(field) => ensure!(
                state_register(field)? == layout.program,
                "captured program register disagrees with this.{field}"
            ),
            RegisterIndex::Xor { field, xor } => {
                ensure!(
                    layout.program == *xor,
                    "captured program register disagrees with the captured run layout"
                );
                ensure!(
                    layout.mask_field.as_deref() == Some(field.as_str()),
                    "captured program mask field is missing or inconsistent"
                );
            }
        }
        if let Some(mask) = &layout.mask_field {
            ensure!(
                state_register(mask)? == 0,
                "captured register mask this.{mask} is not zero"
            );
        }
        if let (Some(field), Some(special)) = (&layout.special_field, layout.special) {
            let value = captured
                .register_fields
                .get(field)
                .with_context(|| format!("captured register file has no i.{field}"))?;
            let Value::Number(number) = value else {
                bail!("captured register-file i.{field} is not a register number");
            };
            ensure!(
                convert::byte(*number).with_context(|| {
                    format!("captured register-file i.{field} is not a byte register")
                })? == special,
                "captured special register disagrees with register-file i.{field}"
            );
        }
        ensure!(
            captured
                .state
                .get(&run.registers)
                .is_some_and(|value| matches!(value, Value::Registers)),
            "captured state has no register file this.{}",
            run.registers
        );
        ensure!(
            captured
                .state
                .values()
                .filter(|value| matches!(value, Value::Registers))
                .count()
                == 1,
            "captured state must contain exactly one register file"
        );

        let mut registers = HashMap::default();
        for (register, value) in &captured.registers {
            ensure!(
                !state_registers.contains(register),
                "captured initial register {register} aliases a state register"
            );
            ensure!(
                registers.insert(*register, value.clone()).is_none(),
                "captured register {register} has multiple values"
            );
            ensure!(
                captured.tags.contains_key(register),
                "captured register {register} has no tag"
            );
        }
        for (register, tag) in &captured.tags {
            ensure!(
                matches!(tag, Value::Number(number) if number.is_finite()),
                "captured tag for register {register} is not a finite number"
            );
        }

        let mut session = Self {
            script: definition.script,
            members: captured.members,
            functions: definition.functions.clone(),
            handlers: captured.handlers.clone(),
            entry: definition.entry,
            record_decoder: captured.record_decoder,
            accessors: captured.accessors,
            layout: Layout {
                pc: layout.pc,
                key: layout.key,
                program: layout.program,
                cells: layout.cells,
                special: layout.special.unwrap_or(0),
            },
            state: captured.state.clone(),
            unavailable_fields: captured.unavailable_fields.clone(),
            unavailable_registers: captured.unavailable_registers.clone(),
            special_value: captured.special_value.clone(),
            initial: captured.registers.clone(),
            captured_tags: Some(captured.tags.clone()),
            captured_cells: Some(captured.cells.clone()),
            bindings: captured.bindings.clone(),
            unavailable: captured.unavailable.clone(),
            fields: captured.fields.clone(),
            constructor: Construction::Captured(captured.constructed_fields.clone()),
            intrinsics: Intrinsics::default(),
            string_decoder: None,
            program_key: captured.program_key.clone(),
            symbol_fields: captured.symbol_fields.clone(),
            ..Self::unevaluated(definition.script, &[])
        };
        session.captured = true;
        session.frozen = Frozen::of(&session.bindings);
        Ok(session)
    }

    /// Creates a session with no VM bindings or constructor state for isolated source evaluation.
    pub(in crate::vm) fn isolated(script: Script<'ast>) -> Self {
        Self::unevaluated(script, &[])
    }

    fn unevaluated(script: Script<'ast>, constructor: &'ast [Statement<'ast>]) -> Self {
        Self {
            script,
            captured: false,
            members: Members::default(),
            functions: HashMap::default(),
            function_values: RefCell::default(),
            compiled: Plans::default(),
            spare: RefCell::default(),
            frozen: Frozen::default(),
            branching: RefCell::default(),
            bindings: HashMap::default(),
            unavailable: HashMap::default(),
            layout: Layout::default(),
            state: HashMap::default(),
            unavailable_fields: HashSet::default(),
            unavailable_registers: HashSet::default(),
            special_value: None,
            program_key: None,
            symbol_fields: Vec::new(),
            initial: Vec::new(),
            captured_tags: None,
            captured_cells: None,
            captured_register_descriptors: HashMap::default(),
            captured_function_properties: HashMap::default(),
            captured_function_roots: HashMap::default(),
            captured_function_owner_values: HashMap::default(),
            record_decoder: None,
            accessors: None,
            intrinsics: Intrinsics::default(),
            string_decoder: None,
            fields: HashMap::default(),
            constructor: Construction::Evaluate(constructor),
            handlers: HashMap::default(),
            entry: Position::new(0, 0),
        }
    }

    /// Evaluates the constructor fields for `program`, including program-dependent data such as
    /// its string table.
    pub(super) fn constructed(&self, program: &[u8]) -> HashMap<String, Value<'ast>> {
        match &self.constructor {
            Construction::Evaluate(constructor) => {
                concrete(construct(&mut Run::constructor(self, program), constructor).fields)
            }
            Construction::Captured(fields) => fields.clone(),
        }
    }

    /// The function declared beside the class that `binding` refers to.
    pub(crate) fn function(&self, binding: Binding<'ast>) -> Option<&'ast Function<'ast>> {
        match binding {
            Binding::Symbol(symbol) => self.functions.get(&symbol).copied(),
            Binding::Global(_) => None,
        }
    }
}

/// The field holding the register file, established from the run function before construction.
fn register_file<'session, 'ast>(session: &'session Session<'ast>) -> Option<&'session str> {
    session
        .state
        .iter()
        .find_map(|(name, value)| matches!(value, Value::Registers).then_some(name.as_str()))
}

/// Whether `function` is exactly a three-argument PC/key index initializer.
fn pc_key_initializer<'a>(script: Script<'a>, function: &'a Function<'a>) -> bool {
    if function.params.items.len() != 3 {
        return false;
    }
    let parameter = |index: usize| {
        let BindingPattern::BindingIdentifier(name) = &function.params.items[index].pattern else {
            return None;
        };
        Some(name.symbol_id())
    };
    let (Some(file), Some(pc), Some(key)) = (parameter(0), parameter(1), parameter(2)) else {
        return false;
    };
    let mut found_pc = false;
    let mut found_key = false;
    for node in script.nodes.iter() {
        if !function.span().contains_inclusive(node.span()) {
            continue;
        }
        let AstKind::AssignmentExpression(assign) = node.kind() else {
            continue;
        };
        if assign.operator != AssignmentOperator::Assign {
            continue;
        }
        let Some(member) = assign.left.as_member_expression() else {
            continue;
        };
        let Expression::Identifier(object) = member.object() else {
            continue;
        };
        if script.symbol(object.as_ref()) != Some(file) {
            continue;
        }
        let Some(member) = ast::member_str(member).and_then(Member::of) else {
            continue;
        };
        let Expression::Identifier(value) = &assign.right else {
            continue;
        };
        let value = script.symbol(value.as_ref());
        match member {
            Member::PcIndex if value == Some(pc) && !found_pc => found_pc = true,
            Member::KeyIndex if value == Some(key) && !found_key => found_key = true,
            Member::PcIndex | Member::KeyIndex => return false,
            _ => {}
        }
    }
    found_pc && found_key
}

#[cfg(test)]
impl<'ast> Session<'ast> {
    /// Creates an empty session over `script` for interpreter tests. Declares the script's
    /// function declarations beside the class.
    pub(crate) fn empty(script: Script<'ast>) -> Self {
        Self {
            functions: extract::functions(&script.program.body),
            ..Self::unevaluated(script, &[])
        }
    }

    /// The function the script declares as `name`.
    pub(crate) fn declared(&self, name: &str) -> &'ast Function<'ast> {
        let symbol = self.script.scoping.get_root_binding(name.into());
        self.functions[&symbol.expect("the function is declared")]
    }
}

/// Values initialized by the constructor.
#[derive(Default)]
struct Constructed<'a> {
    fields: HashMap<String, Value<'a>>,
    /// Symbol-keyed values other than object literals, including the program.
    programs: Vec<Rc<()>>,
    /// Object literals indexed by their symbol keys.
    objects: Vec<(Rc<()>, Value<'a>)>,
    /// Source fields for the register file program counter and dispatch key indices.
    pc: Option<String>,
    key: Option<String>,
    special: Option<Value<'a>>,
    registers: Vec<RegisterWrite<'a>>,
}

/// Matches register writes as `<file>.write(<mask> ^ <register>, <value>)` or equivalent helper
/// calls: `store(<file>, <mask> ^ <register>, <value>)`.
struct RegisterWrite<'a> {
    /// The field holding the register file.
    file: String,
    /// The field holding the index mask.
    mask: String,
    register: u8,
    value: Value<'a>,
}

/// Constructor-local field copies and string-valued member names, kept separate by role.
#[derive(Default)]
struct Copies<'a> {
    fields: HashMap<Binding<'a>, String>,
    names: HashMap<Binding<'a>, String>,
}

/// Evaluates object literal properties. Uses null for properties computed from program bytes, such
/// as the word array used by a faster string decoder. This makes handlers use byte-by-byte decoding
/// instead.
fn object_fields<'a>(run: &mut Run<'a, '_>, object: &'a ObjectExpression<'a>) -> Value<'a> {
    let properties = ast::key_values(object)
        .filter_map(|property| {
            let name = ast::key_str(&property.key, property.computed)?.to_owned();
            let value = run
                .expression(&property.value)
                .ok()
                .filter(|value| !value.is_symbolic());
            Some((name, value.unwrap_or(Value::Null)))
        })
        .collect();
    Value::Object(Rc::new(RefCell::new(properties)))
}

/// Evaluates constructor field assignments in order through `run`, including nested blocks. Follows
/// field copies through locals to find the source fields for the program counter and dispatch key
/// indices.
fn construct<'a>(run: &mut Run<'a, '_>, constructor: &'a [Statement<'a>]) -> Constructed<'a> {
    let mut constructed = Constructed::default();
    let mut copies = Copies::default();
    construct_statements(run, constructor, &mut constructed, &mut copies);
    constructed
}

fn construct_statements<'a>(
    run: &mut Run<'a, '_>,
    statements: &'a [Statement<'a>],
    constructed: &mut Constructed<'a>,
    copies: &mut Copies<'a>,
) {
    for statement in statements {
        construct_statement(run, statement, constructed, copies);
    }
}

fn construct_statement<'a>(
    run: &mut Run<'a, '_>,
    statement: &'a Statement<'a>,
    constructed: &mut Constructed<'a>,
    copies: &mut Copies<'a>,
) {
    match statement {
        Statement::BlockStatement(block) => {
            construct_statements(run, &block.body, constructed, copies);
        }
        Statement::SwitchStatement(switch) => {
            construct_expression(run, &switch.discriminant, constructed, copies);
            for case in &switch.cases {
                construct_statements(run, &case.consequent, constructed, copies);
            }
        }
        Statement::ForStatement(looping) => {
            if let Some(init) = &looping.init {
                match init {
                    ForStatementInit::VariableDeclaration(declaration) => {
                        construct_declaration(run, declaration, constructed, copies);
                    }
                    _ => {
                        if let Some(expression) = init.as_expression() {
                            construct_expression(run, expression, constructed, copies);
                        }
                    }
                }
            }
            if let Some(test) = &looping.test {
                construct_expression(run, test, constructed, copies);
            }
            if let Some(update) = &looping.update {
                construct_expression(run, update, constructed, copies);
            }
            construct_statement(run, &looping.body, constructed, copies);
        }
        Statement::WhileStatement(looping) => {
            construct_statement(run, &looping.body, constructed, copies);
        }
        Statement::DoWhileStatement(looping) => {
            construct_statement(run, &looping.body, constructed, copies);
        }
        Statement::IfStatement(branch) => {
            construct_statement(run, &branch.consequent, constructed, copies);
            if let Some(alternate) = &branch.alternate {
                construct_statement(run, alternate, constructed, copies);
            }
        }
        Statement::TryStatement(attempt) => {
            construct_statements(run, &attempt.block.body, constructed, copies);
            if let Some(handler) = &attempt.handler {
                construct_statements(run, &handler.body.body, constructed, copies);
            }
            if let Some(finalizer) = &attempt.finalizer {
                construct_statements(run, &finalizer.body, constructed, copies);
            }
        }
        Statement::ExpressionStatement(statement) => {
            construct_expression(run, &statement.expression, constructed, copies);
        }
        Statement::VariableDeclaration(declaration) if !declaration.kind.is_using() => {
            construct_declaration(run, declaration, constructed, copies);
        }
        _ => {}
    }
}

fn construct_declaration<'a>(
    run: &mut Run<'a, '_>,
    declaration: &'a oxc::ast::ast::VariableDeclaration<'a>,
    constructed: &mut Constructed<'a>,
    copies: &mut Copies<'a>,
) {
    // In `var copy = (local = this.field, this.other)`, `copy` receives the final operand,
    // `this.other`.
    for declarator in &declaration.declarations {
        let Some(init) = &declarator.init else {
            continue;
        };
        construct_expression(run, init, constructed, copies);
        let BindingPattern::BindingIdentifier(name) = &declarator.id else {
            continue;
        };
        track_name(
            run,
            Binding::Symbol(name.symbol_id()),
            init,
            copies,
        );
        let value = match init.without_parentheses() {
            Expression::SequenceExpression(sequence) if let Some(last) = sequence.expressions.last() => {
                last.without_parentheses()
            }
            value => value,
        };
        track_copy(
            run,
            Binding::Symbol(name.symbol_id()),
            value,
            copies,
        );
    }
}

/// Resolves a function expression through a bounded lexical alias chain, without evaluating it.
fn ast_function<'a>(
    script: Script<'a>,
    expression: &'a Expression<'a>,
    depth: usize,
) -> Option<&'a Function<'a>> {
    if depth == 0 {
        return None;
    }
    match expression {
        Expression::FunctionExpression(function) => Some(function),
        Expression::Identifier(reference) => {
            let symbol = script.symbol(reference)?;
            let declaration = script.scoping.symbol_declaration(symbol);
            match script.nodes.kind(declaration) {
                AstKind::Function(function) => Some(function),
                AstKind::VariableDeclarator(declarator) => {
                    if let Some(init) = &declarator.init {
                        if script
                            .scoping
                            .get_resolved_references(symbol)
                            .any(|reference| reference.is_write())
                        {
                            return None;
                        }
                        return ast_function(script, init, depth - 1);
                    }
                    let assignments = script.nodes.iter().filter_map(|node| {
                        let AstKind::AssignmentExpression(assignment) = node.kind() else {
                            return None;
                        };
                        let AssignmentTarget::AssignmentTargetIdentifier(name) = &assignment.left
                        else {
                            return None;
                        };
                        (script.symbol(name) == Some(symbol)).then_some(&assignment.right)
                    });
                    let assignment = assignments
                        .filter(|assignment| assignment.span().start <= expression.span().start)
                        .max_by_key(|assignment| assignment.span().start)?;
                    ast_function(script, assignment, depth - 1)
                }
                _ => None,
            }
        }
        expression => {
            let member = expression.as_member_expression()?;
            let Expression::Identifier(object) = member.object() else {
                return None;
            };
            let property = ast::member_str(member)?;
            let object = terminal_object(script, object, depth - 1)?;
            let assignments = script.nodes.iter().filter_map(|node| {
                let AstKind::AssignmentExpression(assignment) = node.kind() else {
                    return None;
                };
                let target = assignment.left.as_member_expression()?;
                let Expression::Identifier(target_object) = target.object() else {
                    return None;
                };
                if terminal_object(script, target_object, depth - 1) != Some(object)
                    || ast::member_str(target) != Some(property)
                {
                    return None;
                }
                match assignment.right.without_parentheses() {
                    Expression::FunctionExpression(function) => Some(function),
                    _ => None,
                }
            });
            assignments
                .filter(|assignment| assignment.span().start <= expression.span().start)
                .max_by_key(|assignment| assignment.span().start)
                .map(|function| &**function)
        }
    }
}

/// Returns a binding's initializer, or the right side of its only ordinary assignment when the
/// declaration has no initializer. A second write of any kind makes the binding ineligible.
pub(crate) fn immutable_value<'a>(
    script: Script<'a>,
    symbol: SymbolId,
) -> Option<&'a Expression<'a>> {
    let declaration = script.scoping.symbol_declaration(symbol);
    let AstKind::VariableDeclarator(declarator) = script.nodes.kind(declaration) else {
        return None;
    };
    if let Some(init) = &declarator.init {
        if script
            .scoping
            .get_resolved_references(symbol)
            .any(|reference| reference.is_write())
        {
            return None;
        }
        return Some(init);
    }
    let mut writes = script
        .scoping
        .get_resolved_references(symbol)
        .filter(|reference| reference.is_write());
    let write = writes.next()?;
    if writes.next().is_some() {
        return None;
    }
    let node = script.nodes.get_node(write.node_id());
    let AstKind::AssignmentExpression(assignment) = script.nodes.parent_node(node.id()).kind()
    else {
        return None;
    };
    if assignment.operator != AssignmentOperator::Assign
        || !matches!(
            &assignment.left,
            AssignmentTarget::AssignmentTargetIdentifier(name)
                if script.symbol(name) == Some(symbol)
        )
    {
        return None;
    }
    Some(&assignment.right)
}

/// Follows only immutable identifier aliases to an object literal, with a hard depth bound.
fn immutable_object(
    script: Script<'_>,
    reference: &IdentifierReference<'_>,
    depth: usize,
) -> Option<SymbolId> {
    if depth == 0 {
        return None;
    }
    let symbol = script.symbol(reference)?;
    match immutable_value(script, symbol)?.without_parentheses() {
        Expression::ObjectExpression(_) => Some(symbol),
        Expression::Identifier(alias) => immutable_object(script, alias, depth - 1),
        _ => None,
    }
}

/// Resolves the exact `P(595839, f5, f6)` property alias used by `pi`'s `H3`. In particular,
/// this neither evaluates the table nor accepts an arbitrary property-held function.
fn scoped_h3_function<'a>(
    script: Script<'a>,
    expression: &'a Expression<'a>,
) -> Option<&'a Function<'a>> {
    let member = expression.as_member_expression()?;
    let property = ast::member_str(member)?;
    let Expression::Identifier(object) = member.object() else {
        return None;
    };
    let table = immutable_object(script, object, 4)?;
    let mut assignments = script.nodes.iter().filter_map(|node| {
        let AstKind::AssignmentExpression(assignment) = node.kind() else {
            return None;
        };
        if assignment.operator != AssignmentOperator::Assign
            || assignment.span.start > expression.span().start
        {
            return None;
        }
        let target = assignment.left.as_member_expression()?;
        let Expression::Identifier(target_object) = target.object() else {
            return None;
        };
        if immutable_object(script, target_object, 4) != Some(table)
            || ast::member_str(target) != Some(property)
        {
            return None;
        }
        Some(&assignment.right)
    });
    let target = assignments.next()?;
    if assignments.next().is_some() {
        return None;
    }
    let Expression::FunctionExpression(function) = target.without_parentheses() else {
        return None;
    };
    if function.r#async || function.generator {
        return None;
    }
    let parameters = extract::parameters(&function.params)?;
    let [callable, value] = &parameters[..] else {
        return None;
    };
    let body = function.body.as_deref()?;
    if !body.directives.is_empty() {
        return None;
    }
    let [Statement::ReturnStatement(returned)] = &body.statements[..] else {
        return None;
    };
    let returned = returned.argument.as_ref()?;
    let (callee, arguments) = ast::direct_call(returned.without_parentheses())?;
    let callee = immutable_value(script, script.symbol(callee)?)?;
    if !matches!(
        callee.without_parentheses(),
        Expression::FunctionExpression(_)
    ) {
        return None;
    }
    let [prefix, forwarded_callable, forwarded_value] = arguments else {
        return None;
    };
    if ast::number(ast::argument_expression(prefix)) != Some(595839.0)
        || !script.refers_to(
            ast::argument_expression(forwarded_callable),
            callable.symbol_id(),
        )
        || !script.refers_to(
            ast::argument_expression(forwarded_value),
            value.symbol_id(),
        )
    {
        return None;
    }
    Some(function)
}

/// Resolves a function value left undefined by interrupted setup. Direct immutable function
/// expressions are safe lexical values; property aliases must satisfy [`scoped_h3_function`].
pub(super) fn unresolved_function<'a>(
    script: Script<'a>,
    binding: Binding<'a>,
) -> Option<&'a Function<'a>> {
    let Binding::Symbol(symbol) = binding else {
        return None;
    };
    let init = immutable_value(script, symbol)?;
    match init.without_parentheses() {
        Expression::FunctionExpression(function) => Some(function),
        expression => scoped_h3_function(script, expression),
    }
}

/// Follows identifier-only object aliases such as `it = iG` to one terminal object symbol.
fn terminal_object<'a>(
    script: Script<'a>,
    reference: &IdentifierReference<'a>,
    depth: usize,
) -> Option<SymbolId> {
    if depth == 0 {
        return None;
    }
    let symbol = script.symbol(reference)?;
    let declaration = script.scoping.symbol_declaration(symbol);
    let AstKind::VariableDeclarator(declarator) = script.nodes.kind(declaration) else {
        return Some(symbol);
    };
    if let Some(init) = &declarator.init {
        let Expression::Identifier(alias) = init else {
            return Some(symbol);
        };
        return terminal_object(script, alias, depth - 1);
    }
    let alias = script
        .nodes
        .iter()
        .filter_map(|node| {
            let AstKind::AssignmentExpression(assignment) = node.kind() else {
                return None;
            };
            let AssignmentTarget::AssignmentTargetIdentifier(name) = &assignment.left else {
                return None;
            };
            if script.symbol(name) != Some(symbol) {
                return None;
            }
            let Expression::Identifier(alias) = &assignment.right else {
                return None;
            };
            Some((assignment.span.start, alias))
        })
        .filter(|(start, _)| *start <= reference.span().start)
        .max_by_key(|(start, _)| *start);
    if let Some((_, alias)) = alias {
        terminal_object(script, alias, depth - 1)
    } else {
        Some(symbol)
    }
}

/// Resolves a function value without executing its body. Named declarations use the lexical map;
/// aliases and property-held functions come from the already evaluated setup environment.
fn called_function<'a>(
    run: &mut Run<'a, '_>,
    expression: &'a Expression<'a>,
) -> Option<&'a Function<'a>> {
    if let Expression::Identifier(reference) = expression
        && let Some(function) = run.session().function(run.source().binding(reference))
    {
        return Some(function);
    }
    if let Ok(Value::Function(callable)) = run.expression(expression)
        && let Callable::Script { function, .. } = &*callable
    {
        return Some(function);
    }
    ast_function(run.source(), expression, 4)
}

/// Validates `H8(helper, file, pc, key) = u(595839, helper, file, pc, key)` and the pure `u`
/// forwarder, then applies the ordinary PC/key initializer check to `helper`.
fn forwarded_pc_key_initializer<'a>(
    run: &mut Run<'a, '_>,
    callee: &'a Expression<'a>,
    helper: &'a Expression<'a>,
) -> bool {
    let Some(function) = called_function(run, callee) else {
        return false;
    };
    let Some(parameters) = extract::parameters(&function.params) else {
        return false;
    };
    let [helper_parameter, file, pc, key] = &parameters[..] else {
        return false;
    };
    let Some(body) = function.body.as_deref() else {
        return false;
    };
    let [Statement::VariableDeclaration(declaration), Statement::ReturnStatement(returned)] =
        &body.statements[..]
    else {
        return false;
    };
    let [declarator] = &declaration.declarations[..] else {
        return false;
    };
    let BindingPattern::BindingIdentifier(local) = &declarator.id else {
        return false;
    };
    if declarator.init.is_some() {
        return false;
    }
    let local = local.symbol_id();
    let array_read = |expression: &Expression<'_>, index| {
        let Some(member) = expression.as_member_expression() else {
            return false;
        };
        let MemberExpression::ComputedMemberExpression(member) = member else {
            return false;
        };
        let constants = extract::numeric_constants(run.source());
        run.source().refers_to(&member.object, local)
            && ast::fold_number(&member.expression, &|leaf| match leaf {
                Expression::Identifier(reference) => run
                    .source()
                    .symbol(reference)
                    .and_then(|symbol| constants.get(&symbol))
                    .copied(),
                _ => None,
            }) == Some(index)
    };
    let Some(returned) = &returned.argument else {
        return false;
    };
    let Expression::SequenceExpression(sequence) = returned.without_parentheses() else {
        return false;
    };
    let [assignment, call] = &sequence.expressions[..] else {
        return false;
    };
    let Expression::AssignmentExpression(assignment) = assignment else {
        return false;
    };
    if !matches!(&assignment.left, AssignmentTarget::AssignmentTargetIdentifier(name)
        if run.source().symbol(name) == Some(local))
    {
        return false;
    }
    let Expression::ArrayExpression(array) = &assignment.right else {
        return false;
    };
    let [file_value, key_value] = &array.elements[..] else {
        return false;
    };
    if !file_value.as_expression().is_some_and(|expression| {
        run.source().refers_to(expression, file.symbol_id())
    }) || !key_value.as_expression().is_some_and(|expression| {
        run.source().refers_to(expression, key.symbol_id())
    }) {
        return false;
    }
    let Expression::CallExpression(call_expression) = call else {
        return false;
    };
    let Some((_, arguments)) = ast::direct_call(call) else {
        return false;
    };
    let [prefix, helper_value, file_value, pc_value, key_value] = arguments else {
        return false;
    };
    if ast::number(ast::argument_expression(prefix)) != Some(595839.0)
        || !run.source().refers_to(
            ast::argument_expression(helper_value),
            helper_parameter.symbol_id(),
        )
        || !array_read(ast::argument_expression(file_value), 0.0)
        || !run
            .source()
            .refers_to(ast::argument_expression(pc_value), pc.symbol_id())
        || !array_read(ast::argument_expression(key_value), 1.0)
    {
        return false;
    }
    let Some(forwarder) = called_function(run, &call_expression.callee) else {
        return false;
    };
    if !pure_initializer_forwarder(run, forwarder) {
        return false;
    }
    called_function(run, helper)
        .is_some_and(|function| pc_key_initializer(run.source(), function))
}

/// Validates the five-parameter switch wrapper that returns `helper(file, pc, key)` on every case.
fn pure_initializer_forwarder<'a>(run: &mut Run<'a, '_>, function: &'a Function<'a>) -> bool {
    let Some(parameters) = extract::parameters(&function.params) else {
        return false;
    };
    let [selector, helper, file, pc, key] = &parameters[..] else {
        return false;
    };
    let Some(body) = function.body.as_deref() else {
        return false;
    };
    let [Statement::VariableDeclaration(declaration), Statement::SwitchStatement(switch)] =
        &body.statements[..]
    else {
        return false;
    };
    let [declarator] = &declaration.declarations[..] else {
        return false;
    };
    let BindingPattern::BindingIdentifier(local) = &declarator.id else {
        return false;
    };
    if declarator.init.is_some() {
        return false;
    }
    let local = local.symbol_id();
    let array_read = |expression: &Expression<'_>, index| {
        let Some(member) = expression.as_member_expression() else {
            return false;
        };
        let MemberExpression::ComputedMemberExpression(member) = member else {
            return false;
        };
        let constants = extract::numeric_constants(run.source());
        run.source().refers_to(&member.object, local)
            && ast::fold_number(&member.expression, &|leaf| match leaf {
                Expression::Identifier(reference) => run
                    .source()
                    .symbol(reference)
                    .and_then(|symbol| constants.get(&symbol))
                    .copied(),
                _ => None,
            }) == Some(index)
    };
    let Expression::SequenceExpression(sequence) = switch.discriminant.without_parentheses()
    else {
        return false;
    };
    let [assignment, discriminant] = &sequence.expressions[..] else {
        return false;
    };
    let Expression::AssignmentExpression(assignment) = assignment else {
        return false;
    };
    if !matches!(&assignment.left, AssignmentTarget::AssignmentTargetIdentifier(name)
        if run.source().symbol(name) == Some(local))
    {
        return false;
    }
    let Expression::ArrayExpression(array) = &assignment.right else {
        return false;
    };
    let [helper_value, selector_value, file_value] = &array.elements[..] else {
        return false;
    };
    if !helper_value.as_expression().is_some_and(|expression| {
        run.source().refers_to(expression, helper.symbol_id())
    }) || !selector_value.as_expression().is_some_and(|expression| {
        run.source().refers_to(expression, selector.symbol_id())
    }) || !file_value.as_expression().is_some_and(|expression| {
        run.source().refers_to(expression, file.symbol_id())
    }) {
        return false;
    }
    let Expression::BinaryExpression(discriminant) = discriminant else {
        return false;
    };
    if discriminant.operator != BinaryOperator::BitwiseXOR
        || !array_read(&discriminant.left, 1.0)
        || ast::fold_number(&discriminant.right, &|_| None) != Some(495.0)
    {
        return false;
    }
    let expected = [51809.0, 595600.0, 899369.0];
    switch.cases.len() == expected.len()
        && switch.cases.iter().zip(expected).all(|(case, opcode)| {
            let Some(test) = &case.test else {
                return false;
            };
            if ast::fold_number(test, &|_| None) != Some(opcode) {
                return false;
            }
            let [Statement::ReturnStatement(returned)] = &case.consequent[..] else {
                return false;
            };
            let Some(returned) = &returned.argument else {
                return false;
            };
            let Expression::CallExpression(call) = returned.without_parentheses() else {
                return false;
            };
            let Expression::SequenceExpression(callee) = call.callee.without_parentheses()
            else {
                return false;
            };
            let (last, prefix) = callee.expressions.split_last().unwrap();
            if prefix.is_empty() || !prefix.iter().all(|expression| {
                ast::fold_number(expression, &|_| None).is_some()
            }) {
                return false;
            }
            if !array_read(last, 0.0) {
                return false;
            }
            let [file_value, pc_value, key_value] = &call.arguments[..] else {
                return false;
            };
            array_read(ast::argument_expression(file_value), 2.0)
                && run.source().refers_to(
                    ast::argument_expression(pc_value),
                    pc.symbol_id(),
                )
                && run.source().refers_to(
                    ast::argument_expression(key_value),
                    key.symbol_id(),
                )
        })
}

/// Visits assignments in `expr` in evaluation order, including sequence operands.
fn construct_expression<'a>(
    run: &mut Run<'a, '_>,
    expr: &'a Expression<'a>,
    constructed: &mut Constructed<'a>,
    copies: &mut Copies<'a>,
) {
    match expr {
        Expression::ParenthesizedExpression(paren) => {
            construct_expression(run, &paren.expression, constructed, copies);
        }
        Expression::SequenceExpression(sequence) => {
            for expr in &sequence.expressions {
                construct_expression(run, expr, constructed, copies);
            }
        }
        Expression::AssignmentExpression(assign) => {
            construct_assignment(run, assign, constructed, copies);
        }
        Expression::CallExpression(call) => {
            if let Expression::Identifier(callee) = &call.callee
                && callee.name == "H8"
            {
            }
            if let Expression::Identifier(_) = &call.callee
                && let [file, pc_value, key_value] = &call.arguments[..]
                && copied_field(run, ast::argument_expression(file), copies).as_deref()
                    == register_file(run.session())
                && let Some(function) = called_function(run, &call.callee)
                && pc_key_initializer(run.source(), function)
                && let (Some(pc_field), Some(key_field)) = (
                    copied_field(run, ast::argument_expression(pc_value), copies),
                    copied_field(run, ast::argument_expression(key_value), copies),
                )
                && pc_field != key_field
            {
                constructed.pc = Some(pc_field);
                constructed.key = Some(key_field);
                return;
            }
            if let [helper, file, pc_value, key_value] = &call.arguments[..]
                && copied_field(run, ast::argument_expression(file), copies).as_deref()
                    == register_file(run.session())
                && forwarded_pc_key_initializer(
                    run,
                    &call.callee,
                    ast::argument_expression(helper),
                )
                && let (Some(pc_field), Some(key_field)) = (
                    copied_field(run, ast::argument_expression(pc_value), copies),
                    copied_field(run, ast::argument_expression(key_value), copies),
                )
                && pc_field != key_field
            {
                constructed.pc = Some(pc_field);
                constructed.key = Some(key_field);
                return;
            }
            let (file, index, value) = match (ast::method_call(expr, "write"), &call.arguments[..])
            {
                (Some((file, _)), [index, value]) => (
                    file,
                    ast::argument_expression(index),
                    ast::argument_expression(value),
                ),
                (None, [file, index, value]) => (
                    ast::argument_expression(file),
                    ast::argument_expression(index),
                    ast::argument_expression(value),
                ),
                _ => return,
            };
            if let Expression::Identifier(file) = file
                && let Some(file) = copies.fields.get(&run.source().binding(file))
                && let Some((mask, register)) = masked_index(run, index, copies)
                && let Ok(value) = run.expression(value)
            {
                constructed.registers.push(RegisterWrite {
                    file: file.clone(),
                    mask,
                    register,
                    value,
                });
            }
        }
        _ => {}
    }
}

/// Extracts the mask field and register from `<mask> ^ <register>`. The mask can be a field access
/// or a local copy of one.
fn masked_index<'a>(
    run: &mut Run<'a, '_>,
    index: &'a Expression<'a>,
    copies: &Copies<'a>,
) -> Option<(String, u8)> {
    let Expression::BinaryExpression(xor) = index.without_parentheses() else {
        return None;
    };
    if xor.operator != BinaryOperator::BitwiseXOR {
        return None;
    }
    let mut field = |expr: &'a Expression<'a>| copied_field(run, expr.without_parentheses(), copies);
    let register = |expr: &Expression<'a>| convert::byte(ast::number(expr)?);
    match (field(&xor.left), field(&xor.right)) {
        (Some(mask), None) => Some((mask, register(&xor.right)?)),
        (None, Some(mask)) => Some((mask, register(&xor.left)?)),
        _ => None,
    }
}

/// Evaluates a constructor value, preserving only a computed this-member and its XOR structure
/// when the interpreter cannot resolve a constructor-local member key.
fn constructor_value<'a>(
    run: &mut Run<'a, '_>,
    expression: &'a Expression<'a>,
    copies: &Copies<'a>,
) -> Option<Value<'a>> {
    let constants = extract::numeric_constants(run.source());
    if let Some(number) = ast::fold_number(expression, &|leaf| match leaf {
        Expression::Identifier(reference) => run
            .source()
            .symbol(reference)
            .and_then(|symbol| constants.get(&symbol))
            .copied(),
        _ => None,
    }) {
        return Some(Value::Number(number));
    }
    if let Expression::BinaryExpression(binary) = expression.without_parentheses()
        && binary.operator == BinaryOperator::BitwiseXOR
    {
        let left = constructor_value(run, &binary.left, copies)?;
        let right = constructor_value(run, &binary.right, copies)?;
        return Some(Value::symbolic(Term::Binary(
            BinaryOperator::BitwiseXOR,
            Box::new(left.expr()),
            Box::new(right.expr()),
        )));
    }
    if let Some(member) = expression.as_member_expression()
        && matches!(member.object(), Expression::ThisExpression(_))
        && ast::member_str(member).is_none()
    {
        return Some(Value::symbolic(Term::Field(member_name(
            run, member, copies,
        )?)));
    }
    run.expression(expression).ok()
}

fn construct_assignment<'a>(
    run: &mut Run<'a, '_>,
    assign: &'a AssignmentExpression<'a>,
    constructed: &mut Constructed<'a>,
    copies: &mut Copies<'a>,
) {
    let script = run.source();
    if let AssignmentTarget::AssignmentTargetIdentifier(name) = &assign.left {
        let binding = script.binding(name);
        track_name(run, binding, &assign.right, copies);
        track_copy(run, binding, &assign.right, copies);
        return;
    }
    let Some(target) = assign.left.as_member_expression() else {
        return;
    };
    match target.object() {
        Expression::ThisExpression(_) => {
            if let Some(field) = member_name(run, target, copies) {
                if let Some(value) = constructor_value(run, &assign.right, copies) {
                    constructed.fields.insert(field, value);
                }
            } else if let MemberExpression::ComputedMemberExpression(target) = target
                && let Ok(Value::Symbol(symbol)) = run.expression(&target.expression)
            {
                match &assign.right {
                    Expression::ObjectExpression(object) => {
                        let value = object_fields(run, object);
                        constructed.objects.push((symbol, value));
                    }
                    _ => constructed.programs.push(symbol),
                }
            }
        }
        Expression::Super(_) => {}
        // `registers.<index> = <copy of a field>`.
        _ => {
            if matches!(ast::member_str(target), Some("G" | "I"))
                && copied_field(run, target.object(), copies).as_deref()
                    != register_file(run.session())
            {
                return;
            }
            let field = copied_field(run, &assign.right, copies);
            match member_name(run, target, copies).and_then(|name| run.session().members.of(&name)) {
                Some(Member::PcIndex) => constructed.pc = field,
                Some(Member::KeyIndex) => constructed.key = field,
                Some(Member::SpecialIndex) => {
                    constructed.special = constructor_value(run, &assign.right, copies);
                }
                _ => {}
            }
        }
    }
}

/// Records the source field if assigning `value` makes local `binding` a copy of that field.
fn track_copy<'a>(
    run: &mut Run<'a, '_>,
    binding: Binding<'a>,
    value: &'a Expression<'a>,
    copies: &mut Copies<'a>,
) {
    match copied_field(run, value, copies) {
        Some(field) => copies.fields.insert(binding, field),
        None => copies.fields.remove(&binding),
    };
}

/// Tracks only literal string member names. Other expressions clear any previous name binding.
fn track_name<'a>(
    run: &mut Run<'a, '_>,
    binding: Binding<'a>,
    value: &'a Expression<'a>,
    copies: &mut Copies<'a>,
) {
    let is_literal = match value.without_parentheses() {
        Expression::StringLiteral(_) => true,
        Expression::TemplateLiteral(template) => template.expressions.is_empty(),
        _ => false,
    };
    let name = if is_literal {
        match run.expression(value) {
            Ok(Value::String(string)) => string.text(),
            _ => None,
        }
    } else {
        None
    };
    if let Some(name) = name {
        copies.names.insert(binding, name);
    } else {
        copies.names.remove(&binding);
    }
}

/// Resolves the field read by `expr`, either directly as `this.field` or through a local copy.
fn copied_field<'a>(
    run: &mut Run<'a, '_>,
    expr: &'a Expression<'a>,
    copies: &Copies<'a>,
) -> Option<String> {
    match expr {
        Expression::Identifier(name) => copies.fields.get(&run.source().binding(name)).cloned(),
        expr => {
            let member = expr.as_member_expression()?;
            if !matches!(member.object(), Expression::ThisExpression(_)) {
                return None;
            }
            member_name(run, member, copies)
        }
    }
}

/// Resolves a static or setup-computed member name, rejecting non-string dynamic keys.
fn member_name<'a>(
    run: &mut Run<'a, '_>,
    target: &'a MemberExpression<'a>,
    copies: &Copies<'a>,
) -> Option<String> {
    if let Some(name) = ast::member_str(target) {
        return Some(name.to_owned());
    }
    let MemberExpression::ComputedMemberExpression(computed) = target else {
        return None;
    };
    if let Expression::Identifier(reference) = &computed.expression
        && let Some(name) = copies.names.get(&run.source().binding(reference))
    {
        return Some(name.clone());
    }
    match run.expression(&computed.expression).ok()? {
        Value::String(string) => string.text(),
        _ => None,
    }
}

/// Keeps the fields whose values depend only on the script.
fn concrete<'a>(mut fields: HashMap<String, Value<'a>>) -> HashMap<String, Value<'a>> {
    fields.retain(|_, value| !value.is_symbolic());
    fields
}

/// Recovers the session's handler state, register layout, and initial register stacks. The
/// constructor computes indices as `this.<mask> ^ <register>` with a random mask per run. Uses
/// zero for the mask during analysis.
fn recover_state<'a>(
    session: &mut Session<'a>,
    names: &RunFunction<'_>,
    constructed: &Constructed<'a>,
) -> Result<()> {
    let fields = &constructed.fields;
    let pc = constructed
        .pc
        .as_deref()
        .context("the VM constructor sets no program counter register")?;
    let key = constructed
        .key
        .as_deref()
        .context("the VM constructor sets no dispatch key register")?;
    let mut state = HashMap::default();
    let mut masks = BTreeSet::new();
    let mut register = |name: &str| -> Result<u8> {
        let value = fields
            .get(name)
            .with_context(|| format!("the VM constructor sets no this.{name}"))?;
        let (mask, register) = masked(value)
            .with_context(|| format!("the VM constructor's this.{name} is not a register"))?;
        masks.extend(mask);
        state.insert(name.to_owned(), Value::Number(f64::from(register)));
        Ok(register)
    };
    let (pc, key, cells) = (register(pc)?, register(key)?, register(&names.cells)?);
    let program = match &names.program {
        RegisterIndex::Field(field) => register(field)?,
        RegisterIndex::Xor { field, xor } => {
            masks.extend(Some(field.clone()));
            *xor
        }
    };
    let special = constructed
        .special
        .as_ref()
        .map(|value| {
            let (mask, register) =
                masked(value).context("the VM constructor's special index is not a register")?;
            masks.extend(mask);
            Ok::<u8, anyhow::Error>(register)
        })
        .transpose()?;
    let layout = Layout {
        pc,
        key,
        program,
        cells,
        special: match special {
            Some(register) => register,
            None if session.members.is_realm() => {
                bail!("the VM constructor sets no special register")
            }
            None => 0,
        },
    };
    ensure!(
        masks.len() <= 1,
        "the VM's registers use {} masks",
        masks.len()
    );
    state.insert(names.registers.clone(), Value::Registers);
    let mask = masks.pop_first();
    // Collect constructor-created stacks, excluding the state registers used to start handlers.
    // Keep external objects, such as the global object, dependent on their registers so listing
    // readers can recognize how the program accesses them.
    let state_registers = [layout.pc, layout.key, layout.program, layout.cells];
    session.initial = constructed
        .registers
        .iter()
        .filter(|write| {
            write.file == names.registers
                && Some(&write.mask) == mask.as_ref()
                && !state_registers.contains(&write.register)
                && matches!(write.value, Value::Array(_))
        })
        .map(|write| (write.register, write.value.clone()))
        .collect();
    state.extend(mask.map(|mask| (mask, Value::Number(0.0))));
    session.state = state;
    session.layout = layout;
    Ok(())
}

/// Extracts the register and optional mask field from `this.<mask> ^ <register>` or a bare
/// `<register>`.
fn masked(value: &Value<'_>) -> Option<(Option<String>, u8)> {
    let term = match value {
        Value::Number(register) => return Some((None, convert::byte(*register)?)),
        Value::Symbolic(term) => &**term,
        _ => return None,
    };
    let Term::Binary(BinaryOperator::BitwiseXOR, left, right) = term else {
        return None;
    };
    match (&**left, &**right) {
        (Term::Field(mask), Term::Const(Constant::Number(register)))
        | (Term::Const(Constant::Number(register)), Term::Field(mask)) => {
            Some((Some(mask.clone()), convert::byte(*register)?))
        }
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::js::ast::ParsedScript;

    fn constructed(source: &str) -> Constructed<'static> {
        let parsed = Box::leak(Box::new(ParsedScript::parse("t", source).unwrap()));
        let mut session = Session::empty(parsed.script());
        session.state.insert("regs".into(), Value::Registers);
        let constructor = session.declared("ctor").body.as_deref().unwrap();
        let mut run = Run::method(&session);
        construct(&mut run, &constructor.statements)
    }

    #[test]
    fn legacy_direct_pc_key_indices_are_preserved() {
        let constructed = constructed(
            "function ctor() { var regs = this.regs; \
             regs.D = this.pcField; regs.F = this.keyField; }",
        );
        assert_eq!(constructed.pc.as_deref(), Some("pcField"));
        assert_eq!(constructed.key.as_deref(), Some("keyField"));
    }

    #[test]
    fn realm_helper_pc_key_indices_resolve_through_local_copies() {
        // Realm builds name the PC/key index fields `G`/`I`. The constructor passes the
        // register file and the pc/key source fields through local copies, so recognition
        // must follow `copied_field` for every argument of the three-argument initializer.
        let constructed = constructed(
            "function init(file, pc, key) { file.G = pc; file.I = key; } \
             function ctor() { var regs = this.regs; \
             var p = this.pcField; var k = this.keyField; \
             init(regs, p, k); }",
        );
        assert_eq!(constructed.pc.as_deref(), Some("pcField"));
        assert_eq!(constructed.key.as_deref(), Some("keyField"));
    }

    #[test]
    fn helper_pc_key_indices_preserve_other_sequence_effects() {
        let constructed = constructed(
            "function init(file, pc, key) { file.G = pc; file.I = key; } \
             function ctor() { var regs = this.regs; \
             (init(regs, this.pcField, this.keyField), \
              this.after = 9, regs.write(this.mask ^ 3, [1])); }",
        );
        assert_eq!(constructed.pc.as_deref(), Some("pcField"));
        assert_eq!(constructed.key.as_deref(), Some("keyField"));
        assert_eq!(
            constructed.fields.get("after").and_then(Value::number),
            Some(9.0)
        );
        assert_eq!(constructed.registers.len(), 1);
        assert_eq!(constructed.registers[0].file, "regs");
        assert_eq!(constructed.registers[0].mask, "mask");
        assert_eq!(constructed.registers[0].register, 3);
    }

    #[test]
    fn realm_forwarded_initializer_recovers_pc_key_and_special_indices() {
        let source = r#"
            function pE(file, pc, key) { file.G = pc; file.I = key; }
            var u;
            u = function(sv, G0, G1, sA, so) {
                var sS;
                switch (sS = [G0, sv, G1], sS[1] ^ (20794^6619^34722^2213^50697)) {
                    case 51809: return (0, sS[0])(sS[2], sA, so);
                    case 11045^(2265^((642852|0)+(29386^29386)^64072)):
                        return (0, sS[0])(sS[2], sA, so);
                    case 899369: return (0, sS[0])(sS[2], sA, so);
                }
            };
            var iG = {}, it, H8;
            iG["_0xb539"] = function(f6, f7, f8, f9) {
                var f5;
                return f5 = [f7, f9], u(595839, f6, f5[0], f8, f5[1]);
            };
            it = iG;
            H8 = it["_0xb539"];
            function ctor() {
                var regs = this.regs;
                this.pcField = 0; this.keyField = 1; this.programField = 2; this.cells = 3;
                var fJ = "i", fu = "j", fR = "la", fN = "ka", fQ;
                fQ = this[fJ];
                this.j = 2; this[fR] = this[fu] ^ 0; this[fN] = this[fu] ^ 1;
                for (var state = 0; state !== -1;)
                    switch (state) {
                        case 0:
                            this[fJ].N = this[fu] ^ 216;
                            H8(pE, fQ, this[fR], this[fN]);
                            state = -1;
                            function decoy() { H8(pE, regs, this.ka, this.la); }
                            var decoyExpression = function() { H8(pE, regs, this.ka, this.la); };
                            break;
                    }
            }
            function read() {}
            function write() {}
        "#;
        let parsed = Box::leak(Box::new(ParsedScript::parse("t", source).unwrap()));
        let mut session = Session::empty(parsed.script());
        session.members = Members::realm();
        let (bindings, unavailable) =
            interpret::setup(&session, &[], &parsed.script().program.body, &[]);
        session.bindings = bindings;
        session.unavailable = unavailable;
        session.state.insert("i".into(), Value::Registers);
        let constructor = session.declared("ctor").body.as_deref().unwrap();
        let constructed = construct(&mut Run::method(&session), &constructor.statements);
        assert_eq!(constructed.pc.as_deref(), Some("la"));
        assert_eq!(constructed.key.as_deref(), Some("ka"));
        let names = RunFunction {
            members: Members::realm(),
            registers: "i".into(),
            cells: "cells".into(),
            program: RegisterIndex::Xor {
                field: "j".into(),
                xor: 216,
            },
            accessors: Some(Accessors {
                read: session.declared("read"),
                write: session.declared("write"),
                members: Members::realm(),
            }),
            dispatch: extract::DispatchLoop {
                function: session.declared("pE"),
                arguments: Vec::new(),
                members: Members::realm(),
            },
        };
        recover_state(&mut session, &names, &constructed).unwrap();
        assert_eq!(session.layout.pc, 0);
        assert_eq!(session.layout.key, 1);
        assert_eq!(session.layout.program, 216);
        assert_eq!(session.layout.cells, 3);
        assert_eq!(session.layout.special, 216);

        let rejected = source.replace("f8, f5[1]", "f8, f5[0]");
        let parsed = Box::leak(Box::new(ParsedScript::parse("t", &rejected).unwrap()));
        let mut session = Session::empty(parsed.script());
        let (bindings, unavailable) =
            interpret::setup(&session, &[], &parsed.script().program.body, &[]);
        session.bindings = bindings;
        session.unavailable = unavailable;
        session.state.insert("i".into(), Value::Registers);
        let constructor = session.declared("ctor").body.as_deref().unwrap();
        let constructed = construct(&mut Run::method(&session), &constructor.statements);
        assert_eq!(constructed.pc, None);
        assert_eq!(constructed.key, None);
    }

    #[test]
    fn invalid_helpers_and_non_register_objects_do_not_set_pc_or_key() {
        for source in [
            // Definition-side PC/key assignment is crossed.
            "function init(file, pc, key) { file.G = key; file.I = pc; } \
             function ctor() { var regs = this.regs; init(regs, this.pcField, this.keyField); }",
            // The object is not the register file.
            "function init(file, pc, key) { file.G = pc; file.I = key; } \
             function ctor() { var other = this.other; init(other, this.pcField, this.keyField); }",
            // The key-index assignment is missing.
            "function init(file, pc, key) { file.G = pc; } \
             function ctor() { var regs = this.regs; init(regs, this.pcField, this.keyField); }",
            // The helper takes too few arguments.
            "function init(file, pc) { file.G = pc; file.I = pc; } \
             function ctor() { var regs = this.regs; init(regs, this.pcField); }",
            // Direct G/I writes on an ordinary object are not register evidence.
            "function ctor() { var other = this.other; \
             other.G = this.pcField; other.I = this.keyField; }",
            // A shadowed nested parameter cannot satisfy the outer helper's key assignment.
            "function init(file, pc, key) { file.G = pc; \
             function nested(file) { file.I = key; } nested(file); } \
             function ctor() { var regs = this.regs; init(regs, this.pcField, this.keyField); }",
        ] {
            let constructed = constructed(source);
            assert_eq!(constructed.pc, None, "{source}");
            assert_eq!(constructed.key, None, "{source}");
        }
    }

    fn scoped_h3_forwarding_result(source: &str) -> Option<f64> {
        let parsed = Box::leak(Box::new(ParsedScript::parse("t", source).unwrap()));
        let session = Session::empty(parsed.script());
        let invoke = session.declared("invoke").body.as_deref().unwrap();
        let [Statement::ReturnStatement(returned)] = &invoke.statements[..] else {
            panic!("invoke must return its H3 call");
        };
        Run::method(&session)
            .expression(returned.argument.as_ref().unwrap())
            .ok()?
            .number()
    }

    #[test]
    fn scoped_h3_alias_executes_without_setup_evaluation() {
        let result = scoped_h3_forwarding_result(
            r#"
                var other = {};
                other["_0x42f6f1"] = function() { return 999; };
                var is, iO, H3, P;
                is = {};
                is["_0x42f6f1"] = function(f5, f6) {
                    return P(595839, f5, f6);
                };
                iO = is;
                H3 = iO["_0x42f6f1"];
                P = function(so, sS, sA) {
                    switch (495 ^ so) {
                        case 51809: return sS(sA);
                        case 595600: return sS(sA);
                        case 899369: return sS(sA);
                    }
                };
                function Bj(value) { return value + 1; }
                function invoke() { return H3(Bj, 41); }
                function unrelated() {
                    var ZD = {}, ZI = ZD, H3 = ZI["_0x42f6f1"];
                    return H3(Bj, 999);
                }
            "#,
        );
        assert_eq!(result, Some(42.0));
    }

    #[test]
    fn scoped_h3_alias_rejects_wrong_shapes() {
        let source = r#"
            var other = {};
            other["_0x42f6f1"] = function() { return 999; };
            var is, iO, H3, P;
            is = {};
            is["_0x42f6f1"] = function(f5, f6) {
                return P(595839, f5, f6);
            };
            iO = is;
            H3 = iO["_0x42f6f1"];
            P = function(so, sS, sA) {
                switch (495 ^ so) {
                    case 51809: return sS(sA);
                    case 595600: return sS(sA);
                    case 899369: return sS(sA);
                }
            };
            function Bj(value) { return value + 1; }
            function invoke() { return H3(Bj, 41); }
        "#;
        for (before, after) in [
            ("iO = is;", "iO = other;"),
            (
                "H3 = iO[\"_0x42f6f1\"];",
                "H3 = iO[\"_0x5a4f\"];",
            ),
            ("P(595839, f5, f6)", "P(52110, f5, f6)"),
            ("P(595839, f5, f6)", "P(595839, f6, f5)"),
            ("return P(595839", "sideEffect(); return P(595839"),
            (
                "function Bj(value)",
                "H3 = function() { return 7; }; function Bj(value)",
            ),
        ] {
            let rejected = source.replace(before, after);
            assert_ne!(source, rejected, "test replacement must apply: {before}");
            assert_eq!(
                scoped_h3_forwarding_result(&rejected),
                None,
                "invalid scoped H3 alias must remain uncallable: {before} -> {after}"
            );
        }
    }
}
