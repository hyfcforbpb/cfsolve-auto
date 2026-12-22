//! Recognizes VM structure in script syntax: the dispatch class, constructor, opcode handlers,
//! helper functions, state fields, and program runner. [`super::session`] evaluates what this
//! module finds.

use std::ptr;

use anyhow::{Context, Result, bail, ensure};
use oxc::ast::AstKind;
use oxc::ast::ast::{
    Argument as CallArgument, ArrayExpression, ArrayExpressionElement, ArrowFunctionBody,
    ArrowFunctionExpression, AssignmentExpression, AssignmentTarget, BindingIdentifier,
    BindingPattern, CallExpression, Class, ClassElement, DoWhileStatement, Expression,
    ForStatement, ForStatementInit, FormalParameters, Function, FunctionBody, IdentifierReference,
    IfStatement, MemberExpression, MethodDefinitionKind, NewExpression, ReturnStatement,
    SimpleAssignmentTarget, Statement,
    SwitchStatement, UnaryExpression, UpdateExpression, WhileStatement,
};
use oxc::ast_visit::{Visit, walk};
use oxc::semantic::{ScopeFlags, SymbolId};
use oxc::span::{GetSpan, Span};
use oxc::syntax::operator::AssignmentOperator;
use oxc::syntax::operator::BinaryOperator;
use oxc::syntax::operator::UnaryOperator;

use super::output::Position;
use super::registers::Members;
use super::session::{Handler, HandlerFunction};
use super::value::Value;
use super::{HashMap, convert};
use crate::candidates;
use crate::js::ast::{self, Binding, Script};

/// The VM as the program runner (see [`Runner`]) reveals it.
pub(super) struct Found<'a> {
    /// The function body declaring the class, the run function, and the handlers.
    pub body: &'a FunctionBody<'a>,
    pub class: &'a Class<'a>,
    /// The run function, called with a new machine, the entry position, and the cells.
    pub run: &'a Function<'a>,
    /// Where the runner starts a program.
    pub entry: Position,
    /// Actual arguments of the factory enclosing the VM body.
    pub arguments: Vec<(Binding<'a>, &'a Expression<'a>)>,
    /// Whether this VM was found through a realm factory (nested functions).
    pub is_realm: bool,
}

/// Finds the VM from its one program runner: the class the runner constructs, the run function
/// it calls, and the function body declaring both.
pub(super) fn find<'a>(script: Script<'a>) -> Result<Found<'a>> {
    let runner = candidates::exactly_one(runners(script), "program runner")?;
    let (mut run_reference, class_reference, pc, key) = match runner.kind {
        RunnerKind::Realm(found) => return Ok(found),
        RunnerKind::Legacy {
            run,
            class,
            pc,
            key,
        } => (run, class, pc, key),
    };
    if let Some(symbol) = script.symbol(run_reference)
        && let Some(function) = declared_function(script, symbol)
    {
        if let Some(delegated) = delegated_run(script, function) {
            run_reference = delegated;
        } else if is_delegation_attempt(function) {
            bail!("the delegated run does not forward parameters in exact order");
        }
    }
    // The declaration of `reference` and its parent.
    let declaration = |reference: &IdentifierReference<'_>| {
        let symbol = script
            .symbol(reference)
            .with_context(|| format!("the runner's {} is global", reference.name))?;
        let node = script.scoping.symbol_declaration(symbol);
        anyhow::Ok((script.nodes.kind(node), script.nodes.parent_kind(node)))
    };
    let (AstKind::Class(class), AstKind::FunctionBody(body)) = declaration(class_reference)? else {
        bail!("the runner constructs no class declared directly in a function");
    };
    let (AstKind::Function(run), AstKind::FunctionBody(beside)) = declaration(run_reference)?
    else {
        bail!("the runner calls no function declared directly in a function");
    };
    ensure!(
        ptr::eq(body, beside),
        "the run function is not declared beside the VM class"
    );
    let pc = convert::position(pc).context("the runner starts at no program position")?;
    let key = convert::byte(key).context("the runner starts with no dispatch key")?;
    Ok(Found {
        body,
        class,
        run,
        entry: Position::new(pc, key),
        arguments: Vec::new(),
        is_realm: false,
    })
}

/// Collects the statements that run before the VM's scope is entered, both at script level and
/// in each enclosing function: at each level, the statements before the one containing `body`.
pub(super) fn prelude<'a>(
    script: Script<'a>,
    body: &'a FunctionBody<'a>,
) -> Vec<&'a Statement<'a>> {
    let mut enclosing: Vec<&'a [Statement<'a>]> = script
        .nodes
        .ancestor_kinds(body.node_id.get())
        .filter_map(|kind| match kind {
            AstKind::Function(function) => function.body.as_deref(),
            _ => None,
        })
        .filter(|enclosing| !ptr::eq(*enclosing, body))
        .map(|enclosing| &enclosing.statements[..])
        .collect();
    enclosing.push(&script.program.body);
    let mut prelude = Vec::new();
    for statements in enclosing.into_iter().rev() {
        let Some(index) = statements
            .iter()
            .position(|statement| statement.span().contains_inclusive(body.span))
        else {
            break;
        };
        prelude.extend(&statements[..index]);
    }
    prelude
}

/// Functions declared beside the class: handlers and their helpers.
pub(super) fn functions<'a>(
    statements: &'a [Statement<'a>],
) -> HashMap<SymbolId, &'a Function<'a>> {
    statements
        .iter()
        .filter_map(|statement| match statement {
            Statement::FunctionDeclaration(function) => {
                Some((function.id.as_ref()?.symbol_id(), &**function))
            }
            _ => None,
        })
        .collect()
}

/// Collects all functions within `body`'s span, including nested declarations.
/// This is needed for realm factories where `gbb` and other functions are nested
/// inside `start` rather than being direct declarations of the body.
pub(super) fn realm_functions<'a>(
    script: Script<'a>,
    body: &'a FunctionBody<'a>,
) -> HashMap<SymbolId, &'a Function<'a>> {
    script
        .functions()
        .filter(|function| body.span.contains_inclusive(function.span))
        .filter_map(|function| Some((function.id.as_ref()?.symbol_id(), function)))
        .collect()
}

/// Every parameter, if each is a plain identifier: no pattern, default, or rest.
pub(super) fn parameters<'a>(
    parameters: &'a FormalParameters<'a>,
) -> Option<Vec<&'a BindingIdentifier<'a>>> {
    if parameters.rest.is_some() {
        return None;
    }
    (0..parameters.items.len())
        .map(|index| parameter(parameters, index))
        .collect()
}

/// The parameter at `index`, if it is a plain identifier.
pub(super) fn parameter<'a>(
    parameters: &'a FormalParameters<'a>,
    index: usize,
) -> Option<&'a BindingIdentifier<'a>> {
    let parameter = parameters.items.get(index)?;
    match &parameter.pattern {
        BindingPattern::BindingIdentifier(name) if parameter.initializer.is_none() => Some(name),
        _ => None,
    }
}

/// The number of parameters, including a rest parameter.
pub(super) fn parameter_count(parameters: &FormalParameters<'_>) -> usize {
    parameters.items.len() + usize::from(parameters.rest.is_some())
}

/// The constructor's statements.
pub(super) fn constructor<'a>(class: &'a Class<'a>) -> Result<&'a [Statement<'a>]> {
    class
        .body
        .body
        .iter()
        .find_map(|element| match element {
            ClassElement::MethodDefinition(method)
                if method.kind == MethodDefinitionKind::Constructor =>
            {
                Some(&method.value.body.as_deref()?.statements[..])
            }
            _ => None,
        })
        .context("the VM class has no constructor")
}

/// A register index read from a machine field, optionally XORed with a proven constant.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(super) enum RegisterIndex {
    Field(String),
    Xor { field: String, xor: u8 },
}

/// What a local of the run function holds.
#[derive(Clone)]
enum Source {
    Parameter(usize),
    /// `<machine>.<name>`.
    Field(String),
    /// A computed register index based on a machine field.
    Index(RegisterIndex),
    /// Register read as `<read>(<registers>, <index>)`. Both the register file and index come
    /// from fields or field-derived constants.
    Register {
        registers: String,
        index: RegisterIndex,
        read: SymbolId,
    },
    /// A local zero-argument function or arrow, resolved only when its body is one direct call.
    Alias(Span),
}

/// Register layout and state setup recovered from the run function.
pub(super) struct RunFunction<'ast> {
    pub members: Members,
    /// Field containing the register file. Fields on that file identify the program counter and
    /// dispatch key registers.
    pub registers: String,
    /// Fields containing the cells and program register indices.
    pub cells: String,
    pub program: RegisterIndex,
    pub accessors: Option<Accessors<'ast>>,
    pub dispatch: DispatchLoop<'ast>,
}

/// The register file's reader, `read(registers, index)`, and writer,
/// `write(registers, index, value)`, which the run function calls.
#[derive(Clone, Copy)]
pub(crate) struct Accessors<'ast> {
    pub read: &'ast Function<'ast>,
    pub write: &'ast Function<'ast>,
    pub members: Members,
}

/// Dispatch function declared beside the class and called by the run function with the machine.
/// Both dispatch loops dispatch the same handlers.
pub(crate) struct DispatchLoop<'ast> {
    pub function: &'ast Function<'ast>,
    /// Argument values passed by the run function, in parameter order.
    pub arguments: Vec<Argument>,
    /// Register layout: realm uses indexed handlers (skipping deferred elisions), legacy uses
    /// array-dispatch handlers (rejecting elisions).
    pub members: Members,
}

/// Argument passed from the run function to a dispatch loop.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Argument {
    Machine,
    Registers,
    Program,
    Selector(u32),
    Other,
}

impl DispatchLoop<'_> {
    /// The parameter receiving the machine.
    pub(crate) fn machine(&self) -> Option<SymbolId> {
        let position = self
            .arguments
            .iter()
            .position(|argument| *argument == Argument::Machine)?;
        Some(parameter(&self.function.params, position)?.symbol_id())
    }
}

/// Positions of dispatch parameters read as `parameter[index]`. Literal properties, including the
/// array-dispatch guard's `parameter["length"]`, are not program-byte reads. Nested functions have
/// their own parameters and are deliberately not traversed.
fn byte_read_arguments(script: Script<'_>, function: &Function<'_>) -> Vec<usize> {
    struct ByteReads<'a> {
        script: Script<'a>,
        parameters: Vec<SymbolId>,
        found: Vec<usize>,
    }

    impl<'a> Visit<'a> for ByteReads<'a> {
        fn visit_expression(&mut self, expression: &Expression<'a>) {
            if let Expression::ComputedMemberExpression(member) = expression
                && !matches!(
                    member.expression.without_parentheses(),
                    Expression::StringLiteral(_)
                )
                && let Expression::Identifier(object) = member.object.without_parentheses()
                && let Some(symbol) = self.script.symbol(object)
                && let Some(position) = self
                    .parameters
                    .iter()
                    .position(|parameter| *parameter == symbol)
                && !self.found.contains(&position)
            {
                self.found.push(position);
            }
            walk::walk_expression(self, expression);
        }

        fn visit_function(&mut self, _: &Function<'a>, _: ScopeFlags) {}

        fn visit_arrow_function_expression(&mut self, _: &ArrowFunctionExpression<'a>) {}
    }

    let Some(parameters) = parameters(&function.params) else {
        return Vec::new();
    };
    let mut reads = ByteReads {
        script,
        parameters: parameters
            .into_iter()
            .map(|parameter| parameter.symbol_id())
            .collect(),
        found: Vec::new(),
    };
    if let Some(body) = function.body.as_deref() {
        reads.visit_function_body(body);
    }
    reads.found.sort_unstable();
    reads.found
}

/// The locals of the run function and what they hold.
struct Locals<'a> {
    script: Script<'a>,
    /// The parameter receiving the machine.
    machine: SymbolId,
    sources: HashMap<Binding<'a>, Source>,
    /// Loads that replace a field index with the value read from that same index.
    self_reads: Vec<RegisterIndex>,
}

/// Visits run-body expression statements in source order through control-flow containers. Nested
/// functions have their own locals and are deliberately not traversed.
fn run_number(
    script: Script<'_>,
    constants: &HashMap<SymbolId, f64>,
    expression: &Expression<'_>,
) -> Option<f64> {
    ast::fold_number(expression, &|leaf| match leaf {
        Expression::Identifier(reference) => script
            .symbol(reference)
            .and_then(|symbol| constants.get(&symbol))
            .copied(),
        _ => None,
    })
    .filter(|number| number.is_finite())
}

fn ordered_run_switch<'a>(
    script: Script<'a>,
    init: Option<&ForStatementInit<'a>>,
    switch: &'a SwitchStatement<'a>,
    selector: &IdentifierReference<'a>,
    visitor: &mut impl FnMut(&'a Expression<'a>),
) -> Result<()> {
    let selector = script.symbol(selector).context("selector is not local")?;
    let mut constants = numeric_constants(script);
    let mut initial = None;
    let mut found_initial = false;
    let mut record = |symbol, expression: &Expression<'a>| -> Result<()> {
        let value = run_number(script, &constants, expression);
        if let Some(value) = value {
            constants.insert(symbol, value);
        }
        if symbol == selector {
            ensure!(!found_initial, "ambiguous selector initial value");
            found_initial = true;
            initial = Some(value.context("nonconstant selector initial value")?);
        }
        Ok(())
    };
    match init.context("unknown selector initial value")? {
        ForStatementInit::VariableDeclaration(declaration) => {
            for declarator in &declaration.declarations {
                let BindingPattern::BindingIdentifier(name) = &declarator.id else {
                    continue;
                };
                if let Some(init) = &declarator.init {
                    record(name.symbol_id(), init)?;
                }
            }
        }
        init => {
            let expression = init.as_expression().context("unknown selector initial value")?;
            let expressions: Vec<_> = match expression.without_parentheses() {
                Expression::SequenceExpression(sequence) => sequence.expressions.iter().collect(),
                expression => vec![expression],
            };
            for expression in expressions {
                if let Expression::AssignmentExpression(assignment) = expression
                    && let AssignmentTarget::AssignmentTargetIdentifier(name) = &assignment.left
                {
                    let symbol = script.symbol(name).context("selector assignment is global")?;
                    record(symbol, &assignment.right)?;
                }
            }
        }
    }
    ensure!(found_initial, "unknown selector initial value");
    let mut current = initial.expect("the selector initial was recorded");

    let mut cases = Vec::with_capacity(switch.cases.len());
    for case in &switch.cases {
        let test = case.test.as_ref().context("selector default case")?;
        let label = run_number(script, &constants, test).context("nonconstant selector case")?;
        ensure!(
            !cases.iter().any(|(other, _)| *other == label),
            "ambiguous selector case"
        );
        cases.push((label, case));
    }
    let mut visited = Vec::with_capacity(cases.len());
    let mut ordered = Vec::with_capacity(cases.len());
    loop {
        ensure!(!visited.contains(&current), "selector cycle");
        let Some((_, case)) = cases.iter().find(|(label, _)| *label == current) else {
            ensure!(!ordered.is_empty(), "unknown selector initial value");
            ensure!(ordered.len() == cases.len(), "unvisited selector cases");
            break;
        };
        visited.push(current);
        ordered.push(*case);
        current = case_transition(script, &constants, selector, &case.consequent)?;
        ensure!(ordered.len() <= cases.len(), "selector cycle");
    }
    for case in ordered {
        run_expressions(script, &case.consequent, visitor)?;
    }
    Ok(())
}

fn case_transition(
    script: Script<'_>,
    constants: &HashMap<SymbolId, f64>,
    selector: SymbolId,
    statements: &[Statement<'_>],
) -> Result<f64> {
    statements_transition(script, constants, selector, statements)?
        .context("nonconstant selector transition")
}

fn statements_transition(
    script: Script<'_>,
    constants: &HashMap<SymbolId, f64>,
    selector: SymbolId,
    statements: &[Statement<'_>],
) -> Result<Option<f64>> {
    let mut next = None;
    for statement in statements {
        if let Some(value) = statement_transition(script, constants, selector, statement)? {
            next = Some(value);
        }
    }
    Ok(next)
}

fn statement_transition(
    script: Script<'_>,
    constants: &HashMap<SymbolId, f64>,
    selector: SymbolId,
    statement: &Statement<'_>,
) -> Result<Option<f64>> {
    match statement {
        Statement::ExpressionStatement(statement) => {
            expression_transition(script, constants, selector, &statement.expression)
        }
        Statement::BlockStatement(block) => {
            statements_transition(script, constants, selector, &block.body)
        }
        Statement::IfStatement(branch) => {
            let consequent = statement_transition(script, constants, selector, &branch.consequent)?;
            let alternate = branch
                .alternate
                .as_ref()
                .map(|statement| statement_transition(script, constants, selector, statement))
                .transpose()?;
            match (consequent, alternate) {
                (Some(next), Some(Some(other))) if next == other => Ok(Some(next)),
                (None, None) | (None, Some(None)) => Ok(None),
                _ => bail!("ambiguous selector transition"),
            }
        }
        Statement::TryStatement(attempt) => {
            let block = statements_transition(script, constants, selector, &attempt.block.body)?;
            let handler = attempt
                .handler
                .as_ref()
                .map(|handler| statements_transition(script, constants, selector, &handler.body.body))
                .transpose()?;
            if let Some(finalizer) = &attempt.finalizer
                && let Some(next) =
                    statements_transition(script, constants, selector, &finalizer.body)?
            {
                return Ok(Some(next));
            }
            match (block, handler) {
                (next, None) => Ok(next),
                (Some(next), Some(Some(other))) if next == other => Ok(Some(next)),
                (None, Some(None)) => Ok(None),
                _ => bail!("ambiguous selector transition"),
            }
        }
        Statement::ForStatement(looping) => {
            ensure!(
                statement_transition(script, constants, selector, &looping.body)?.is_none(),
                "ambiguous selector transition"
            );
            Ok(None)
        }
        Statement::WhileStatement(looping) => {
            ensure!(
                statement_transition(script, constants, selector, &looping.body)?.is_none(),
                "ambiguous selector transition"
            );
            Ok(None)
        }
        Statement::DoWhileStatement(looping) => {
            ensure!(
                statement_transition(script, constants, selector, &looping.body)?.is_none(),
                "ambiguous selector transition"
            );
            Ok(None)
        }
        Statement::SwitchStatement(_) => bail!("ambiguous selector transition"),
        _ => Ok(None),
    }
}

fn expression_transition(
    script: Script<'_>,
    constants: &HashMap<SymbolId, f64>,
    selector: SymbolId,
    expression: &Expression<'_>,
) -> Result<Option<f64>> {
    match expression.without_parentheses() {
        Expression::AssignmentExpression(assignment) => {
            if let AssignmentTarget::AssignmentTargetIdentifier(name) = &assignment.left
                && script.symbol(name) == Some(selector)
            {
                ensure!(
                    assignment.operator == AssignmentOperator::Assign,
                    "nonconstant selector transition"
                );
                return constant_tail(script, constants, &assignment.right).map(Some);
            }
            if assignment.operator == AssignmentOperator::Assign {
                expression_transition(script, constants, selector, &assignment.right)
            } else {
                Ok(None)
            }
        }
        Expression::SequenceExpression(sequence) => {
            let mut next = None;
            for expression in &sequence.expressions {
                if let Some(value) = expression_transition(script, constants, selector, expression)?
                {
                    next = Some(value);
                }
            }
            Ok(next)
        }
        Expression::UpdateExpression(update) => {
            if let SimpleAssignmentTarget::AssignmentTargetIdentifier(name) = &update.argument
                && script.symbol(name) == Some(selector)
            {
                bail!("nonconstant selector transition")
            }
            Ok(None)
        }
        _ => Ok(None),
    }
}

fn constant_tail(
    script: Script<'_>,
    constants: &HashMap<SymbolId, f64>,
    expression: &Expression<'_>,
) -> Result<f64> {
    let expression = expression.without_parentheses();
    if let Expression::SequenceExpression(sequence) = expression {
        let last = sequence.expressions.last().context("empty selector transition")?;
        return constant_tail(script, constants, last);
    }
    run_number(script, constants, expression).context("nonconstant selector transition")
}

fn run_expressions<'a>(
    script: Script<'a>,
    statements: &'a [Statement<'a>],
    visitor: &mut impl FnMut(&'a Expression<'a>),
) -> Result<()> {
    for statement in statements {
        run_expression_statement(script, statement, visitor)?;
    }
    Ok(())
}

fn run_expression<'a>(
    expression: &'a Expression<'a>,
    visitor: &mut impl FnMut(&'a Expression<'a>),
) {
    match expression {
        Expression::SequenceExpression(sequence) => {
            for expression in &sequence.expressions {
                visitor(expression);
            }
        }
        Expression::ParenthesizedExpression(parenthesized) => {
            run_expression(&parenthesized.expression, visitor);
        }
        Expression::AssignmentExpression(assignment) => {
            run_expression(&assignment.right, visitor);
            visitor(expression);
        }
        expression => visitor(expression),
    }
}

fn run_expression_statement<'a>(
    script: Script<'a>,
    statement: &'a Statement<'a>,
    visitor: &mut impl FnMut(&'a Expression<'a>),
) -> Result<()> {
    match statement {
        Statement::ExpressionStatement(statement) => run_expression(&statement.expression, visitor),
        Statement::BlockStatement(block) => run_expressions(script, &block.body, visitor)?,
        Statement::SwitchStatement(switch) => {
            for case in &switch.cases {
                run_expressions(script, &case.consequent, visitor)?;
            }
        }
        Statement::TryStatement(attempt) => {
            run_expressions(script, &attempt.block.body, visitor)?;
            if let Some(handler) = &attempt.handler {
                run_expressions(script, &handler.body.body, visitor)?;
            }
            if let Some(finalizer) = &attempt.finalizer {
                run_expressions(script, &finalizer.body, visitor)?;
            }
        }
        Statement::IfStatement(branch) => {
            run_expression_statement(script, &branch.consequent, visitor)?;
            if let Some(alternate) = &branch.alternate {
                run_expression_statement(script, alternate, visitor)?;
            }
        }
        Statement::ForStatement(looping) => {
            if let Some(expression) = looping.init.as_ref().and_then(|init| init.as_expression()) {
                run_expression(expression, visitor);
            }
            if let Statement::SwitchStatement(switch) = &looping.body
                && let Expression::Identifier(selector) = switch.discriminant.without_parentheses()
            {
                ordered_run_switch(script, looping.init.as_ref(), switch, selector, visitor)?;
            } else {
                run_expression_statement(script, &looping.body, visitor)?;
            }
        }
        Statement::WhileStatement(looping) => {
            run_expression_statement(script, &looping.body, visitor)?
        }
        Statement::DoWhileStatement(looping) => {
            run_expression_statement(script, &looping.body, visitor)?
        }
        _ => {}
    }
    Ok(())
}

/// Tracks assignments in `run(machine, pc, key, cells)` or the realm's pc-first five-parameter
/// form, including copies of register fields and indices, program counter and key setup, storing
/// the cells argument in its register, reading the program register, and calling dispatch loops.
/// An unsupported assignment clears the known value of its local.
pub(super) fn run_function<'a>(
    script: Script<'a>,
    functions: &HashMap<SymbolId, &'a Function<'a>>,
    run: &'a Function<'a>,
) -> Result<RunFunction<'a>> {
    let body = run
        .body
        .as_deref()
        .context("the run function has no body")?;
    let machine_index = usize::from(run.params.items.len() == 5);
    let cells_parameter = run
        .params
        .items
        .len()
        .checked_sub(1)
        .context("the run function takes no cells")?;
    let machine = parameter(&run.params, machine_index)
        .context("the run function takes no machine")?
        .symbol_id();
    let sources = (0..run.params.items.len())
        .filter(|index| *index != machine_index)
        .filter_map(|index| {
            let name = parameter(&run.params, index)?;
            Some((Binding::Symbol(name.symbol_id()), Source::Parameter(index)))
        })
        .collect();
    let mut locals = Locals {
        script,
        machine,
        sources,
        self_reads: Vec::new(),
    };
    let mut cells = None;
    let mut loaded = Vec::new();
    let mut visit = |expression: &Expression<'a>| {
        if let Some((write, arguments)) = locals.call(expression)
            && let [
                Some(Source::Field(registers)),
                Some(Source::Field(index)),
                Some(Source::Parameter(parameter)),
            ] = &arguments[..]
            && *parameter == cells_parameter
        {
            cells = Some((registers.clone(), index.clone(), write));
            return;
        }
        let Expression::AssignmentExpression(assignment) = expression else {
            return;
        };
        let AssignmentTarget::AssignmentTargetIdentifier(name) = &assignment.left else {
            return;
        };
        let value = match assignment.operator {
            AssignmentOperator::Assign => locals.source(&assignment.right),
            _ => None,
        };
        if let Some(Source::Register {
            registers,
            index,
            read,
        }) = &value
        {
            loaded.push((registers.clone(), index.clone(), *read));
        }
        let binding = script.binding(name);
        match value {
            Some(value) => locals.sources.insert(binding, value),
            None => locals.sources.remove(&binding),
        };
    };
    run_expressions(script, &body.statements, &mut visit)?;
    loaded.extend(locals.sources.values().filter_map(|value| match value {
        Source::Register {
            registers,
            index,
            read,
        } => Some((registers.clone(), index.clone(), *read)),
        _ => None,
    }));
    let (registers, cells, write) =
        cells.context("the run function writes its cells argument to no register")?;
    loaded.retain(|(file, index, _)| {
        *file == registers && !matches!(index, RegisterIndex::Field(field) if field == &cells)
    });
    loaded.sort();
    loaded.dedup();
    let mut self_reads = locals.self_reads.clone();
    self_reads.sort();
    self_reads.dedup();
    let (program, read) = match (&self_reads[..], &loaded[..]) {
        ([program], _) => {
            let mut matching = loaded.iter().filter(|(_, index, _)| index == program);
            let (_, _, read) = matching
                .next()
                .context("the self-refreshing program load is missing")?;
            ensure!(
                matching.next().is_none(),
                "the program field has multiple register readers"
            );
            (program.clone(), *read)
        }
        ([], [(_, program, read)]) => (program.clone(), *read),
        ([], _) => bail!(
            "the run function loads {} registers besides its arguments",
            loaded.len()
        ),
        (self_reads, _) => bail!(
            "the run function has {} self-refreshing program loads",
            self_reads.len()
        ),
    };
    let declared = |symbol: SymbolId, what: &str| {
        functions
            .get(&symbol)
            .copied()
            .with_context(|| format!("the register {what} is not declared beside the VM class"))
    };
    let mut accessors = Accessors {
        read: declared(read, "reader")?,
        write: declared(write, "writer")?,
        members: Members::default(),
    };
    let mut calls = DispatchCall {
        script,
        functions,
        machine,
        found: None,
        switch_found: None,
        fast_array: None,
        conditional: 0,
        in_try: 0,
        shapes: DispatchShapes::default(),
    };
    calls.visit_function_body(body);
    let shapes = calls.shapes.summary();
    let (function, call) = calls
        .fast_array
        .or(calls.switch_found)
        .or(calls.found)
        .with_context(|| {
            format!("the run function calls no dispatch loop with the machine; {shapes}")
        })?;
    let arguments: Vec<Argument> = call
        .arguments
        .iter()
        .map(|argument| match ast::argument_expression(argument) {
            Expression::Identifier(name) if script.symbol(name) == Some(machine) => {
                Argument::Machine
            }
            Expression::Identifier(name) => match locals.sources.get(&script.binding(name)) {
                Some(Source::Field(field)) if *field == registers => Argument::Registers,
                Some(Source::Register { index, .. }) if *index == program => Argument::Program,
                _ => Argument::Other,
            },
            _ => Argument::Other,
        })
        .collect();
    for position in byte_read_arguments(script, function) {
        if arguments.get(position) == Some(&Argument::Registers) {
            continue;
        }
        let unloaded_field = call.arguments.get(position).is_some_and(|argument| {
            let Expression::Identifier(name) = ast::argument_expression(argument) else {
                return false;
            };
            matches!(
                locals.sources.get(&script.binding(name)),
                Some(Source::Field(_))
            )
        });
        ensure!(
            !unloaded_field,
            "dispatch byte-read argument {position} does not receive the selected program"
        );
    }
    let members = if indexed_dispatch(script, function).is_some() {
        Members::realm()
    } else {
        Members::default()
    };
    accessors.members = members;
    Ok(RunFunction {
        members,
        registers,
        cells,
        program,
        accessors: Some(accessors),
        dispatch: DispatchLoop {
            function,
            arguments,
            members,
        },
    })
}

/// Finds the first call in the run function whose first argument is the machine and whose target
/// contains a dispatch switch.
struct DispatchCall<'functions, 'a> {
    script: Script<'a>,
    functions: &'functions HashMap<SymbolId, &'a Function<'a>>,
    machine: SymbolId,
    found: Option<(&'a Function<'a>, &'a CallExpression<'a>)>,
    switch_found: Option<(&'a Function<'a>, &'a CallExpression<'a>)>,
    fast_array: Option<(&'a Function<'a>, &'a CallExpression<'a>)>,
    conditional: usize,
    in_try: usize,
    shapes: DispatchShapes,
}

#[derive(Default)]
struct DispatchShapes {
    calls: usize,
    machine_args: usize,
    field_args: usize,
    direct: usize,
    member: usize,
    plain_targets: usize,
    selector_targets: usize,
    embedded_switches: usize,
    returning_calls: usize,
    array_tables: usize,
    if_branches: usize,
    target_functions: usize,
    loops: usize,
    numeric_comparisons: usize,
    machine_calls: usize,
    returns: usize,
    nested_functions: usize,
}

impl DispatchShapes {
    fn summary(&self) -> String {
        format!(
            "dispatch_shapes=calls:{},machine_args:{},field_args:{},direct:{},member:{},plain_targets:{},selector_targets:{},embedded_switches:{},returning_calls:{},array_tables:{},if_branches:{},target_functions:{},loops:{},numeric_comparisons:{},machine_calls:{},returns:{},nested_functions:{}",
            self.calls,
            self.machine_args,
            self.field_args,
            self.direct,
            self.member,
            self.plain_targets,
            self.selector_targets,
            self.embedded_switches,
            self.returning_calls,
            self.array_tables,
            self.if_branches,
            self.target_functions,
            self.loops,
            self.numeric_comparisons,
            self.machine_calls,
            self.returns,
            self.nested_functions,
        )
    }
}

struct PlainTargetAnalysis<'a> {
    script: Script<'a>,
    switches: usize,
    arrays: usize,
    branches: usize,
    functions: usize,
    loops: usize,
    numeric_comparisons: usize,
    machine: Option<SymbolId>,
    machine_calls: usize,
    returns: usize,
}

impl<'a> PlainTargetAnalysis<'a> {
    fn analyze(script: Script<'a>, function: &Function<'a>) -> Self {
        let mut analysis = Self {
            script,
            switches: 0,
            arrays: 0,
            branches: 0,
            functions: 0,
            loops: 0,
            numeric_comparisons: 0,
            machine: parameter(&function.params, 0).map(|parameter| parameter.symbol_id()),
            machine_calls: 0,
            returns: 0,
        };
        if let Some(body) = function.body.as_deref() {
            analysis.visit_function_body(body);
        }
        analysis
    }
}

impl<'a> Visit<'a> for PlainTargetAnalysis<'a> {
    fn visit_switch_statement(&mut self, switch: &SwitchStatement<'a>) {
        self.switches += 1;
        walk::walk_switch_statement(self, switch);
    }

    fn visit_array_expression(&mut self, array: &ArrayExpression<'a>) {
        self.arrays += 1;
        walk::walk_array_expression(self, array);
    }

    fn visit_if_statement(&mut self, branch: &IfStatement<'a>) {
        self.branches += 1;
        self.numeric_comparisons += usize::from(numeric_comparison(&branch.test));
        walk::walk_if_statement(self, branch);
    }

    fn visit_while_statement(&mut self, looping: &WhileStatement<'a>) {
        self.loops += 1;
        walk::walk_while_statement(self, looping);
    }

    fn visit_for_statement(&mut self, looping: &ForStatement<'a>) {
        self.loops += 1;
        walk::walk_for_statement(self, looping);
    }

    fn visit_do_while_statement(&mut self, looping: &DoWhileStatement<'a>) {
        self.loops += 1;
        walk::walk_do_while_statement(self, looping);
    }

    fn visit_call_expression(&mut self, call: &CallExpression<'a>) {
        if self.machine.is_some_and(|machine| {
            call.arguments.first().is_some_and(|argument| {
                self.script
                    .refers_to(ast::argument_expression(argument), machine)
            })
        }) {
            self.machine_calls += 1;
        }
        walk::walk_call_expression(self, call);
    }

    fn visit_return_statement(&mut self, returned: &ReturnStatement<'a>) {
        self.returns += 1;
        walk::walk_return_statement(self, returned);
    }

    fn visit_function(&mut self, function: &Function<'a>, flags: ScopeFlags) {
        self.functions += 1;
        walk::walk_function(self, function, flags);
    }

    fn visit_arrow_function_expression(&mut self, arrow: &ArrowFunctionExpression<'a>) {
        self.functions += 1;
        walk::walk_arrow_function_expression(self, arrow);
    }
}

fn numeric_comparison(test: &Expression<'_>) -> bool {
    let Expression::BinaryExpression(binary) = test.without_parentheses() else {
        return false;
    };
    if !matches!(
        binary.operator,
        BinaryOperator::Equality | BinaryOperator::StrictEquality
    ) {
        return false;
    }
    let number = |expression: &Expression<'_>| ast::number(expression).is_some();
    let identifier = |expression: &Expression<'_>| {
        matches!(expression.without_parentheses(), Expression::Identifier(_))
    };
    (number(&binary.left) && identifier(&binary.right))
        || (identifier(&binary.left) && number(&binary.right))
}

impl<'a> Visit<'a> for DispatchCall<'_, 'a> {
    fn visit_if_statement(&mut self, branch: &IfStatement<'a>) {
        self.conditional += 1;
        walk::walk_if_statement(self, branch);
        self.conditional -= 1;
    }

    fn visit_try_statement(&mut self, statement: &oxc::ast::ast::TryStatement<'a>) {
        self.in_try += 1;
        walk::walk_try_statement(self, statement);
        self.in_try -= 1;
    }

    fn visit_call_expression(&mut self, call: &CallExpression<'a>) {
        self.shapes.calls += 1;
        let first = call.arguments.first().map(ast::argument_expression);
        let machine_arg = first.is_some_and(|first| self.script.refers_to(first, self.machine));
        let field_arg = first.is_some_and(|first| {
            first
                .as_member_expression()
                .is_some_and(|member| self.script.refers_to(member.object(), self.machine))
        });
        self.shapes.machine_args += usize::from(machine_arg);
        self.shapes.field_args += usize::from(field_arg);
        self.shapes.member +=
            usize::from((machine_arg || field_arg) && call.callee.as_member_expression().is_some());
        let target = if machine_arg {
            ast::direct_callee(call).and_then(|callee| {
                self.shapes.direct += 1;
                let symbol = self.script.symbol(callee)?;
                self.functions.get(&symbol).copied()
            })
        } else {
            None
        };
        let switched = target
            .filter(|function| {
                first_switch_in(function).is_some()
                    || indexed_dispatch(self.script, function).is_some()
            })
            .or_else(|| {
                target.and_then(|wrapper| forwarded_dispatch(self.script, self.functions, wrapper))
            })
            .or_else(|| {
                target.and_then(|function| {
                    let machine = parameter(&function.params, 0)?.symbol_id();
                    array_dispatch_call(self.script, function, machine)
                        .ok()
                        .flatten()
                        .map(|_| function)
                })
            });
        self.shapes.plain_targets +=
            usize::from(machine_arg && target.is_some() && switched.is_none());
        if machine_arg
            && switched.is_none()
            && let Some(target) = target
        {
            let analysis = PlainTargetAnalysis::analyze(self.script, target);
            self.shapes.embedded_switches += analysis.switches;
            self.shapes.array_tables += analysis.arrays;
            self.shapes.if_branches += analysis.branches;
            self.shapes.target_functions += analysis.functions;
            self.shapes.loops += analysis.loops;
            self.shapes.numeric_comparisons += analysis.numeric_comparisons;
            self.shapes.machine_calls += analysis.machine_calls;
            self.shapes.returns += analysis.returns;
            self.shapes.returning_calls += usize::from(wrapper_call(target).is_some());
        }
        self.shapes.selector_targets += usize::from(
            machine_arg
                && target.is_some_and(|wrapper| {
                    selector_dispatch(self.script, self.functions, wrapper).is_some()
                }),
        );
        if machine_arg && let Some(function) = switched {
            let candidate = (
                function,
                self.script.lend(call, AstKind::as_call_expression),
            );
            let array = first_switch_in(function).is_none();
            if array && self.fast_array.is_none() && self.conditional > 0 && self.in_try == 0 {
                self.fast_array = Some(candidate);
            }
            if !array && self.switch_found.is_none() {
                self.switch_found = Some(candidate);
            }
            if self.found.is_none() {
                self.found = Some(candidate);
            }
        }
        walk::walk_call_expression(self, call);
    }

    fn visit_function(&mut self, function: &Function<'a>, flags: ScopeFlags) {
        self.shapes.nested_functions += 1;
        walk::walk_function(self, function, flags);
    }

    fn visit_arrow_function_expression(&mut self, arrow: &ArrowFunctionExpression<'a>) {
        self.shapes.nested_functions += 1;
        walk::walk_arrow_function_expression(self, arrow);
    }
}

/// Resolves a wrapper whose only effective statement returns the dispatch function with every
/// parameter forwarded in its original position. No other wrapper is transparent to extraction.
fn forwarded_dispatch<'a>(
    script: Script<'a>,
    functions: &HashMap<SymbolId, &'a Function<'a>>,
    wrapper: &'a Function<'a>,
) -> Option<&'a Function<'a>> {
    if wrapper.params.rest.is_some() {
        return None;
    }
    let call = wrapper_call(wrapper)?;
    let callee = ast::direct_callee(call)?;
    let target = functions.get(&script.symbol(callee)?)?;
    let array = parameter(&target.params, 0).is_some_and(|machine| {
        array_dispatch_call(script, target, machine.symbol_id())
            .ok()
            .flatten()
            .is_some()
    });
    if (first_switch_in(target).is_none() && !array)
        || call.arguments.len() != wrapper.params.items.len()
    {
        return None;
    }
    let exact = call.arguments.iter().enumerate().all(|(index, argument)| {
        if matches!(argument, CallArgument::SpreadElement(_)) {
            return false;
        }
        let Expression::Identifier(name) = ast::argument_expression(argument) else {
            return false;
        };
        parameter(&wrapper.params, index)
            .is_some_and(|parameter| script.symbol(name) == Some(parameter.symbol_id()))
    });
    exact.then_some(*target)
}

/// Counts a numeric-selector wrapper without selecting it. The target must accept the selector
/// and all forwarded parameters, and contain the dispatch switch.
fn selector_dispatch<'a>(
    script: Script<'a>,
    functions: &HashMap<SymbolId, &'a Function<'a>>,
    wrapper: &'a Function<'a>,
) -> Option<(&'a Function<'a>, f64)> {
    if wrapper.params.rest.is_some() {
        return None;
    }
    let call = wrapper_call(wrapper)?;
    let callee = ast::direct_callee(call)?;
    let target = functions.get(&script.symbol(callee)?)?;
    if first_switch_in(target).is_none()
        || target.params.rest.is_some()
        || target.params.items.len() != call.arguments.len()
        || call.arguments.len() != wrapper.params.items.len() + 1
        || call
            .arguments
            .iter()
            .any(|argument| matches!(argument, CallArgument::SpreadElement(_)))
    {
        return None;
    }
    let selector = ast::number(ast::argument_expression(call.arguments.first()?))?;
    let exact = call
        .arguments
        .iter()
        .skip(1)
        .enumerate()
        .all(|(index, argument)| {
            let Expression::Identifier(name) = ast::argument_expression(argument) else {
                return false;
            };
            parameter(&wrapper.params, index)
                .is_some_and(|parameter| script.symbol(name) == Some(parameter.symbol_id()))
        });
    exact.then_some((*target, selector))
}

/// Returns the sole effective returned direct call in a wrapper body.
fn wrapper_call<'a>(wrapper: &'a Function<'a>) -> Option<&'a CallExpression<'a>> {
    let body = wrapper.body.as_deref()?;
    let [Statement::ReturnStatement(returned)] = after_bare_declarations(&body.statements) else {
        return None;
    };
    let Expression::CallExpression(call) = returned.argument.as_ref()?.without_parentheses() else {
        return None;
    };
    Some(call)
}

/// An opcode handler call `(0, handlers[opcode])(machine)` and its array and opcode.
pub(crate) struct IndexedDispatch<'ast> {
    pub array: &'ast IdentifierReference<'ast>,
    #[allow(dead_code)]
    pub opcode: &'ast Expression<'ast>,
    #[allow(dead_code)]
    pub call: &'ast CallExpression<'ast>,
}

/// Finds the handler-array call in a dispatch function.
pub(crate) fn indexed_dispatch<'a>(
    script: Script<'a>,
    function: &'a Function<'a>,
) -> Option<IndexedDispatch<'a>> {
    struct Finder<'a> {
        script: Script<'a>,
        machine: SymbolId,
        found: Option<IndexedDispatch<'a>>,
    }
    impl<'a> Visit<'a> for Finder<'a> {
        fn visit_call_expression(&mut self, call: &CallExpression<'a>) {
            if self.found.is_none() {
                let call = self.script.lend(call, AstKind::as_call_expression);
                self.found = indexed_call(self.script, call, self.machine);
            }
            walk::walk_call_expression(self, call);
        }

        fn visit_function(&mut self, _: &Function<'a>, _: ScopeFlags) {}

        fn visit_arrow_function_expression(&mut self, _: &ArrowFunctionExpression<'a>) {}
    }
    let mut finder = Finder {
        script,
        machine: parameter(&function.params, 0)?.symbol_id(),
        found: None,
    };
    finder.visit_function_body(function.body.as_deref()?);
    let found = finder.found?;
    // Only match if the array is assigned via AssignmentExpression, not VariableDeclarator.
    let symbol = script.symbol(found.array)?;
    let declaration = script.scoping.symbol_declaration(symbol);
    // The array must not be declared in the dispatch function itself.
    if function
        .span()
        .contains_inclusive(script.nodes.kind(declaration).span())
    {
        return None;
    }
    let has_assignment = script.nodes.iter().any(|node| {
        let AstKind::AssignmentExpression(assignment) = node.kind() else {
            return false;
        };
        let AssignmentTarget::AssignmentTargetIdentifier(target) = &assignment.left else {
            return false;
        };
        if script.symbol(target) != Some(symbol) {
            return false;
        }
        matches!(
            assignment.right.without_parentheses(),
            Expression::ArrayExpression(_)
        )
    });
    has_assignment.then_some(found)
}

fn local_dispatch_index(script: Script<'_>, expression: &Expression<'_>) -> bool {
    match expression {
        Expression::Identifier(index) => script.symbol(index).is_some(),
        Expression::ComputedMemberExpression(member) => {
            let Expression::Identifier(object) = member.object.without_parentheses() else {
                return false;
            };
            let Expression::NumericLiteral(index) = member.expression.without_parentheses() else {
                return false;
            };
            script.symbol(object).is_some() && matches!(index.value, 0.0 | 1.0)
        }
        _ => false,
    }
}

fn indexed_call<'a>(
    script: Script<'a>,
    call: &'a CallExpression<'a>,
    machine: SymbolId,
) -> Option<IndexedDispatch<'a>> {
    let Expression::SequenceExpression(sequence) = call.callee.without_parentheses() else {
        return None;
    };
    let (last, prefix) = sequence.expressions.split_last()?;
    if prefix.is_empty() || !prefix.iter().all(|expression| {
        ast::number(expression).is_some()
            || matches!(expression, Expression::Identifier(name) if script.symbol(name).is_some())
    }) {
        return None;
    }
    let member = last.without_parentheses().as_member_expression()?;
    let MemberExpression::ComputedMemberExpression(member) = member else {
        return None;
    };
    let Expression::Identifier(array) = &member.object else {
        return None;
    };
    if script.symbol(array).is_none() || !local_dispatch_index(script, &member.expression) {
        return None;
    }
    let [argument] = &call.arguments[..] else {
        return None;
    };
    if matches!(argument, CallArgument::SpreadElement(_))
        || !script.refers_to(ast::argument_expression(argument), machine)
    {
        return None;
    }
    Some(IndexedDispatch {
        array,
        opcode: &member.expression,
        call,
    })
}

impl<'a> Locals<'a> {
    /// Resolves `<callee>(<arguments>)` for a callee the script declares, including the values
    /// of the arguments.
    fn call(&mut self, expression: &Expression<'a>) -> Option<(SymbolId, Vec<Option<Source>>)> {
        let (callee, arguments) = ast::direct_call(expression)?;
        if arguments.is_empty()
            && let Some(Source::Alias(span)) =
                self.sources.get(&self.script.binding(callee)).cloned()
        {
            if let Some((callee, arguments)) = self.alias_call(span) {
                let mut values = Vec::with_capacity(arguments.len());
                for argument in arguments {
                    values.push(self.source(ast::argument_expression(argument)));
                }
                return Some((self.script.symbol(callee)?, values));
            }
            let expression = self.alias_expression(span)?;
            if let Some(Source::Register {
                registers,
                index,
                read,
            }) = self.field_copies(expression)
            {
                return Some((
                    read,
                    vec![Some(Source::Field(registers)), Some(Source::Index(index))],
                ));
            }
            return None;
        }
        let mut values = Vec::with_capacity(arguments.len());
        for argument in arguments {
            values.push(self.source(ast::argument_expression(argument)));
        }
        Some((self.script.symbol(callee)?, values))
    }

    /// Resolves a local alias without evaluating or recursively visiting its function body.
    fn alias_call(
        &self,
        span: Span,
    ) -> Option<(&'a IdentifierReference<'a>, &'a [CallArgument<'a>])> {
        ast::direct_call(self.alias_expression(span)?.without_parentheses())
    }

    /// Returns the sole expression of a zero-parameter local alias. Larger bodies are not
    /// candidates for either direct-call resolution or machine-field copy recovery.
    fn alias_expression(&self, span: Span) -> Option<&'a Expression<'a>> {
        fn body_expression<'a>(body: &'a FunctionBody<'a>) -> Option<&'a Expression<'a>> {
            if !body.directives.is_empty() {
                return None;
            }
            let [statement] = &body.statements[..] else {
                return None;
            };
            match statement {
                Statement::ExpressionStatement(statement) => Some(&statement.expression),
                Statement::ReturnStatement(statement) => statement.argument.as_ref(),
                _ => None,
            }
        }
        self.script.nodes.iter().find_map(|node| match node.kind() {
            AstKind::Function(function)
                if function.span == span
                    && function.params.rest.is_none()
                    && function.params.items.is_empty() =>
            {
                body_expression(function.body.as_deref()?)
            }
            AstKind::ArrowFunctionExpression(function)
                if function.span == span
                    && function.params.rest.is_none()
                    && function.params.items.is_empty() =>
            {
                match &function.body {
                    ArrowFunctionBody::FunctionBody(body) => body_expression(body),
                    body => body.as_expression(),
                }
            }
            _ => None,
        })
    }

    /// Resolves an immutable local function value, rejecting reassigned helpers.
    fn immutable_function(&self, symbol: SymbolId) -> Option<&'a Function<'a>> {
        let declaration = self.script.scoping.symbol_declaration(symbol);
        match self.script.nodes.kind(declaration) {
            AstKind::Function(function) => (!self
                .script
                .scoping
                .get_resolved_references(symbol)
                .any(|reference| reference.is_write()))
            .then_some(function),
            AstKind::VariableDeclarator(declarator) => {
                if let Some(init) = &declarator.init {
                    if self
                        .script
                        .scoping
                        .get_resolved_references(symbol)
                        .any(|reference| reference.is_write())
                    {
                        return None;
                    }
                    return match init.without_parentheses() {
                        Expression::FunctionExpression(function) => Some(function),
                        _ => None,
                    };
                }
                let mut writes = self
                    .script
                    .scoping
                    .get_resolved_references(symbol)
                    .filter(|reference| reference.is_write());
                let write = writes.next()?;
                if writes.next().is_some() {
                    return None;
                }
                let node = self.script.nodes.get_node(write.node_id());
                let AstKind::AssignmentExpression(assignment) =
                    self.script.nodes.parent_node(node.id()).kind()
                else {
                    return None;
                };
                match assignment.right.without_parentheses() {
                    Expression::FunctionExpression(function) => Some(function),
                    _ => None,
                }
            }
            _ => None,
        }
    }

    /// Proves the exact four-parameter pure forwarding wrapper used for a register read. Every
    /// switch case returns the same callee and captured argument; no other call shape is accepted.
    fn is_pure_read_wrapper(&self, symbol: SymbolId) -> bool {
        let Some(function) = self.immutable_function(symbol) else {
            return false;
        };
        let Some(parameters) = parameters(&function.params) else {
            return false;
        };
        let [selector, callee, registers, captured] = &parameters[..] else {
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
            self.script.refers_to(&member.object, local)
                && ast::fold_number(&member.expression, &|_| None) == Some(index)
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
            if self.script.symbol(name) == Some(local))
        {
            return false;
        }
        let Expression::ArrayExpression(array) = &assignment.right else {
            return false;
        };
        let [first, second] = &array.elements[..] else {
            return false;
        };
        if !first.as_expression().is_some_and(|expression| {
            self.script.refers_to(expression, selector.symbol_id())
        }) || !second.as_expression().is_some_and(|expression| {
            self.script.refers_to(expression, captured.symbol_id())
        }) {
            return false;
        }
        let Expression::BinaryExpression(discriminant) = discriminant else {
            return false;
        };
        if discriminant.operator != BinaryOperator::BitwiseXOR
            || ast::number(&discriminant.left) != Some(495.0)
            || !array_read(&discriminant.right, 0.0)
        {
            return false;
        }
        let expected = [51809.0, 595600.0, 899369.0];
        if switch.cases.len() != expected.len() {
            return false;
        }
        switch.cases.iter().zip(expected).all(|(case, opcode)| {
            let Some(test) = &case.test else {
                return false;
            };
            if ast::number(test) != Some(opcode) {
                return false;
            }
            let [Statement::ReturnStatement(returned)] = &case.consequent[..] else {
                return false;
            };
            let Some(returned) = &returned.argument else {
                return false;
            };
            let Some((function, arguments)) = ast::direct_call(returned.without_parentheses())
            else {
                return false;
            };
            let [register, index] = arguments else {
                return false;
            };
            self.script.symbol(function) == Some(callee.symbol_id())
                && self.script.refers_to(
                    ast::argument_expression(register),
                    registers.symbol_id(),
                )
                && array_read(ast::argument_expression(index), 1.0)
        })
    }

    /// Reads a register through the proven `e(899270, read, registers, index)` forwarder.
    fn register_index(source: Source) -> Option<RegisterIndex> {
        match source {
            Source::Field(field) => Some(RegisterIndex::Field(field)),
            Source::Index(index) => Some(index),
            _ => None,
        }
    }

    fn register_read_wrapper(&mut self, expression: &Expression<'a>) -> Option<Source> {
        let (wrapper, arguments) = ast::direct_call(expression)?;
        let [prefix, reader, registers, index] = arguments else {
            return None;
        };
        if ast::number(ast::argument_expression(prefix)) != Some(899270.0) {
            return None;
        }
        let wrapper = self.script.symbol(wrapper)?;
        if !self.is_pure_read_wrapper(wrapper) {
            return None;
        }
        let Expression::Identifier(reader) = ast::argument_expression(reader) else {
            return None;
        };
        let reader = self.script.symbol(reader)?;
        self.immutable_function(reader)?;
        let register_source = self.source(ast::argument_expression(registers));
        let index_source = self.source(ast::argument_expression(index));
        let Some(Source::Field(registers)) = register_source else {
            return None;
        };
        let index = Self::register_index(index_source?)?;
        Some(Source::Register {
            registers,
            index,
            read: reader,
        })
    }

    /// Processes machine-field copies, sequences, and their outer assignments. Only the proven
    /// register-read wrapper is resolved; other calls and expressions are not traversed.
    fn field_copies(&mut self, expression: &Expression<'a>) -> Option<Source> {
        match expression.without_parentheses() {
            Expression::AssignmentExpression(assignment)
                if assignment.operator == AssignmentOperator::Assign =>
            {
                let previous = match &assignment.left {
                    AssignmentTarget::AssignmentTargetIdentifier(name) => {
                        self.sources.get(&self.script.binding(name)).cloned()
                    }
                    _ => None,
                };
                let value = self.field_copies(&assignment.right);
                if let AssignmentTarget::AssignmentTargetIdentifier(name) = &assignment.left {
                    let binding = self.script.binding(name);
                    if let (Some(Source::Field(field)), Some(Source::Register { index, .. })) =
                        (&previous, &value)
                        && *index == RegisterIndex::Field(field.clone())
                    {
                        self.self_reads.push(index.clone());
                    }
                    match &value {
                        Some(value) => self.sources.insert(binding, value.clone()),
                        None => self.sources.remove(&binding),
                    };
                }
                value
            }
            Expression::SequenceExpression(sequence) => {
                let mut value = None;
                for expression in &sequence.expressions {
                    value = self.field_copies(expression);
                }
                value
            }
            Expression::CallExpression(_) => self.register_read_wrapper(expression).or_else(|| {
                let (callee, _) = ast::direct_call(expression)?;
                if matches!(
                    self.sources.get(&self.script.binding(callee)),
                    Some(Source::Alias(_))
                ) {
                    return None;
                }
                self.source(expression)
            }),
            Expression::BinaryExpression(binary) if binary.operator == BinaryOperator::BitwiseXOR => {
                let Some(Source::Field(field)) = self.source(&binary.left) else {
                    return None;
                };
                let constants = numeric_constants(self.script);
                let value = ast::fold_number(&binary.right, &|leaf| match leaf {
                    Expression::Identifier(reference) => self
                        .script
                        .symbol(reference)
                        .and_then(|symbol| constants.get(&symbol))
                        .copied(),
                    _ => None,
                })?;
                Some(Source::Index(RegisterIndex::Xor {
                    field,
                    xor: convert::byte(value)?,
                }))
            }
            expression => {
                let member = expression.as_member_expression()?;
                let field = ast::member_str(member)?;
                self.script
                    .refers_to(member.object(), self.machine)
                    .then(|| Source::Field(field.to_owned()))
            }
        }
    }

    fn source(&mut self, expression: &Expression<'a>) -> Option<Source> {
        match expression {
            Expression::Identifier(name) => self.sources.get(&self.script.binding(name)).cloned(),
            Expression::ParenthesizedExpression(paren) => self.source(&paren.expression),
            Expression::FunctionExpression(function) => Some(Source::Alias(function.span)),
            Expression::ArrowFunctionExpression(function) => Some(Source::Alias(function.span)),
            Expression::CallExpression(_) => {
                let (read, arguments) = self.call(expression)?;
                let [Some(Source::Field(registers)), Some(index)] = &arguments[..]
                else {
                    return None;
                };
                let index = Self::register_index(index.clone())?;
                Some(Source::Register {
                    registers: registers.clone(),
                    index,
                    read,
                })
            }
            expression => {
                let member = expression.as_member_expression()?;
                let field = ast::member_str(member)?;
                self.script
                    .refers_to(member.object(), self.machine)
                    .then(|| Source::Field(field.to_owned()))
            }
        }
    }
}

/// Finds the string decryption function the register reader `read(registers, index)` calls as
/// `decrypt(registers.<values>[index])`.
pub(super) fn record_decoder<'a>(script: Script<'a>, read: &'a Function<'a>) -> Option<SymbolId> {
    /// Matches `<decoder>(<registers>.<values>[<index>])`.
    struct Decoders<'a> {
        script: Script<'a>,
        registers: SymbolId,
        index: SymbolId,
        found: Vec<Binding<'a>>,
    }

    impl<'a> Visit<'a> for Decoders<'a> {
        fn visit_call_expression(&mut self, call: &CallExpression<'a>) {
            if let Expression::Identifier(callee) = &call.callee
                && let [argument] = &call.arguments[..]
                && let Some(member) = ast::argument_expression(argument).as_member_expression()
                && member
                    .object()
                    .as_member_expression()
                    .is_some_and(|values| self.script.refers_to(values.object(), self.registers))
                && let MemberExpression::ComputedMemberExpression(member) = member
                && self.script.refers_to(&member.expression, self.index)
            {
                self.found.push(self.script.binding(callee));
            }
            walk::walk_call_expression(self, call);
        }
    }

    let mut decoders = Decoders {
        script,
        registers: parameter(&read.params, 0)?.symbol_id(),
        index: parameter(&read.params, 1)?.symbol_id(),
        found: Vec::new(),
    };
    decoders.visit_function(read, ScopeFlags::Function);
    let [Binding::Symbol(decoder)] = decoders.found[..] else {
        return None;
    };
    Some(decoder)
}

/// Extracts opcode and handler pairs from `case <opcode>: <handler>(<machine>); break;`.
pub(super) fn handlers<'a>(
    script: Script<'a>,
    functions: &HashMap<SymbolId, &'a Function<'a>>,
    dispatch: &DispatchLoop<'a>,
) -> Result<HashMap<u8, Handler<'a>>> {
    // Try switch-based dispatch first.
    let switches = handler_switches_in(dispatch.function);
    if !switches.is_empty() {
        let mut merged = HashMap::default();
        for switch in switches {
            let handlers = handlers_from_switch(script, functions, dispatch, switch)?;
            for (opcode, handler) in handlers {
                // Later switches override earlier ones. This allows a decoder
                // switch's opcodes to be replaced by the handler dispatch switch,
                // while extended handler switches add new opcodes.
                merged.insert(opcode, handler);
            }
        }
        return Ok(merged);
    }
    // Realm dispatch uses indexed handlers, which skip deferred elisions.
    if dispatch.members.is_realm()
        && let Some(indexed) = indexed_dispatch(script, dispatch.function)
    {
        return indexed_handlers(script, functions, indexed.array);
    }
    // Fallback: array-dispatch via computed table call `(0, IY[pc])(m)`.
    let machine = dispatch
        .machine()
        .context("the array dispatch loop takes no machine")?;
    if let Some(_table_call) = array_dispatch_call(script, dispatch.function, machine)? {
        return handlers_from_array(script, functions, dispatch);
    }
    if let Some(indexed) = indexed_dispatch(script, dispatch.function) {
        return indexed_handlers(script, functions, indexed.array);
    }
    bail!("the dispatch loop has no handler switch or array-dispatch call")
}

/// Extracts handlers from a switch statement.
fn handlers_from_switch<'a>(
    script: Script<'a>,
    functions: &HashMap<SymbolId, &'a Function<'a>>,
    dispatch: &DispatchLoop<'a>,
    switch: &'a SwitchStatement<'a>,
) -> Result<HashMap<u8, Handler<'a>>> {
    let machine = dispatch.machine();
    let is_machine = |argument: &CallArgument<'_>| {
        argument.as_expression().is_some_and(|argument| {
            machine.is_some_and(|machine| script.refers_to(argument, machine))
        })
    };
    let mut handlers = HashMap::default();
    let mut pending = Vec::new();
    for case in &switch.cases {
        let Some(test) = &case.test else { continue };
        let Expression::NumericLiteral(opcode) = test else {
            bail!("a dispatch case is not a number");
        };
        let opcode = convert::byte(opcode.value).context("a dispatch case is not an opcode")?;
        let call = case
            .consequent
            .iter()
            .find_map(|statement| match statement {
                Statement::ExpressionStatement(statement) => match &statement.expression {
                    Expression::CallExpression(call) => Some(call),
                    _ => None,
                },
                _ => None,
            });
        let Some(call) = call else {
            ensure!(
                !case
                    .consequent
                    .iter()
                    .any(|statement| { matches!(statement, Statement::BreakStatement(_)) }),
                "dispatch case {opcode} calls no handler"
            );
            pending.push(opcode);
            continue;
        };
        let Expression::Identifier(name) = &call.callee else {
            bail!("dispatch case {opcode} calls no named handler");
        };
        let function = script
            .symbol(name)
            .and_then(|symbol| functions.get(&symbol))
            .with_context(|| format!("no handler function {}", name.name))?;
        ensure!(
            call.arguments.first().is_some_and(is_machine),
            "dispatch case {opcode} does not pass the machine to {}",
            name.name
        );
        let mut arguments = vec![Value::Machine];
        for argument in &call.arguments[1..] {
            let Expression::NumericLiteral(number) = ast::argument_expression(argument) else {
                bail!(
                    "dispatch case {opcode} passes a non-numeric constant to {}",
                    name.name
                );
            };
            arguments.push(Value::Number(number.value));
        }
        let handler = Handler {
            function: HandlerFunction::Function(function),
            arguments,
        };
        for opcode in pending.drain(..).chain([opcode]) {
            let previous = handlers.insert(opcode, handler.clone());
            ensure!(previous.is_none(), "opcode {opcode} has two dispatch cases");
        }
    }
    ensure!(pending.is_empty(), "dispatch cases call no handler");
    Ok(handlers)
}

/// Extracts opcode handlers from the literal array an indexed dispatch calls.
fn indexed_handlers<'a>(
    script: Script<'a>,
    functions: &HashMap<SymbolId, &'a Function<'a>>,
    array: &'a IdentifierReference<'a>,
) -> Result<HashMap<u8, Handler<'a>>> {
    let symbol = script
        .symbol(array)
        .with_context(|| format!("the handler array {} is global", array.name))?;
    let arrays = script.nodes.iter().filter_map(|node| {
        let AstKind::AssignmentExpression(assignment) = node.kind() else {
            return None;
        };
        let AssignmentTarget::AssignmentTargetIdentifier(target) = &assignment.left else {
            return None;
        };
        if script.symbol(target) != Some(symbol) {
            return None;
        }
        match assignment.right.without_parentheses() {
            Expression::ArrayExpression(array) => Some(&**array),
            _ => None,
        }
    });
    let array = candidates::exactly_one(arrays, "handler array")?;
    let mut handlers = HashMap::default();
    for (index, element) in array.elements.iter().enumerate() {
        let opcode = u8::try_from(index).context("the handler array has too many entries")?;
        let expression = match element {
            ArrayExpressionElement::Elision(_) => continue,
            ArrayExpressionElement::SpreadElement(_) => {
                bail!("handler {opcode} spreads another array")
            }
            element => element
                .as_expression()
                .with_context(|| format!("handler {opcode} is not a function"))?,
        };
        let function = match expression {
            Expression::FunctionExpression(function) => HandlerFunction::Function(function),
            Expression::ArrowFunctionExpression(arrow) => HandlerFunction::Arrow(arrow),
            Expression::Identifier(name) => HandlerFunction::Function(
                script
                    .symbol(name)
                    .and_then(|symbol| functions.get(&symbol))
                    .copied()
                    .with_context(|| format!("no handler function {}", name.name))?,
            ),
            _ => bail!(
                "handler {opcode} is not a function at {:?}",
                expression.span()
            ),
        };
        let handler = Handler {
            function,
            arguments: vec![Value::Machine],
        };
        let previous = handlers.insert(opcode, handler);
        ensure!(previous.is_none(), "opcode {opcode} has two handlers");
    }
    Ok(handlers)
}

/// Extracts handlers from array-dispatch pattern: `(0, IY[pc])(m)` where `IY` is an
/// ArrayExpression initialized outside the function containing handler identifiers and
/// inline function expressions.
fn handlers_from_array<'a>(
    script: Script<'a>,
    functions: &HashMap<SymbolId, &'a Function<'a>>,
    dispatch: &DispatchLoop<'a>,
) -> Result<HashMap<u8, Handler<'a>>> {
    let machine = dispatch
        .machine()
        .context("the array dispatch loop takes no machine")?;
    let table_call = array_dispatch_call(script, dispatch.function, machine)?
        .context("the dispatch loop has no array-dispatch call")?;
    let table_array = resolve_table_array(script, table_call.table)?;
    let mut handlers = HashMap::default();

    for (index, element) in table_array.elements.iter().enumerate() {
        let opcode = convert::byte(index as f64)
            .with_context(|| format!("array index {index} is not a valid opcode"))?;
        let expression = match element {
            ArrayExpressionElement::Elision(_) | ArrayExpressionElement::SpreadElement(_) => {
                unreachable!("resolve_table_array rejects holes and spreads")
            }
            element => element
                .as_expression()
                .context("array table entry is empty")?,
        };
        let function = match expression {
            Expression::Identifier(name) => {
                let function = script
                    .symbol(name)
                    .and_then(|symbol| functions.get(&symbol))
                    .with_context(|| {
                        format!("no handler function {} at index {index}", name.name)
                    })?;
                HandlerFunction::Function(function)
            }
            Expression::FunctionExpression(function) => HandlerFunction::Function(function),
            Expression::ArrowFunctionExpression(arrow) => HandlerFunction::Arrow(arrow),
            _ => bail!("invalid table entry at index {index}: not a function"),
        };
        let handler = Handler {
            function,
            arguments: vec![Value::Machine],
        };
        handlers.insert(opcode, handler);
    }

    Ok(handlers)
}

/// The sole detached array-dispatch call in a dispatch function.
#[derive(Clone, Copy)]
pub(crate) struct ArrayDispatchCall<'a> {
    /// The call expression `(0, IY[pc])(m)`.
    pub call: &'a CallExpression<'a>,
    /// The local table identifier `IY`.
    pub table: &'a IdentifierReference<'a>,
    /// The local opcode index expression `pc`.
    pub index: &'a Expression<'a>,
}

/// Finds the sole exact `(0, IY[pc])(machine)` call in `function`. Every sequence prefix element
/// must be numeric, the table and index must resolve to local symbols, and the machine must be the
/// only argument. Nested functions are skipped; multiple dispatch sites are ambiguous.
pub(crate) fn array_dispatch_call<'a>(
    script: Script<'a>,
    function: &'a Function<'a>,
    machine: SymbolId,
) -> Result<Option<ArrayDispatchCall<'a>>> {
    struct Finder<'a> {
        script: Script<'a>,
        machine: SymbolId,
        found: Option<ArrayDispatchCall<'a>>,
        ambiguous: bool,
    }

    impl<'a> Visit<'a> for Finder<'a> {
        fn visit_call_expression(&mut self, call: &CallExpression<'a>) {
            let call = self.script.lend(call, AstKind::as_call_expression);
            if let Some(candidate) = detached_array_call(self.script, call, self.machine) {
                self.ambiguous |= self.found.replace(candidate).is_some();
            }
            walk::walk_call_expression(self, call);
        }

        fn visit_function(&mut self, _: &Function<'a>, _: ScopeFlags) {}

        fn visit_arrow_function_expression(&mut self, _: &ArrowFunctionExpression<'a>) {}
    }

    let body = function
        .body
        .as_deref()
        .context("the dispatch loop function has no body")?;
    let mut finder = Finder {
        script,
        machine,
        found: None,
        ambiguous: false,
    };
    finder.visit_function_body(body);
    ensure!(
        !finder.ambiguous,
        "the dispatch loop has multiple array-dispatch calls"
    );
    Ok(finder.found)
}

/// Matches the exact detached callee and machine-only argument list.
fn detached_array_call<'a>(
    script: Script<'a>,
    call: &'a CallExpression<'a>,
    machine: SymbolId,
) -> Option<ArrayDispatchCall<'a>> {
    let [argument] = &call.arguments[..] else {
        return None;
    };
    if matches!(argument, CallArgument::SpreadElement(_))
        || !script.refers_to(ast::argument_expression(argument), machine)
    {
        return None;
    }
    let Expression::SequenceExpression(sequence) = call.callee.without_parentheses() else {
        // A direct `IY[pc](m)` call supplies `IY` as `this`, unlike the detached form.
        return None;
    };
    let (last, prefix) = sequence.expressions.split_last()?;
    if prefix.is_empty() || !prefix.iter().all(|expression| {
        ast::number(expression).is_some()
            || matches!(expression, Expression::Identifier(name) if script.symbol(name).is_some())
    }) {
        return None;
    }
    let member = last.without_parentheses().as_member_expression()?;
    let MemberExpression::ComputedMemberExpression(computed) = member else {
        return None;
    };
    let Expression::Identifier(table) = &computed.object else {
        return None;
    };
    if script.symbol(table).is_none() || !local_dispatch_index(script, &computed.expression) {
        return None;
    }
    Some(ArrayDispatchCall {
        call,
        table,
        index: &computed.expression,
    })
}

/// Resolves a table identifier to its immutable array-literal initializer.
///
/// Supports both direct initialization (`var IY = [...]`) and deferred assignment
/// (`var IY; ... IY = [...]`). For deferred assignment, exactly one write reference
/// must exist and its parent must be an `AssignmentExpression` whose right side is
/// the array literal. Multiple deferred writes are rejected.
pub(crate) fn resolve_table_array<'a>(
    script: Script<'a>,
    table_name: &IdentifierReference<'a>,
) -> Result<&'a ArrayExpression<'a>> {
    let symbol = script
        .symbol(table_name)
        .with_context(|| format!("table {} is not a local variable", table_name.name))?;

    let declaration = script.scoping.symbol_declaration(symbol);
    let AstKind::VariableDeclarator(declarator) = script.nodes.kind(declaration) else {
        bail!("table {} is not declared as a variable", table_name.name);
    };

    // Determine the effective initializer: either the declarator's init expression
    // or a single deferred assignment's right-hand side.
    let init = if let Some(init) = &declarator.init {
        // Table has an initializer — reject any writes (reassignment).
        ensure!(
            !script
                .scoping
                .get_resolved_references(symbol)
                .any(|reference| reference.is_write()),
            "table {} is reassigned",
            table_name.name
        );
        init
    } else {
        // No initializer — look for exactly one deferred assignment.
        let writes = script
            .scoping
            .get_resolved_references(symbol)
            .filter(|reference| reference.is_write())
            .collect::<Vec<_>>();
        let [write] = writes.as_slice() else {
            if writes.is_empty() {
                bail!("table {} has no initializer", table_name.name);
            } else {
                bail!("table {} is reassigned", table_name.name);
            }
        };
        let node = script.nodes.get_node(write.node_id());
        let AstKind::AssignmentExpression(assignment) = script.nodes.parent_node(node.id()).kind()
        else {
            bail!("table {} has no initializer", table_name.name);
        };
        &assignment.right
    };

    ensure!(
        !table_mutated(script, symbol),
        "table {} is mutated",
        table_name.name
    );

    let Expression::ArrayExpression(array) = init else {
        bail!(
            "table {} is not initialized with an array literal",
            table_name.name
        );
    };
    for (index, element) in array.elements.iter().enumerate() {
        match element {
            ArrayExpressionElement::Elision(_) => {
                bail!("array table has elision at index {index}")
            }
            ArrayExpressionElement::SpreadElement(_) => {
                bail!("array table has spread element at index {index}")
            }
            _ => {}
        }
    }
    Ok(array)
}

/// Finds writes to table elements and calls to array methods that mutate the table in place.
fn table_mutated(script: Script<'_>, table: SymbolId) -> bool {
    struct Mutations<'a> {
        script: Script<'a>,
        table: SymbolId,
        found: bool,
    }

    impl Mutations<'_> {
        fn member(&self, member: &MemberExpression<'_>) -> bool {
            self.script.refers_to(member.object(), self.table)
        }
    }

    impl<'a> Visit<'a> for Mutations<'a> {
        fn visit_assignment_expression(&mut self, assignment: &AssignmentExpression<'a>) {
            if assignment
                .left
                .as_member_expression()
                .is_some_and(|member| self.member(member))
            {
                self.found = true;
            }
            walk::walk_assignment_expression(self, assignment);
        }

        fn visit_update_expression(&mut self, update: &UpdateExpression<'a>) {
            if update
                .argument
                .as_member_expression()
                .is_some_and(|member| self.member(member))
            {
                self.found = true;
            }
            walk::walk_update_expression(self, update);
        }

        fn visit_unary_expression(&mut self, unary: &UnaryExpression<'a>) {
            if unary.operator == UnaryOperator::Delete
                && unary
                    .argument
                    .as_member_expression()
                    .is_some_and(|member| self.member(member))
            {
                self.found = true;
            }
            walk::walk_unary_expression(self, unary);
        }

        fn visit_call_expression(&mut self, call: &CallExpression<'a>) {
            const MUTATING: [&str; 7] = [
                "push",
                "pop",
                "splice",
                "sort",
                "reverse",
                "fill",
                "copyWithin",
            ];
            if call
                .callee
                .without_parentheses()
                .as_member_expression()
                .is_some_and(|member| {
                    self.member(member)
                        && ast::member_str(member).is_some_and(|name| MUTATING.contains(&name))
                })
            {
                self.found = true;
            }
            walk::walk_call_expression(self, call);
        }
    }

    let mut mutations = Mutations {
        script,
        table,
        found: false,
    };
    mutations.visit_program(script.program);
    mutations.found
}

/// Finds the first dispatch switch in the body of `function`.
fn first_switch_in<'a>(function: &'a Function<'a>) -> Option<&'a SwitchStatement<'a>> {
    function
        .body
        .as_deref()?
        .statements
        .iter()
        .find_map(first_switch)
}

/// Finds all switches with direct handler calls, skipping opcode-decoding switches.
/// Multiple handler dispatch switches may exist, each covering a subset of opcodes.
fn handler_switches_in<'a>(function: &'a Function<'a>) -> Vec<&'a SwitchStatement<'a>> {
    let mut found = Vec::new();
    let Some(body) = function.body.as_deref() else {
        return found;
    };
    for statement in body.statements.iter() {
        handler_switches(statement, &mut found);
    }
    found
}

fn handler_switches<'a>(statement: &'a Statement<'a>, found: &mut Vec<&'a SwitchStatement<'a>>) {
    match statement {
        Statement::SwitchStatement(switch) => {
            let calls = switch.cases.iter().any(|case| {
                case.consequent.iter().any(|statement| {
                    matches!(
                        statement,
                        Statement::ExpressionStatement(expression)
                            if matches!(&expression.expression, Expression::CallExpression(_))
                    )
                })
            });
            let jumps = switch.cases.iter().any(|case| {
                case.consequent.iter().any(|statement| {
                    matches!(
                        statement,
                        Statement::BreakStatement(_) | Statement::ContinueStatement(_)
                    )
                })
            });
            let returns = switch.cases.iter().any(|case| {
                case.consequent
                    .iter()
                    .any(|statement| matches!(statement, Statement::ReturnStatement(_)))
            });
            if calls && jumps && !returns {
                found.push(switch);
            }
        }
        Statement::BlockStatement(block) => {
            for statement in &block.body {
                handler_switches(statement, found);
            }
        }
        Statement::WhileStatement(looping) => handler_switches(&looping.body, found),
        Statement::ForStatement(looping) => handler_switches(&looping.body, found),
        Statement::IfStatement(branch) => {
            handler_switches(&branch.consequent, found);
            if let Some(alternate) = &branch.alternate {
                handler_switches(alternate, found);
            }
        }
        Statement::TryStatement(attempt) => {
            for statement in &attempt.block.body {
                handler_switches(statement, found);
            }
        }
        _ => {}
    }
}

/// Finds the first dispatch `switch`; both dispatch loops use the same form.
fn first_switch<'a>(statement: &'a Statement<'a>) -> Option<&'a SwitchStatement<'a>> {
    match statement {
        Statement::SwitchStatement(switch) => Some(switch),
        Statement::BlockStatement(block) => block.body.iter().find_map(first_switch),
        Statement::WhileStatement(looping) => first_switch(&looping.body),
        Statement::ForStatement(looping) => first_switch(&looping.body),
        Statement::IfStatement(branch) => {
            first_switch(&branch.consequent).or_else(|| first_switch(branch.alternate.as_ref()?))
        }
        Statement::TryStatement(attempt) => attempt.block.body.iter().find_map(first_switch),
        _ => None,
    }
}

/// A program runner installed directly or produced by a realm factory.
struct Runner<'ast> {
    /// The global property the runner is installed under. The name is random.
    name: &'ast str,
    kind: RunnerKind<'ast>,
    span: Span,
}

enum RunnerKind<'ast> {
    /// `<global>.<name> = function(p) { return <run>(new <Class>(p), pc, key, []); }`.
    Legacy {
        run: &'ast IdentifierReference<'ast>,
        class: &'ast IdentifierReference<'ast>,
        pc: f64,
        key: f64,
    },
    Realm(Found<'ast>),
}

impl<'ast> Runner<'ast> {
    fn installed_by(
        script: Script<'ast>,
        assignment: &'ast AssignmentExpression<'ast>,
    ) -> Option<Self> {
        let target = assignment.left.as_member_expression()?;
        if matches!(target.object(), Expression::Super(_)) {
            return None;
        }
        let name = ast::member_str(target)?;
        if let Some(runner) = Self::direct(assignment, name) {
            return Some(runner);
        }
        let mut definitions = script
            .functions()
            .filter(|function| assignment.right.span().contains_inclusive(function.span))
            .filter_map(|function| realm_definition(script, function));
        if let Some(found) = definitions.next() {
            // Merge nested Found.body spans: choose the innermost body when one
            // contains another, and reject disjoint ambiguous bodies.
            let mut merged = found;
            for other in definitions {
                if merged.body.span.contains_inclusive(other.body.span) {
                    merged = other;
                } else if !other.body.span.contains_inclusive(merged.body.span) {
                    return None;
                }
            }
            return Some(Self {
                name,
                kind: RunnerKind::Realm(merged),
                span: assignment.span,
            });
        }
        if let Some(runner) = Self::factory(script, assignment, name) {
            return Some(runner);
        }
        None
    }

    fn direct(assignment: &'ast AssignmentExpression<'ast>, name: &'ast str) -> Option<Self> {
        fn returned<'body, 'ast>(
            body: &'body FunctionBody<'ast>,
        ) -> Option<&'body Expression<'ast>> {
            if !body.directives.is_empty() {
                return None;
            }
            let [Statement::ReturnStatement(returned)] = after_bare_declarations(&body.statements)
            else {
                return None;
            };
            returned.argument.as_ref()
        }
        let returned = match &assignment.right {
            Expression::FunctionExpression(function) => returned(function.body.as_deref()?)?,
            Expression::ArrowFunctionExpression(function) => match &function.body {
                ArrowFunctionBody::FunctionBody(body) => returned(body)?,
                body => body.as_expression()?,
            },
            _ => return None,
        };
        let (run, [machine, pc, key, _]) = ast::direct_call(returned)? else {
            return None;
        };
        let (
            Expression::NewExpression(machine),
            Expression::NumericLiteral(pc),
            Expression::NumericLiteral(key),
        ) = (
            ast::argument_expression(machine),
            ast::argument_expression(pc),
            ast::argument_expression(key),
        )
        else {
            return None;
        };
        let Expression::Identifier(class) = &machine.callee else {
            return None;
        };
        Some(Self {
            name,
            kind: RunnerKind::Legacy {
                run,
                class,
                pc: pc.value,
                key: key.value,
            },
            span: assignment.span,
        })
    }

    fn factory(
        script: Script<'ast>,
        assignment: &'ast AssignmentExpression<'ast>,
        name: &'ast str,
    ) -> Option<Self> {
        let Expression::CallExpression(call) = &assignment.right else {
            return None;
        };
        let Expression::FunctionExpression(function) = call.callee.without_parentheses() else {
            return None;
        };
        let body = function.body.as_deref()?;
        let returns = direct_returns(script, body);
        for returned in returns.iter().rev() {
            let Some(expression) = returned.argument.as_ref() else {
                continue;
            };
            if let Some(runner) = Self::factory_direct(expression, name) {
                return Some(runner);
            }
            if let Some(inner) = factory_function(expression) {
                return Self::factory_nested(script, inner, name);
            }
        }
        None
    }

    fn factory_direct(expression: &'ast Expression<'ast>, name: &'ast str) -> Option<Self> {
        fn returned<'body, 'ast>(
            body: &'body FunctionBody<'ast>,
        ) -> Option<&'body Expression<'ast>> {
            if !body.directives.is_empty() {
                return None;
            }
            let [Statement::ReturnStatement(returned)] = after_bare_declarations(&body.statements)
            else {
                return None;
            };
            returned.argument.as_ref()
        }
        let returned = match expression.without_parentheses() {
            Expression::FunctionExpression(function) => returned(function.body.as_deref()?)?,
            Expression::ArrowFunctionExpression(function) => match &function.body {
                ArrowFunctionBody::FunctionBody(body) => returned(body)?,
                body => body.as_expression()?,
            },
            _ => return None,
        };
        let (run, [machine, pc, key, _]) = ast::direct_call(returned)? else {
            return None;
        };
        let (
            Expression::NewExpression(machine),
            Expression::NumericLiteral(pc),
            Expression::NumericLiteral(key),
        ) = (
            ast::argument_expression(machine),
            ast::argument_expression(pc),
            ast::argument_expression(key),
        )
        else {
            return None;
        };
        let Expression::Identifier(class) = &machine.callee else {
            return None;
        };
        if machine.arguments.len() != 4 {
            return None;
        }
        Some(Self {
            name,
            kind: RunnerKind::Legacy {
                run,
                class,
                pc: pc.value,
                key: key.value,
            },
            span: expression.span(),
        })
    }

    fn factory_nested(
        script: Script<'ast>,
        inner: &'ast Function<'ast>,
        name: &'ast str,
    ) -> Option<Self> {
        let mut returned = inner;
        let mut helper = None;
        for _ in 0..3 {
            let returned_body = returned.body.as_deref()?;
            let factory_return = direct_returns(script, returned_body)
                .iter()
                .rev()
                .find_map(|returned| returned.argument.as_ref());
            let expression = factory_return?;
            if let Some(runner) = Self::factory_direct(expression, name) {
                return Some(runner);
            }
            if let Some(next) = factory_function(expression) {
                returned = next;
            } else {
                helper = ast::direct_call(expression.without_parentheses());
                break;
            }
        }
        let (helper, _) = helper?;
        let helper_symbol = script.symbol(helper)?;
        let helper_function = declared_function(script, helper_symbol)?;
        let helper_body = helper_function.body.as_deref()?;
        let mut machine = FactoryMachine {
            script,
            runs: Vec::new(),
            classes: Vec::new(),
        };
        machine.visit_function_body(helper_body);
        let [(run, pc, key)] = machine.runs[..] else {
            return None;
        };
        let [class] = machine.classes[..] else {
            return None;
        };
        Some(Self {
            name,
            kind: RunnerKind::Legacy {
                run,
                class,
                pc,
                key,
            },
            span: inner.span,
        })
    }
}

/// Finds the VM body, class, run function, and entry in a realm factory.
fn realm_definition<'a>(script: Script<'a>, function: &'a Function<'a>) -> Option<Found<'a>> {
    let body = function.body.as_deref()?;
    let functions = realm_functions(script, body);
    let mut definitions = script.nodes.iter().filter_map(|node| {
        if !body.span.contains_inclusive(node.span()) {
            return None;
        }
        let AstKind::Class(class) = node.kind() else {
            return None;
        };
        let class_symbol = class.id.as_ref()?.symbol_id();
        functions.values().find_map(|start| {
            let (run, pc, key) = realm_start(script, &functions, class_symbol, start)?;
            Some((class, start, run, pc, key))
        })
    });
    let (class, start, run, pc, key) = definitions.next()?;
    if definitions.next().is_some() || !realm_factory(script, body, start)? {
        return None;
    }
    Some(Found {
        body,
        class,
        run,
        entry: Position::new(convert::position(pc)?, convert::byte(key)?),
        arguments: realm_arguments(script, function).unwrap_or_default(),
        is_realm: true,
    })
}

/// Recovers the arguments the enclosing factory is invoked with.
fn realm_arguments<'a>(
    script: Script<'a>,
    function: &'a Function<'a>,
) -> Option<Vec<(Binding<'a>, &'a Expression<'a>)>> {
    let body = function.body.as_deref()?;
    let outer = script
        .nodes
        .ancestor_kinds(body.node_id.get())
        .find_map(|kind| match kind {
            AstKind::Function(outer) if !ptr::eq(outer, function) => Some(outer),
            _ => None,
        })?;
    let call = script
        .nodes
        .ancestor_kinds(outer.body.as_deref()?.node_id.get())
        .find_map(|kind| match kind {
            AstKind::CallExpression(call) => Some(call),
            _ => None,
        })?;
    let parameters = parameters(&outer.params)?;
    if parameters.len() != call.arguments.len() {
        return None;
    }
    parameters
        .into_iter()
        .zip(&call.arguments)
        .map(|(parameter, argument)| {
            Some((
                Binding::Symbol(parameter.symbol_id()),
                ast::argument_expression(argument),
            ))
        })
        .collect()
}

/// Finds a function that constructs `class` and calls a legacy or pc-first realm run function.
fn realm_start<'a>(
    script: Script<'a>,
    functions: &HashMap<SymbolId, &'a Function<'a>>,
    class: SymbolId,
    function: &'a Function<'a>,
) -> Option<(&'a Function<'a>, f64, f64)> {
    let mut found = RealmStart {
        script,
        functions,
        class,
        machines: Vec::new(),
        constants: numeric_constants(script),
        found: None,
    };
    found.visit_function(function, ScopeFlags::Function);
    let (run, pc, key) = found.found?;
    let pc = selector_entry_pc(script, &found.constants, run, pc)?;
    let run = forwarded_run(script, functions, run).unwrap_or(run);
    Some((run, pc, key))
}

/// Maps a pc-first run selector to the zero-based ordinal of its unique matching switch case.
/// Other realm entry forms already carry their byte PC directly. Machine::ways passes this PC to
/// the decoder, then starts the handler at PC + 1; a selector is not itself a program byte index.
fn selector_entry_pc(
    script: Script<'_>,
    constants: &HashMap<SymbolId, f64>,
    run: &Function<'_>,
    pc: f64,
) -> Option<f64> {
    if run.params.items.len() != 5 {
        return Some(pc);
    }
    let selector = parameter(&run.params, 0)?.symbol_id();
    let body = run.body.as_deref()?;
    let references_selector = |expression: &Expression<'_>| {
        script.nodes.iter().any(|node| {
            expression.span().contains_inclusive(node.span())
                && matches!(node.kind(), AstKind::IdentifierReference(reference)
                    if script.symbol(reference) == Some(selector))
        })
    };
    let mut switches = body
        .statements
        .iter()
        .filter_map(|statement| match statement {
            Statement::SwitchStatement(switch) => Some(switch),
            _ => None,
        })
        .filter(|switch| references_selector(&switch.discriminant));
    let Some(switch) = switches.next() else {
        return Some(pc);
    };
    if switches.next().is_some() {
        return None;
    }
    let fold = |expression: &Expression<'_>| {
        ast::fold_number(expression, &|leaf| match leaf {
            Expression::Identifier(reference) => {
                let symbol = script.symbol(reference)?;
                if symbol == selector {
                    Some(pc)
                } else {
                    constants.get(&symbol).copied()
                }
            }
            _ => None,
        })
    };
    let selected = fold(&switch.discriminant)?;
    let mut matching = switch
        .cases
        .iter()
        .enumerate()
        .filter(|(_, case)| case.test.as_ref().and_then(&fold) == Some(selected));
    let (index, _) = matching.next()?;
    if matching.next().is_some() {
        return None;
    }
    Some(index as f64)
}

/// Follows a realm wrapper that forwards all run arguments unchanged.
fn forwarded_run<'a>(
    script: Script<'a>,
    functions: &HashMap<SymbolId, &'a Function<'a>>,
    run: &'a Function<'a>,
) -> Option<&'a Function<'a>> {
    struct Forwarded<'functions, 'a> {
        script: Script<'a>,
        functions: &'functions HashMap<SymbolId, &'a Function<'a>>,
        parameters: Vec<SymbolId>,
        found: Option<&'a Function<'a>>,
    }
    impl<'a> Visit<'a> for Forwarded<'_, 'a> {
        fn visit_call_expression(&mut self, call: &CallExpression<'a>) {
            if self.found.is_none()
                && let Expression::Identifier(callee) = &call.callee
                && let Some(symbol) = self.script.symbol(callee)
                && let Some(function) = self
                    .functions
                    .get(&symbol)
                    .copied()
                    .or_else(|| declared_function(self.script, symbol))
                && call.arguments.len() == self.parameters.len()
                && call
                    .arguments
                    .iter()
                    .zip(&self.parameters)
                    .all(|(argument, parameter)| {
                        self.script
                            .refers_to(ast::argument_expression(argument), *parameter)
                    })
            {
                self.found = Some(function);
            }
            walk::walk_call_expression(self, call);
        }
    }
    let parameters = parameters(&run.params)?
        .into_iter()
        .map(|parameter| parameter.symbol_id())
        .collect::<Vec<_>>();
    let mut forwarded = Forwarded {
        script,
        functions,
        parameters,
        found: None,
    };
    forwarded.visit_function(run, ScopeFlags::Function);
    forwarded.found.filter(|function| !ptr::eq(*function, run))
}

struct RealmStart<'functions, 'a> {
    script: Script<'a>,
    functions: &'functions HashMap<SymbolId, &'a Function<'a>>,
    class: SymbolId,
    machines: Vec<Binding<'a>>,
    constants: HashMap<SymbolId, f64>,
    found: Option<(&'a Function<'a>, f64, f64)>,
}

/// Numeric bindings declared once and never reassigned.
pub(super) fn numeric_constants(script: Script<'_>) -> HashMap<SymbolId, f64> {
    let mut values = HashMap::default();
    let mut declarations = HashMap::default();
    let mut modified = super::HashSet::default();
    for node in script.nodes.iter() {
        match node.kind() {
            AstKind::VariableDeclarator(declarator) => {
                if let BindingPattern::BindingIdentifier(name) = &declarator.id {
                    let symbol = name.symbol_id();
                    *declarations.entry(symbol).or_insert(0usize) += 1;
                    if let Some(value) = declarator
                        .init
                        .as_ref()
                        .and_then(|init| ast::fold_number(init, &plain_function_length))
                    {
                        values.insert(symbol, value);
                    } else {
                        values.remove(&symbol);
                    }
                }
            }
            AstKind::AssignmentExpression(assignment) => {
                if let AssignmentTarget::AssignmentTargetIdentifier(name) = &assignment.left
                    && let Some(symbol) = script.symbol(name)
                {
                    modified.insert(symbol);
                }
            }
            AstKind::UpdateExpression(update) => {
                if let SimpleAssignmentTarget::AssignmentTargetIdentifier(name) = &update.argument
                    && let Some(symbol) = script.symbol(name)
                {
                    modified.insert(symbol);
                }
            }
            AstKind::UnaryExpression(unary) => {
                if unary.operator == UnaryOperator::Delete
                    && let Expression::Identifier(name) = &unary.argument
                    && let Some(symbol) = script.symbol(name)
                {
                    modified.insert(symbol);
                }
            }
            _ => {}
        }
    }
    values.retain(|symbol, _| {
        declarations.get(symbol) == Some(&1) && !modified.contains(symbol)
    });
    values
}

/// Evaluates `.length` on a fresh function with no default or rest parameters. Such a function's
/// length is exactly its formal-parameter count; other functions remain nonconstant here.
fn plain_function_length(expression: &Expression<'_>) -> Option<f64> {
    let Expression::StaticMemberExpression(member) = expression else {
        return None;
    };
    if member.optional || member.property.name != "length" {
        return None;
    }
    let parameters = match member.object.without_parentheses() {
        Expression::FunctionExpression(function) => &function.params,
        Expression::ArrowFunctionExpression(function) => &function.params,
        _ => return None,
    };
    (parameters.rest.is_none()
        && parameters
            .items
            .iter()
            .all(|parameter| parameter.initializer.is_none()))
    .then_some(parameters.items.len() as f64)
}

impl RealmStart<'_, '_> {
    fn number(&self, expression: &Expression<'_>) -> Option<f64> {
        ast::fold_number(expression, &|leaf| match leaf {
            Expression::Identifier(reference) => self
                .script
                .symbol(reference)
                .and_then(|symbol| self.constants.get(&symbol))
                .copied(),
            _ => None,
        })
    }
}

impl<'a> Visit<'a> for RealmStart<'_, 'a> {
    fn visit_assignment_expression(&mut self, assignment: &AssignmentExpression<'a>) {
        let machine = match &assignment.left {
            AssignmentTarget::AssignmentTargetIdentifier(name) => Some(self.script.binding(name)),
            target => target.as_member_expression().and_then(|member| {
                match member.object().without_parentheses() {
                    Expression::Identifier(object) => Some(self.script.binding(object)),
                    _ => None,
                }
            }),
        };
        if let Some(machine_binding) = machine
            && let Expression::NewExpression(new) = assignment.right.without_parentheses()
            && new.arguments.len() == 4
            && matches!(&new.callee, Expression::Identifier(class)
                if self.script.symbol(class) == Some(self.class))
        {
            self.machines.push(machine_binding);
        }
        walk::walk_assignment_expression(self, assignment);
    }

    fn visit_call_expression(&mut self, call: &CallExpression<'a>) {
        if self.found.is_none()
            && let Expression::Identifier(callee) = &call.callee
            && let Some(symbol) = self.script.symbol(callee)
            && let Some(run) = self
                .functions
                .get(&symbol)
                .copied()
                .or_else(|| declared_function(self.script, symbol))
            && let Some((pc, machine, key)) = (match (&call.arguments[..], run.params.items.len()) {
                ([machine, pc, key, _], 4) => Some((pc, machine, key)),
                ([pc, machine, key, _, _], 5) => Some((pc, machine, key)),
                _ => None,
            })
            && let Some(machine) = (match ast::argument_expression(machine).without_parentheses() {
                Expression::Identifier(machine) => Some(self.script.binding(machine)),
                expression => expression.as_member_expression().and_then(|member| {
                    match member.object().without_parentheses() {
                        Expression::Identifier(object) => Some(self.script.binding(object)),
                        _ => None,
                    }
                }),
            })
            && self.machines.contains(&machine)
            && let (Some(pc), Some(key)) = (
                self.number(ast::argument_expression(pc)),
                self.number(ast::argument_expression(key)),
            )
        {
            self.found = Some((run, pc, key));
        }
        walk::walk_call_expression(self, call);
    }
}

/// Whether `body` contains the two-parameter closure that invokes the five-parameter starter.
fn realm_factory<'a>(
    script: Script<'a>,
    body: &'a FunctionBody<'a>,
    start: &'a Function<'a>,
) -> Option<bool> {
    let start = start.id.as_ref()?.symbol_id();
    Some(script.functions().any(|function| {
        if !body.span.contains_inclusive(function.span) || parameter_count(&function.params) != 2 {
            return false;
        }
        let Some(function_body) = function.body.as_deref() else {
            return false;
        };
        let [Statement::ReturnStatement(returned)] = &function_body.statements[..] else {
            return false;
        };
        let Some(argument) = &returned.argument else {
            return false;
        };
        // Direct form: `start(p, g, r, b, extra)` — callee is the starter identifier.
        if let Some((callee, arguments)) = ast::direct_call(argument)
            && script.symbol(callee) == Some(start)
            && arguments.len() == 5
        {
            return parameters(&function.params).is_some_and(|parameters| {
                parameters
                    .iter()
                    .zip(&arguments[..2])
                    .all(|(parameter, argument)| {
                        script.refers_to(ast::argument_expression(argument), parameter.symbol_id())
                    })
            });
        }
        // Forwarded-starter form: `(..., f7[0])(start, fs, fG, fP, f5, fQ)` — callee is a
        // computed/sequence expression, arguments[0] is the starter identifier, and
        // arguments[1]/[2] forward the wrapper's two formal parameters.
        if let Expression::CallExpression(call) = argument.without_parentheses()
            && call.arguments.len() == 6
        {
            let first_arg = ast::argument_expression(&call.arguments[0]);
            if let Expression::Identifier(first_arg_id) = first_arg {
                // The callee must not be a plain identifier (that's the direct form).
                let is_computed =
                    !matches!(call.callee.without_parentheses(), Expression::Identifier(_));
                if is_computed && script.symbol(first_arg_id) == Some(start) {
                    return parameters(&function.params).is_some_and(|parameters| {
                        parameters
                            .iter()
                            .zip(&call.arguments[1..3])
                            .all(|(parameter, argument)| {
                                script.refers_to(
                                    ast::argument_expression(argument),
                                    parameter.symbol_id(),
                                )
                            })
                    });
                }
            }
        }
        false
    }))
}

/// Unwraps an expression to find a function expression, following call callee chains.
fn factory_function<'a>(expression: &'a Expression<'a>) -> Option<&'a Function<'a>> {
    match expression.without_parentheses() {
        Expression::FunctionExpression(function) => Some(function),
        Expression::CallExpression(call) => factory_function(&call.callee),
        _ => None,
    }
}

/// Visitor that collects run calls and class constructions from a factory helper function body.
struct FactoryMachine<'a> {
    script: Script<'a>,
    runs: Vec<(&'a IdentifierReference<'a>, f64, f64)>,
    classes: Vec<&'a IdentifierReference<'a>>,
}

impl<'a> Visit<'a> for FactoryMachine<'a> {
    fn visit_call_expression(&mut self, call: &CallExpression<'a>) {
        let call = self.script.lend(call, AstKind::as_call_expression);
        if let Expression::Identifier(callee) = &call.callee
            && call.arguments.len() == 4
            && let [_, pc, key, _] = &call.arguments[..]
            && let (Expression::NumericLiteral(pc), Expression::NumericLiteral(key)) =
                (ast::argument_expression(pc), ast::argument_expression(key))
            && self.script.symbol(callee).is_some()
        {
            self.runs.push((callee, pc.value, key.value));
        }
        walk::walk_call_expression(self, call);
    }

    fn visit_new_expression(&mut self, new: &NewExpression<'a>) {
        let new = self.script.lend(new, AstKind::as_new_expression);
        if let Expression::Identifier(callee) = &new.callee
            && new.arguments.len() == 4
            && self.script.symbol(callee).is_some()
        {
            self.classes.push(callee);
        }
        walk::walk_new_expression(self, new);
    }
}

/// Collects all return statements in a function body, without descending into nested functions.
fn direct_returns<'a>(script: Script<'a>, body: &FunctionBody<'a>) -> Vec<&'a ReturnStatement<'a>> {
    struct Returns<'a> {
        script: Script<'a>,
        statements: Vec<&'a ReturnStatement<'a>>,
    }

    impl<'a> Visit<'a> for Returns<'a> {
        fn visit_function(&mut self, _: &Function<'a>, _: ScopeFlags) {}

        fn visit_return_statement(&mut self, statement: &ReturnStatement<'a>) {
            let statement = self.script.lend(statement, AstKind::as_return_statement);
            self.statements.push(statement);
        }
    }

    let mut returns = Returns {
        script,
        statements: Vec::new(),
    };
    returns.visit_function_body(body);
    returns.statements
}

/// Resolves a symbol to its declared function AST node.
fn declared_function<'a>(script: Script<'a>, symbol: SymbolId) -> Option<&'a Function<'a>> {
    let node = script.scoping.symbol_declaration(symbol);
    match script.nodes.kind(node) {
        AstKind::Function(function) => Some(function),
        _ => None,
    }
}

/// Finds a delegated run target: a call within `run`'s span that forwards all parameters
/// in exact order to another named function.
fn delegated_run<'a>(
    script: Script<'a>,
    run: &'a Function<'a>,
) -> Option<&'a IdentifierReference<'a>> {
    for node in script.nodes.iter() {
        if !run.span().contains_inclusive(node.span()) {
            continue;
        }
        let AstKind::CallExpression(call) = node.kind() else {
            continue;
        };
        let Expression::Identifier(callee) = &call.callee else {
            continue;
        };
        if call.arguments.len() != run.params.items.len() {
            continue;
        }
        let same = call.arguments.iter().enumerate().all(|(index, argument)| {
            let Expression::Identifier(name) = ast::argument_expression(argument) else {
                return false;
            };
            let Some(parameter) = parameter(&run.params, index) else {
                return false;
            };
            script.symbol(name) == Some(parameter.symbol_id())
        });
        if same && script.symbol(callee).is_some() {
            return Some(callee);
        }
    }
    None
}

/// Whether a function body looks like a delegation attempt: a single return statement
/// whose argument is a direct call to a named function. Used to reject incorrect
/// delegation (e.g., swapped parameters) rather than silently accepting the helper
/// as the run function.
fn is_delegation_attempt(function: &Function<'_>) -> bool {
    let Some(body) = function.body.as_deref() else {
        return false;
    };
    if !body.directives.is_empty() {
        return false;
    }
    let [Statement::ReturnStatement(returned)] = after_bare_declarations(&body.statements) else {
        return false;
    };
    let Some(argument) = &returned.argument else {
        return false;
    };
    matches!(
        argument.without_parentheses(),
        Expression::CallExpression(call) if matches!(&call.callee, Expression::Identifier(_))
    )
}

/// Counts function/arrow installation candidates and their structural runner features. This is
/// diagnostic only: it deliberately does not affect which runner [`runners`] accepts.
#[derive(Default)]
struct RunnerShapeSummary {
    function: usize,
    arrow: usize,
    member: usize,
    identifier: usize,
    return_call: usize,
    new_machine: usize,
    args4: usize,
    numeric_entry: usize,
    array_cells: usize,
    declaration: usize,
    constructor4: usize,
    try_finally: usize,
}

impl RunnerShapeSummary {
    fn candidate(&mut self, target: Option<&AssignmentTarget<'_>>, value: &Expression<'_>) {
        enum InstalledBody<'body, 'ast> {
            Function(&'body FunctionBody<'ast>),
            Arrow(&'body ArrowFunctionBody<'ast>),
        }
        let body = match value {
            Expression::FunctionExpression(function) => {
                self.function += 1;
                let Some(body) = function.body.as_deref() else {
                    return;
                };
                InstalledBody::Function(body)
            }
            Expression::ArrowFunctionExpression(function) => {
                self.arrow += 1;
                InstalledBody::Arrow(&function.body)
            }
            _ => return,
        };
        match target {
            Some(AssignmentTarget::AssignmentTargetIdentifier(_)) => self.identifier += 1,
            Some(target) if target.as_member_expression().is_some() => self.member += 1,
            Some(_) => {}
            None => self.identifier += 1,
        }
        fn returned<'body, 'ast>(
            body: &'body FunctionBody<'ast>,
        ) -> Option<&'body Expression<'ast>> {
            if !body.directives.is_empty() {
                return None;
            }
            let [Statement::ReturnStatement(returned)] = after_bare_declarations(&body.statements)
            else {
                return None;
            };
            returned.argument.as_ref()
        }
        let returned = match body {
            InstalledBody::Function(body) => returned(body),
            InstalledBody::Arrow(ArrowFunctionBody::FunctionBody(body)) => returned(body.as_ref()),
            InstalledBody::Arrow(body) => body.as_expression(),
        };
        let Some((_, arguments)) = returned.and_then(ast::direct_call) else {
            return;
        };
        self.return_call += 1;
        if arguments.len() == 4 {
            self.args4 += 1;
        }
        if arguments.first().is_some_and(|argument| {
            matches!(
                ast::argument_expression(argument),
                Expression::NewExpression(_)
            )
        }) {
            self.new_machine += 1;
        }
        if arguments.get(1..3).is_some_and(|entry| {
            entry.iter().all(|argument| {
                matches!(
                    ast::argument_expression(argument),
                    Expression::NumericLiteral(_)
                )
            })
        }) {
            self.numeric_entry += 1;
        }
        if arguments.get(3).is_some_and(|argument| {
            matches!(
                ast::argument_expression(argument),
                Expression::ArrayExpression(_)
            )
        }) {
            self.array_cells += 1;
        }
    }
}

/// A fixed-order, name-free structural summary for diagnosing a missing runner.
pub(crate) fn runner_shape_summary(script: Script<'_>) -> String {
    let mut summary = RunnerShapeSummary::default();
    for node in script.nodes.iter() {
        match node.kind() {
            AstKind::AssignmentExpression(assignment) => {
                summary.candidate(Some(&assignment.left), &assignment.right);
            }
            AstKind::VariableDeclarator(declarator) => {
                if let Some(init) = &declarator.init {
                    summary.candidate(None, init);
                }
            }
            AstKind::Function(function) if function.is_declaration() => {
                summary.declaration += 1;
            }
            AstKind::NewExpression(new) if new.arguments.len() == 4 => {
                for ancestor in script.nodes.ancestor_kinds(node.id()) {
                    let AstKind::Function(function) = ancestor else {
                        continue;
                    };
                    if function.is_declaration() {
                        summary.constructor4 += 1;
                    }
                    break;
                }
            }
            AstKind::TryStatement(attempt) if attempt.finalizer.is_some() => {
                summary.try_finally += 1;
            }
            _ => {}
        }
    }
    format!(
        "function={},arrow={},member={},identifier={},return_call={},new_machine={},args4={},numeric_entry={},array_cells={},declaration={},constructor4={},try_finally={}",
        summary.function,
        summary.arrow,
        summary.member,
        summary.identifier,
        summary.return_call,
        summary.new_machine,
        summary.args4,
        summary.numeric_entry,
        summary.array_cells,
        summary.declaration,
        summary.constructor4,
        summary.try_finally,
    )
}

/// Every program runner the script installs. When an outer helper contains the runner's
/// assignment, only the innermost assignment installs the callable runner itself.
fn runners<'a>(script: Script<'a>) -> impl Iterator<Item = Runner<'a>> {
    let candidates = script
        .nodes
        .iter()
        .filter_map(move |node| match node.kind() {
            AstKind::AssignmentExpression(assignment) => Runner::installed_by(script, assignment),
            _ => None,
        });
    let mut unique = Vec::new();
    for runner in candidates {
        let RunnerKind::Realm(found) = &runner.kind else {
            unique.push(runner);
            continue;
        };
        if let Some(index) = unique.iter().position(|other| {
            matches!(&other.kind, RunnerKind::Realm(other) if ptr::eq(found.body, other.body))
        }) {
            if runner.span.start > unique[index].span.start {
                unique[index] = runner;
            }
        } else {
            unique.push(runner);
        }
    }
    unique.into_iter()
}

/// Returns the installed program runner's name if exactly one exists (see [`Runner`]).
pub(crate) fn runner_name(script: Script<'_>) -> Option<String> {
    let runner = candidates::exactly_one(runners(script), "program runner").ok()?;
    Some(runner.name.to_owned())
}

/// Whether `call` calls the runner `name` installs, as `name(...)` or `<global>.name(...)`.
pub(crate) fn calls_runner(call: &CallExpression<'_>, name: &str) -> bool {
    match call.callee.without_parentheses() {
        Expression::Identifier(callee) => callee.name == name,
        callee => callee.as_member_expression().is_some_and(|member| {
            !matches!(member.object(), Expression::Super(_))
                && ast::member_str(member) == Some(name)
        }),
    }
}

/// Skips leading `var x;` declarations. Deobfuscation removes helper objects used to calculate
/// `run` arguments but may leave their declarations.
fn after_bare_declarations<'b, 'a>(statements: &'b [Statement<'a>]) -> &'b [Statement<'a>] {
    let start = statements
        .iter()
        .position(|statement| {
            !matches!(statement, Statement::VariableDeclaration(declaration)
                if !declaration.kind.is_using()
                    && declaration.declarations.iter().all(|declarator| declarator.init.is_none()))
        })
        .unwrap_or(statements.len());
    &statements[start..]
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::js::ast::ParsedScript;

    fn entry_of(source: &str) -> Result<Position> {
        let parsed = ParsedScript::parse("t", source).unwrap();
        find(parsed.script()).map(|found| found.entry)
    }

    #[test]
    fn finds_the_entry_past_leftover_declarations() {
        let vm = |runner: &str| {
            format!(
                "function f(O) {{ class M {{}} function run(m, pc, key, cells) {{}} O.vlJM8 = function(p) {{ {runner} }}; }}"
            )
        };
        for runner in [
            "return run(new M(p), 0, 238, []);",
            "var a; var b, c; return run(new M(p), 0, 238, []);",
        ] {
            let source = vm(runner);
            assert_eq!(
                entry_of(&source).unwrap(),
                Position::new(0, 238),
                "{source}"
            );
        }
        let source = vm("var a = g(); return run(new M(p), 0, 238, []);");
        assert!(
            entry_of(&source).is_err(),
            "a body that does more than return is not the entry"
        );
        let source = "function f(O) { class M {} O.vlJM8 = function(p) { return run(new M(p), 0, 238, []); }; } function run(m, pc, key, cells) {}";
        assert!(
            entry_of(source).is_err(),
            "the run function is declared beside the class"
        );
    }

    #[test]
    fn function_and_arrow_runners_preserve_class_run_and_entry_validation() {
        for (runner, valid) in [
            ("function(p) { return run(new M(p), 0, 238, []); }", true),
            ("(p) => run(new M(p), 0, 238, [])", true),
            ("(p) => { return run(new M(p), 0, 238, []); }", true),
            ("(p) => { var a; return run(new M(p), 0, 238, []); }", true),
            (
                "(p) => { var a = g(); return run(new M(p), 0, 238, []); }",
                false,
            ),
            ("(p) => run(M(p), 0, 238, [])", false),
            ("(p) => run(new M(p), 0, 238)", false),
        ] {
            let source = format!(
                "function f(O) {{ class M {{}} function run(m, pc, key, cells) {{}} \
                 O.vlJM8 = {runner}; }}"
            );
            let parsed = ParsedScript::parse("t", &source).unwrap();
            let script = parsed.script();
            let found = find(script);
            assert_eq!(found.is_ok(), valid, "{source}");
            if valid {
                let found = found.unwrap();
                assert_eq!(found.entry, Position::new(0, 238), "{source}");
                assert_eq!(found.class.id.as_ref().unwrap().name, "M");
                assert_eq!(found.run.id.as_ref().unwrap().name, "run");
                assert_eq!(runner_name(script).as_deref(), Some("vlJM8"));
            }
        }
    }

    #[test]
    fn runner_shape_summary_counts_declaration_wrappers_and_control_flow() {
        let source = "function privateDeclarationCanary(q) { \
                        try { return run(new M(q, r, s, t), 0, 1, []); } \
                        finally { cleanup(); } \
                      } \
                      function otherDeclaration() { new M(q, r, s); } \
                      try { new M(q, r, s, t); } catch (error) {}";
        let parsed = ParsedScript::parse("t", source).unwrap();
        let summary = runner_shape_summary(parsed.script());
        assert_eq!(
            summary,
            "function=0,arrow=0,member=0,identifier=0,return_call=0,new_machine=0,args4=0,numeric_entry=0,array_cells=0,declaration=2,constructor4=1,try_finally=1"
        );
        assert!(!summary.contains("privateDeclarationCanary"));
        assert!(!summary.contains("otherDeclaration"));
    }

    #[test]
    fn runner_shape_summary_counts_installation_targets_and_function_kinds() {
        let source = "globalThis.privateMemberCanary = function(p) { return 1; }; \
                      privateIdentifierCanary = (p) => p; \
                      var privateDeclaredCanary = function(p) { return 2; }; \
                      let privateArrowCanary = (p) => p; \
                      globalThis.notAFunction = 1; var notAFunctionEither = 2;";
        let parsed = ParsedScript::parse("t", source).unwrap();
        let summary = runner_shape_summary(parsed.script());
        assert_eq!(
            summary,
            "function=2,arrow=2,member=1,identifier=3,return_call=0,new_machine=0,args4=0,numeric_entry=0,array_cells=0,declaration=0,constructor4=0,try_finally=0"
        );
        for private_name in [
            "privateMemberCanary",
            "privateIdentifierCanary",
            "privateDeclaredCanary",
            "privateArrowCanary",
            "globalThis",
            "notAFunction",
        ] {
            assert!(!summary.contains(private_name));
        }
    }

    #[test]
    fn runner_shape_summary_counts_return_call_shape_features_independently() {
        let source = "globalThis.a = function(p) { var unused; return run(new M(p), 0, 238, []); }; \
                      var b = (p) => run(new M(p), 1, 2, [1, 2]); \
                      globalThis.c = (p) => { return run(new M(p), 3, 4, cells); }; \
                      var d = function(p) { return run(M(p), 0, 1, []); }; \
                      globalThis.e = function(p) { return run(new M(p), 0, 1); }; \
                      var f = (p) => { return run(new M(p), 0, key, []); }; \
                      globalThis.g = function(p) { return object.run(new M(p), 0, 1, []); }; \
                      var h = (p) => { sideEffect(); return run(new M(p), 0, 1, []); };";
        let parsed = ParsedScript::parse("t", source).unwrap();
        // object.run is not a direct call and must not inflate the runner-shaped counts.
        assert_eq!(
            runner_shape_summary(parsed.script()),
            "function=4,arrow=4,member=4,identifier=4,return_call=6,new_machine=5,args4=5,numeric_entry=5,array_cells=4,declaration=0,constructor4=0,try_finally=0"
        );
    }

    #[test]
    fn names_the_runner_its_callers_call() {
        let parsed = ParsedScript::parse(
            "t",
            "O.vlJM8 = function(p) { return run(new M(p), 0, 238, []); }; \
             O.other = function(p) { return run(M(p), 0, 238, []); }; O.vlJM8('a'); vlJM8('b');",
        )
        .unwrap();
        let script = parsed.script();
        let name = runner_name(script).unwrap();
        assert_eq!(name, "vlJM8");
        let calls: Vec<&CallExpression<'_>> = script
            .program
            .body
            .iter()
            .filter_map(|statement| match statement {
                Statement::ExpressionStatement(statement) => match &statement.expression {
                    Expression::CallExpression(call) => Some(&**call),
                    _ => None,
                },
                _ => None,
            })
            .collect();
        assert_eq!(calls.len(), 2);
        assert!(calls.iter().all(|call| calls_runner(call, &name)));
    }

    // Factory and delegated runner contracts, including negative shapes.

    /// Helper: builds a source where the runner is installed via an IIFE factory.
    /// The factory returns a function that calls `run(new Class(p,a,b,c), pc, key, [])`.
    fn iife_factory_source(class_args: &str, pc: &str, key: &str) -> String {
        format!(
            "function f(O) {{ class M {{}} function run(m, pc, key, cells) {{}} \
             O.vlJM8 = (function() {{ \
               return function(p) {{ return run(new M({class_args}), {pc}, {key}, []); }}; \
             }})(); }}"
        )
    }

    #[test]
    fn iife_factory_runner_with_four_arg_constructor() {
        // Factory IIFE returning a function that constructs with four args.
        let source = iife_factory_source("p, a, b, c", "0", "238");
        let parsed = ParsedScript::parse("t", &source).unwrap();
        let script = parsed.script();
        let found = find(script);
        assert!(
            found.is_ok(),
            "IIFE factory runner with four-arg constructor should be recognized: {source}"
        );
        let found = found.unwrap();
        assert_eq!(found.entry, Position::new(0, 238), "{source}");
        assert_eq!(found.class.id.as_ref().unwrap().name, "M");
        assert_eq!(found.run.id.as_ref().unwrap().name, "run");
        assert_eq!(runner_name(script).as_deref(), Some("vlJM8"));
    }

    #[test]
    fn nested_factory_through_four_returns() {
        // Up to four nested function returns should be traversed.
        // Layer 1: outer IIFE
        // Layer 2: returned function
        // Layer 3: another returned function
        // Layer 4: the actual runner function
        let source = "function f(O) { class M {} function run(m, pc, key, cells) {} \
             O.vlJM8 = (function() { \
               return function() { \
                 return function() { \
                   return function(p) { return run(new M(p, a, b, c), 0, 238, []); }; \
                 }; \
               }; \
             })(); }";
        let parsed = ParsedScript::parse("t", source).unwrap();
        let script = parsed.script();
        let found = find(script);
        assert!(
            found.is_ok(),
            "nested factory through four returns should be recognized: {source}"
        );
        let found = found.unwrap();
        assert_eq!(found.entry, Position::new(0, 238), "{source}");
        assert_eq!(found.class.id.as_ref().unwrap().name, "M");
        assert_eq!(found.run.id.as_ref().unwrap().name, "run");
    }

    #[test]
    fn nested_factory_beyond_four_returns_fails() {
        // Five nested returns should exceed the four-layer limit.
        let source = "function f(O) { class M {} function run(m, pc, key, cells) {} \
             O.vlJM8 = (function() { \
               return function() { \
                 return function() { \
                   return function() { \
                     return function() { \
                       return function(p) { return run(new M(p, a, b, c), 0, 238, []); }; \
                     }; \
                   }; \
                 }; \
               }; \
             })(); }";
        let parsed = ParsedScript::parse("t", source).unwrap();
        let script = parsed.script();
        let found = find(script);
        assert!(
            found.is_err(),
            "nested factory beyond four returns should fail: {source}"
        );
    }

    #[test]
    fn delegated_run_with_exact_parameter_forwarding() {
        // The installed function delegates to a helper which calls run.
        // The helper must forward parameters in exact order.
        let source = "function f(O) { class M {} function run(m, pc, key, cells) {} \
             function helper(m, pc, key, cells) { return run(m, pc, key, cells); } \
             O.vlJM8 = function(p) { return helper(new M(p), 0, 238, []); }; }";
        let parsed = ParsedScript::parse("t", source).unwrap();
        let script = parsed.script();
        let found = find(script);
        assert!(
            found.is_ok(),
            "delegated run with exact parameter forwarding should be recognized: {source}"
        );
        let found = found.unwrap();
        assert_eq!(found.entry, Position::new(0, 238), "{source}");
        assert_eq!(found.class.id.as_ref().unwrap().name, "M");
        // The run function should be resolved to the actual `run`, not `helper`.
        assert_eq!(found.run.id.as_ref().unwrap().name, "run");
    }

    #[test]
    fn delegated_run_with_swapped_parameters_fails() {
        // The helper swaps pc and key parameters — should fail.
        let source = "function f(O) { class M {} function run(m, pc, key, cells) {} \
             function helper(m, pc, key, cells) { return run(m, key, pc, cells); } \
             O.vlJM8 = function(p) { return helper(new M(p), 0, 238, []); }; }";
        let parsed = ParsedScript::parse("t", source).unwrap();
        let script = parsed.script();
        let found = find(script);
        assert!(
            found.is_err(),
            "delegated run with swapped parameters should fail: {source}"
        );
    }

    #[test]
    fn delegated_run_with_extra_parameters_fails() {
        // The helper adds an extra parameter — should fail.
        let source = "function f(O) { class M {} function run(m, pc, key, cells) {} \
             function helper(m, pc, key, cells, extra) { return run(m, pc, key, cells); } \
             O.vlJM8 = function(p) { return helper(new M(p), 0, 238, [], 42); }; }";
        let parsed = ParsedScript::parse("t", source).unwrap();
        let script = parsed.script();
        let found = find(script);
        assert!(
            found.is_err(),
            "delegated run with extra parameters should fail: {source}"
        );
    }

    #[test]
    fn class_and_run_must_be_in_same_scope() {
        // Class and run function must be declared in the same function body.
        // This is already tested by the existing test, but we add a factory variant.
        let source = "function f(O) { class M {} \
             O.vlJM8 = (function() { \
               return function(p) { return run(new M(p, a, b, c), 0, 238, []); }; \
             })(); } \
             function run(m, pc, key, cells) {}";
        let parsed = ParsedScript::parse("t", source).unwrap();
        let script = parsed.script();
        let found = find(script);
        assert!(
            found.is_err(),
            "class and run in different scopes should fail even with factory: {source}"
        );
    }

    #[test]
    fn non_runner_iife_is_not_recognized() {
        // An IIFE that returns a non-function value should not be recognized as a runner.
        let source = "function f(O) { class M {} function run(m, pc, key, cells) {} \
             O.vlJM8 = (function() { return 42; })(); }";
        let parsed = ParsedScript::parse("t", source).unwrap();
        let script = parsed.script();
        let found = find(script);
        assert!(
            found.is_err(),
            "non-runner IIFE should not be recognized: {source}"
        );
    }

    #[test]
    fn iife_factory_with_wrong_pc_fails() {
        // Factory with non-numeric pc should fail.
        let source = iife_factory_source("p, a, b, c", "x", "238");
        let parsed = ParsedScript::parse("t", &source).unwrap();
        let script = parsed.script();
        let found = find(script);
        assert!(
            found.is_err(),
            "factory with non-numeric pc should fail: {source}"
        );
    }

    #[test]
    fn iife_factory_with_wrong_key_fails() {
        // Factory with non-numeric key should fail.
        let source = iife_factory_source("p, a, b, c", "0", "y");
        let parsed = ParsedScript::parse("t", &source).unwrap();
        let script = parsed.script();
        let found = find(script);
        assert!(
            found.is_err(),
            "factory with non-numeric key should fail: {source}"
        );
    }

    #[test]
    fn iife_factory_with_three_arg_constructor_fails() {
        // Factory with only three constructor args should fail (needs four).
        let source = iife_factory_source("p, a, b", "0", "238");
        let parsed = ParsedScript::parse("t", &source).unwrap();
        let script = parsed.script();
        let found = find(script);
        assert!(
            found.is_err(),
            "factory with three-arg constructor should fail: {source}"
        );
    }

    #[test]
    fn multiple_factory_candidates_fail() {
        // Two factory runners installed on the same object should be ambiguous.
        let source = "function f(O) { class M {} function run(m, pc, key, cells) {} \
             O.vlJM8 = (function() { \
               return function(p) { return run(new M(p, a, b, c), 0, 238, []); }; \
             })(); \
             O.other = (function() { \
               return function(p) { return run(new M(p, a, b, c), 1, 100, []); }; \
             })(); }";
        let parsed = ParsedScript::parse("t", source).unwrap();
        let script = parsed.script();
        let found = find(script);
        assert!(
            found.is_err(),
            "multiple factory candidates should fail: {source}"
        );
    }

    #[test]
    fn factory_mixed_with_direct_candidate_fails() {
        // One direct runner and one factory runner should be ambiguous.
        let source = "function f(O) { class M {} function run(m, pc, key, cells) {} \
             O.vlJM8 = function(p) { return run(new M(p), 0, 238, []); }; \
             O.other = (function() { \
               return function(p) { return run(new M(p, a, b, c), 1, 100, []); }; \
             })(); }";
        let parsed = ParsedScript::parse("t", source).unwrap();
        let script = parsed.script();
        let found = find(script);
        assert!(
            found.is_err(),
            "mixed direct and factory candidates should fail: {source}"
        );
    }

    #[test]
    fn factory_iife_with_side_effects_before_return() {
        // Factory IIFE with statements before the return should still work
        // if the return is the last statement.
        let source = "function f(O) { class M {} function run(m, pc, key, cells) {} \
             O.vlJM8 = (function() { \
               var x = 1; \
               return function(p) { return run(new M(p, a, b, c), 0, 238, []); }; \
             })(); }";
        let parsed = ParsedScript::parse("t", source).unwrap();
        let script = parsed.script();
        let found = find(script);
        assert!(
            found.is_ok(),
            "factory IIFE with side effects before return should be recognized: {source}"
        );
        let found = found.unwrap();
        assert_eq!(found.entry, Position::new(0, 238), "{source}");
    }

    #[test]
    fn factory_iife_arrow_inner_function() {
        // Factory IIFE returning an arrow function should also work.
        let source = "function f(O) { class M {} function run(m, pc, key, cells) {} \
             O.vlJM8 = (function() { \
               return (p) => run(new M(p, a, b, c), 0, 238, []); \
             })(); }";
        let parsed = ParsedScript::parse("t", source).unwrap();
        let script = parsed.script();
        let found = find(script);
        assert!(
            found.is_ok(),
            "factory IIFE returning arrow function should be recognized: {source}"
        );
        let found = found.unwrap();
        assert_eq!(found.entry, Position::new(0, 238), "{source}");
        assert_eq!(found.class.id.as_ref().unwrap().name, "M");
        assert_eq!(found.run.id.as_ref().unwrap().name, "run");
    }

    // ── Phase A: Switch handler metadata and argument tests ─────────────────
    // These tests define the contract for Phase B implementation of
    // Handler<'ast> { function, arguments } replacing bare &Function in the
    // handlers map.  They are expected to FAIL against the current code which
    // only supports single-argument (machine-only) handler calls.

    #[test]
    fn dispatch_error_reports_machine_call_shapes() {
        let source = r#"
            function f(O) {
                class M {}
                function run(m, pc, key, cells) {
                    var regs, index, program;
                    regs = m.R;
                    index = m.P;
                    write(regs, m.C, cells);
                    program = read(regs, index);
                    lock[0](m.S, () => helper(m));
                }
                function read(regs, index) { return regs[index]; }
                function write(regs, index, value) { regs[index] = value; }
                function helper(m) { return m; }
                O.vlJM8 = function(p) { return run(new M(p), 0, 238, []); };
            }
        "#;
        let parsed = ParsedScript::parse("t", source).unwrap();
        let script = parsed.script();
        let found = find(script).unwrap();
        let functions = functions(&found.body.statements);
        let error = run_function(script, &functions, found.run)
            .err()
            .expect("member/callback-only dispatch must remain unsupported");
        let text = format!("{error:#}");
        assert!(
            text.contains(
                "dispatch_shapes=calls:4,machine_args:1,field_args:1,direct:1,member:1,plain_targets:1,selector_targets:0,embedded_switches:0,returning_calls:0,array_tables:0,if_branches:0,target_functions:0,loops:0,numeric_comparisons:0,machine_calls:0,returns:1,nested_functions:1"
            ),
            "{text}"
        );
    }

    fn forwarding_dispatch_source(wrapper_body: &str) -> String {
        format!(
            r#"function f(O) {{
                class M {{}}
                function run(m, pc, key, cells) {{
                    var regs, index, program;
                    regs = m.R;
                    index = m.P;
                    write(regs, m.C, cells);
                    program = read(regs, index);
                    wrapper(m, regs, program);
                }}
                function wrapper(m, regs, program) {{ {wrapper_body} }}
                function dispatch(m, regs, program) {{
                    switch (x) {{ case 0: handlerA(m); break; }}
                }}
                function handlerA(m) {{}}
                function read(regs, index) {{ return regs[index]; }}
                function write(regs, index, value) {{ regs[index] = value; }}
                O.vlJM8 = function(p) {{ return run(new M(p), 0, 238, []); }};
            }}"#
        )
    }

    #[test]
    fn dispatch_call_follows_exact_forwarding_wrapper() {
        let source = forwarding_dispatch_source("return dispatch(m, regs, program);");
        let parsed = ParsedScript::parse("t", &source).unwrap();
        let script = parsed.script();
        let found = find(script).unwrap();
        let functions = functions(&found.body.statements);
        let run = run_function(script, &functions, found.run)
            .expect("an exact forwarding wrapper must lead to the dispatch loop");
        assert_eq!(run.dispatch.function.id.as_ref().unwrap().name, "dispatch");
        assert_eq!(
            run.dispatch.arguments,
            [Argument::Machine, Argument::Registers, Argument::Program]
        );
    }

    #[test]
    fn dispatch_call_rejects_nonforwarding_wrapper() {
        let source = forwarding_dispatch_source("return dispatch(regs, regs, program);");
        let parsed = ParsedScript::parse("t", &source).unwrap();
        let script = parsed.script();
        let found = find(script).unwrap();
        let functions = functions(&found.body.statements);
        assert!(
            run_function(script, &functions, found.run).is_err(),
            "a wrapper that changes argument order or roles is not transparent"
        );
    }

    #[test]
    fn dispatch_error_counts_selector_wrappers_without_selecting_them() {
        let source = forwarding_dispatch_source("return dispatch(7, m, regs, program);").replace(
            "function dispatch(m, regs, program)",
            "function dispatch(selector, m, regs, program)",
        );
        let parsed = ParsedScript::parse("t", &source).unwrap();
        let script = parsed.script();
        let found = find(script).unwrap();
        let functions = functions(&found.body.statements);
        let error = run_function(script, &functions, found.run)
            .err()
            .expect("selector forwarding is diagnostic-only in this test");
        let text = format!("{error:#}");
        assert!(text.contains("selector_targets:1"), "{text}");
    }

    #[test]
    fn dispatch_error_describes_plain_target_bodies() {
        let source = r#"
            function f(O) {
                class M {}
                function run(m, pc, key, cells) {
                    var regs, index, program;
                    regs = m.R;
                    index = m.P;
                    write(regs, m.C, cells);
                    program = read(regs, index);
                    labeled(m);
                    wrapper(m);
                    branching(m);
                }
                function labeled(m) {
                    label: { switch (x) { case 0: return m; } }
                    while (x) { other(m); break; }
                }
                function wrapper(m) { return other([m], () => m); }
                function branching(m) { if (x === 1) { return [m]; } return [m]; }
                function other(values, callback) { return callback(); }
                function read(regs, index) { return regs[index]; }
                function write(regs, index, value) { regs[index] = value; }
                O.vlJM8 = function(p) { return run(new M(p), 0, 238, []); };
            }
        "#;
        let parsed = ParsedScript::parse("t", source).unwrap();
        let script = parsed.script();
        let found = find(script).unwrap();
        let functions = functions(&found.body.statements);
        let error = run_function(script, &functions, found.run)
            .err()
            .expect("unrecognized target bodies must remain unsupported");
        let text = format!("{error:#}");
        assert!(
            text.contains(
                "embedded_switches:1,returning_calls:1,array_tables:3,if_branches:1,target_functions:1"
            ),
            "{text}"
        );
        assert!(
            text.contains("loops:1,numeric_comparisons:1,machine_calls:1,returns:4"),
            "{text}"
        );
    }

    /// Helper: builds a script with a dispatch switch and returns the parsed
    /// pieces needed to call `extract::handlers`.
    fn dispatch_source(switch_body: &str) -> String {
        format!(
            "function f(O) {{ class M {{}} \
             function run(m, pc, key, cells) {{ dispatch(m); }} \
             function dispatch(m) {{ switch (x) {{ {switch_body} }} }} \
             function handlerA(m) {{}} \
             function handlerB(m) {{}} \
             function handlerC(m) {{}} \
             O.vlJM8 = function(p) {{ return run(new M(p), 0, 238, []); }}; }}"
        )
    }

    /// Helper: parses a dispatch source and calls `extract::handlers`.
    fn extract_handlers_from(source: &str) -> Result<Vec<u8>> {
        let parsed = ParsedScript::parse("t", source).unwrap();
        let script = parsed.script();
        let found = find(script).unwrap();
        let functions = functions(&found.body.statements);
        let dispatch = functions
            .values()
            .find(|function| function.id.as_ref().is_some_and(|id| id.name == "dispatch"))
            .copied()
            .unwrap();
        let dispatch = DispatchLoop {
            function: dispatch,
            arguments: vec![Argument::Machine],
            members: Members::default(),
        };
        let mut opcodes = handlers(script, &functions, &dispatch)?
            .into_keys()
            .collect::<Vec<_>>();
        opcodes.sort_unstable();
        Ok(opcodes)
    }

    fn with_handlers_from<R>(
        source: &str,
        inspect: impl for<'a> FnOnce(&HashMap<u8, Handler<'a>>) -> R,
    ) -> R {
        let parsed = ParsedScript::parse("t", source).unwrap();
        let script = parsed.script();
        let found = find(script).unwrap();
        let functions = functions(&found.body.statements);
        let dispatch = functions
            .values()
            .find(|function| function.id.as_ref().is_some_and(|id| id.name == "dispatch"))
            .copied()
            .unwrap();
        let dispatch = DispatchLoop {
            function: dispatch,
            arguments: vec![Argument::Machine],
            members: Members::default(),
        };
        let handlers = handlers(script, &functions, &dispatch).unwrap();
        inspect(&handlers)
    }

    #[test]
    fn legacy_machine_only_handlers() {
        // Existing behavior: each case calls handler(machine) with exactly one arg.
        let source = dispatch_source(
            "case 0: handlerA(m); break; \
             case 1: handlerB(m); break; \
             case 2: handlerC(m); break;",
        );
        let result = extract_handlers_from(&source);
        assert!(
            result.is_ok(),
            "legacy machine-only handlers should work: {source}"
        );
        let map = result.unwrap();
        assert_eq!(map.len(), 3);
        assert!(map.contains(&0));
        assert!(map.contains(&1));
        assert!(map.contains(&2));
    }

    #[test]
    fn handler_switch_can_follow_decoder_switch() {
        let source = r#"
            function f(O) {
                class M {}
                function run(m, pc, key, cells) { dispatch(m); }
                function dispatch(m) {
                    for (setup; condition; update) {
                        switch (x) {
                            case 0: decodeA(m); return m;
                            case 1: decodeB(m); return m;
                        }
                        switch (x) {
                            case 0: handlerA(m); break;
                            case 1: handlerB(m); break;
                        }
                    }
                }
                function decodeA(m) {}
                function decodeB(m) {}
                function handlerA(m) {}
                function handlerB(m) {}
                O.vlJM8 = function(p) { return run(new M(p), 0, 238, []); };
            }
        "#;
        with_handlers_from(source, |map| {
            assert_eq!(
                map.len(),
                2,
                "the second switch contains the opcode handlers"
            );
            let mut names: Vec<&str> = map
                .values()
                .map(|handler| {
                    let HandlerFunction::Function(function) = handler.function else {
                        panic!("switch handlers must be functions");
                    };
                    function.id.as_ref().unwrap().name.as_str()
                })
                .collect();
            names.sort_unstable();
            assert_eq!(
                names,
                ["handlerA", "handlerB"],
                "decoder functions must not be selected"
            );
        });
    }

    #[test]
    fn handler_switch_skips_decoder_switch_with_break() {
        // A decoder switch that uses `break` instead of `return` must not be
        // mistaken for the handler dispatch switch. The handler switch calls
        // functions declared beside the class; the decoder switch calls
        // functions that are not handlers.
        let source = r#"
            function f(O) {
                class M {}
                function run(m, pc, key, cells) { dispatch(m); }
                function dispatch(m) {
                    for (setup; condition; update) {
                        switch (x) {
                            case 0: decodeA(m); break;
                            case 1: decodeB(m); break;
                        }
                        switch (x) {
                            case 0: handlerA(m); break;
                            case 1: handlerB(m); break;
                            case 83: handlerC(m); break;
                        }
                    }
                }
                function decodeA(m) {}
                function decodeB(m) {}
                function handlerA(m) {}
                function handlerB(m) {}
                function handlerC(m) {}
                O.vlJM8 = function(p) { return run(new M(p), 0, 238, []); };
            }
        "#;
        with_handlers_from(source, |map| {
            assert_eq!(
                map.len(),
                3,
                "the handler switch contains opcodes 0, 1, and 83"
            );
            assert!(
                map.contains_key(&83),
                "opcode 83 must be present in the handler table"
            );
            let mut names: Vec<&str> = map
                .values()
                .map(|handler| {
                    let HandlerFunction::Function(function) = handler.function else {
                        panic!("switch handlers must be functions");
                    };
                    function.id.as_ref().unwrap().name.as_str()
                })
                .collect();
            names.sort_unstable();
            assert_eq!(
                names,
                ["handlerA", "handlerB", "handlerC"],
                "decoder functions must not be selected"
            );
        });
    }

    #[test]
    fn handler_switches_merge_opcodes_from_multiple_switches() {
        // The interstitial VM may split handler dispatch across multiple switches,
        // each covering a subset of opcodes. All matching switches must be merged.
        let source = r#"
            function f(O) {
                class M {}
                function run(m, pc, key, cells) { dispatch(m); }
                function dispatch(m) {
                    for (setup; condition; update) {
                        switch (x) {
                            case 0: decodeA(m); break;
                            case 1: decodeB(m); break;
                        }
                        switch (x) {
                            case 0: handlerA(m); break;
                            case 1: handlerB(m); break;
                        }
                        switch (x) {
                            case 129: handlerC(m); break;
                            case 200: handlerD(m); break;
                        }
                    }
                }
                function decodeA(m) {}
                function decodeB(m) {}
                function handlerA(m) {}
                function handlerB(m) {}
                function handlerC(m) {}
                function handlerD(m) {}
                O.vlJM8 = function(p) { return run(new M(p), 0, 238, []); };
            }
        "#;
        with_handlers_from(source, |map| {
            assert_eq!(
                map.len(),
                4,
                "all handler switches must be merged: opcodes 0, 1, 129, 200"
            );
            assert!(map.contains_key(&0), "opcode 0 from second switch");
            assert!(map.contains_key(&1), "opcode 1 from second switch");
            assert!(map.contains_key(&129), "opcode 129 from third switch");
            assert!(map.contains_key(&200), "opcode 200 from third switch");
            let mut names: Vec<&str> = map
                .values()
                .map(|handler| {
                    let HandlerFunction::Function(function) = handler.function else {
                        panic!("switch handlers must be functions");
                    };
                    function.id.as_ref().unwrap().name.as_str()
                })
                .collect();
            names.sort_unstable();
            assert_eq!(
                names,
                ["handlerA", "handlerB", "handlerC", "handlerD"],
                "decoder functions must not be selected"
            );
        });
    }

    #[test]
    fn sequence_dispatch_call_is_resolved() {
        let source = r#"
            function f(O) {
                class M {}
                function run(m, pc, key, cells) { (0, dispatch)(m); }
                function dispatch(m) {
                    switch (x) {
                        case 0: handlerA(m); break;
                    }
                }
                function handlerA(m) {}
                O.vlJM8 = function(p) { return run(new M(p), 0, 238, []); };
            }
        "#;
        with_handlers_from(source, |map| {
            assert_eq!(map.len(), 1);
            assert!(map.values().all(|handler| {
                matches!(handler.function, HandlerFunction::Function(function)
                    if function.id.as_ref().unwrap().name == "handlerA")
            }));
        });
    }

    #[test]
    fn handler_with_extra_numeric_arguments() {
        // Handlers called with extra numeric constants after the machine arg.
        // e.g. case 0: handlerA(m, 5, 10); break;
        let source = dispatch_source(
            "case 0: handlerA(m, 5, 10); break; \
             case 1: handlerB(m, 42); break;",
        );
        with_handlers_from(&source, |map| {
            assert_eq!(map.len(), 2);
            assert!(matches!(map[&0].arguments[0], Value::Machine));
            assert_eq!(map[&0].arguments[1].number(), Some(5.0));
            assert_eq!(map[&0].arguments[2].number(), Some(10.0));
            assert!(matches!(map[&1].arguments[0], Value::Machine));
            assert_eq!(map[&1].arguments[1].number(), Some(42.0));
        });
    }

    #[test]
    fn handler_with_no_extra_arguments_is_machine_only() {
        // A handler with just the machine arg should have empty extra arguments.
        let source = dispatch_source("case 0: handlerA(m); break;");
        let result = extract_handlers_from(&source);
        assert!(result.is_ok(), "machine-only handler should work: {source}");
        let map = result.unwrap();
        assert_eq!(map.len(), 1);
    }

    #[test]
    fn fall_through_cases_share_next_handler() {
        // Consecutive cases without a call share the next handler.
        // case 0: case 1: handlerA(m); break;
        // Both opcode 0 and 1 should map to handlerA.
        let source = dispatch_source(
            "case 0: case 1: handlerA(m); break; \
             case 2: handlerB(m); break;",
        );
        with_handlers_from(&source, |map| {
            assert_eq!(map.len(), 3, "opcodes 0, 1, and 2 should all be present");
            let (
                HandlerFunction::Function(first),
                HandlerFunction::Function(shared),
                HandlerFunction::Function(other),
            ) = (map[&0].function, map[&1].function, map[&2].function)
            else {
                panic!("switch handlers must be functions");
            };
            assert!(std::ptr::eq(first, shared));
            assert!(!std::ptr::eq(first, other));
        });
    }

    #[test]
    fn fall_through_with_extra_args() {
        // Fall-through cases where the shared handler has extra numeric args.
        let source = dispatch_source("case 0: case 1: case 2: handlerA(m, 7, 8); break;");
        let result = extract_handlers_from(&source);
        assert!(
            result.is_ok(),
            "fall-through with extra args should work: {source}"
        );
        let map = result.unwrap();
        assert_eq!(map.len(), 3);
    }

    #[test]
    fn default_case_is_skipped() {
        // A default case should be skipped (not treated as an opcode handler).
        let source = dispatch_source(
            "case 0: handlerA(m); break; \
             default: handlerB(m); break;",
        );
        let result = extract_handlers_from(&source);
        assert!(result.is_ok(), "default case should be skipped: {source}");
        let map = result.unwrap();
        assert_eq!(map.len(), 1, "only opcode 0 should be present");
        assert!(map.contains(&0));
    }

    #[test]
    fn duplicate_opcode_fails() {
        // Two cases with the same opcode should fail.
        let source = dispatch_source(
            "case 0: handlerA(m); break; \
             case 0: handlerB(m); break;",
        );
        let result = extract_handlers_from(&source);
        assert!(result.is_err(), "duplicate opcode should fail: {source}");
    }

    #[test]
    fn missing_handler_call_fails() {
        // A case with no handler call should fail.
        let source = dispatch_source("case 0: break;");
        let result = extract_handlers_from(&source);
        assert!(
            result.is_err(),
            "case with no handler call should fail: {source}"
        );
    }

    #[test]
    fn non_numeric_case_test_fails() {
        // A case with a non-numeric test should fail.
        let source = dispatch_source("case x: handlerA(m); break;");
        let result = extract_handlers_from(&source);
        assert!(
            result.is_err(),
            "non-numeric case test should fail: {source}"
        );
    }

    #[test]
    fn non_numeric_extra_argument_fails() {
        // A handler call with a non-numeric extra argument should fail.
        let source = dispatch_source("case 0: handlerA(m, x); break;");
        let result = extract_handlers_from(&source);
        assert!(
            result.is_err(),
            "non-numeric extra argument should fail: {source}"
        );
    }

    #[test]
    fn handler_not_passing_machine_fails() {
        // A handler call that doesn't pass the machine as first arg should fail.
        let source = dispatch_source("case 0: handlerA(42); break;");
        let result = extract_handlers_from(&source);
        assert!(
            result.is_err(),
            "handler not passing machine should fail: {source}"
        );
    }

    #[test]
    fn trailing_pending_case_without_call_fails() {
        // A trailing case with no subsequent handler call should fail.
        let source = dispatch_source(
            "case 0: handlerA(m); break; \
             case 1:",
        );
        let result = extract_handlers_from(&source);
        assert!(
            result.is_err(),
            "trailing pending case without call should fail: {source}"
        );
    }

    #[test]
    fn mixed_args_and_machine_only() {
        // Mix of machine-only and extra-args handlers.
        let source = dispatch_source(
            "case 0: handlerA(m); break; \
             case 1: handlerB(m, 99); break; \
             case 2: handlerC(m, 1, 2, 3); break;",
        );
        let result = extract_handlers_from(&source);
        assert!(
            result.is_ok(),
            "mixed machine-only and extra-args handlers should work: {source}"
        );
        let map = result.unwrap();
        assert_eq!(map.len(), 3);
    }

    // ── Array-dispatch extraction tests ─────────────────────────────────────
    // These tests define the contract for array-dispatch fallback in handlers.
    // Pattern: for (...) { ... (0, IY[pc])(m) } where IY is an ArrayExpression
    // initialized outside the function containing handler identifiers and
    // inline function expressions.

    /// Helper: builds a script with array-dispatch and returns the parsed
    /// pieces needed to call `extract::handlers`.
    fn array_dispatch_source(table_init: &str, dispatch_body: &str) -> String {
        format!(
            "function f(O) {{ class M {{}} \
             var IY = {table_init}; \
             function run(m, pc, key, cells) {{ dispatch(m); }} \
             function dispatch(m, pc) {{ {dispatch_body} }} \
             function handlerA(m) {{}} \
             function handlerB(m) {{}} \
             function handlerC(m) {{}} \
             O.vlJM8 = function(p) {{ return run(new M(p), 0, 238, []); }}; }}"
        )
    }

    /// Helper: parses an array-dispatch source and calls `extract::handlers`.
    fn extract_array_handlers_from(source: &str) -> Result<Vec<u8>> {
        let parsed = ParsedScript::parse("t", source).unwrap();
        let script = parsed.script();
        let found = find(script).unwrap();
        let functions = functions(&found.body.statements);
        let dispatch = functions
            .values()
            .find(|function| function.id.as_ref().is_some_and(|id| id.name == "dispatch"))
            .copied()
            .unwrap();
        let dispatch = DispatchLoop {
            function: dispatch,
            arguments: vec![Argument::Machine],
            members: Members::default(),
        };
        let mut opcodes = handlers(script, &functions, &dispatch)?
            .into_keys()
            .collect::<Vec<_>>();
        opcodes.sort_unstable();
        Ok(opcodes)
    }

    fn with_array_handlers_from<R>(
        source: &str,
        inspect: impl for<'a> FnOnce(&HashMap<u8, Handler<'a>>) -> R,
    ) -> R {
        let parsed = ParsedScript::parse("t", source).unwrap();
        let script = parsed.script();
        let found = find(script).unwrap();
        let functions = functions(&found.body.statements);
        let dispatch = functions
            .values()
            .find(|function| function.id.as_ref().is_some_and(|id| id.name == "dispatch"))
            .copied()
            .unwrap();
        let dispatch = DispatchLoop {
            function: dispatch,
            arguments: vec![Argument::Machine],
            members: Members::default(),
        };
        let handlers = handlers(script, &functions, &dispatch).unwrap();
        inspect(&handlers)
    }

    #[test]
    fn array_dispatch_with_direct_handler_references() {
        // Array table with direct handler identifier references.
        let source = array_dispatch_source(
            "[handlerA, handlerB, handlerC]",
            "for (;;) { (0, IY[pc])(m); }",
        );
        let result = extract_array_handlers_from(&source);
        assert!(
            result.is_ok(),
            "array dispatch with direct handler references should work: {source}"
        );
        let map = result.unwrap();
        assert_eq!(map.len(), 3);
        assert!(map.contains(&0));
        assert!(map.contains(&1));
        assert!(map.contains(&2));
    }

    #[test]
    fn run_function_accepts_array_dispatch_target() {
        let source = forwarding_dispatch_source("return dispatch(m, regs, program);")
            .replace(
                "switch (x) { case 0: handlerA(m); break; }",
                "for (;;) { (0, IY[program])(m); }",
            )
            .replace("function wrapper", "var IY = [handlerA]; function wrapper");
        let parsed = ParsedScript::parse("t", &source).unwrap();
        let script = parsed.script();
        let found = find(script).unwrap();
        let functions = functions(&found.body.statements);
        let run = run_function(script, &functions, found.run)
            .expect("array dispatch must pass through DispatchCall");
        assert_eq!(run.dispatch.function.id.as_ref().unwrap().name, "dispatch");
        assert_eq!(
            run.dispatch.arguments,
            [Argument::Machine, Argument::Registers, Argument::Program]
        );
        let map = handlers(script, &functions, &run.dispatch).unwrap();
        assert_eq!(map.len(), 1);
        assert!(map.contains_key(&0));
    }

    #[test]
    fn dispatch_call_prefers_fast_array_path_over_try_guarded_slow_path() {
        let source = forwarding_dispatch_source("return other(m);")
            .replace(
                "wrapper(m, regs, program);",
                "if (ready) { fast(m, regs, program); } else { try { slow(m, regs, program); } catch (e) {} }",
            )
            .replace("wrapper(m, regs, program)", "other(m, regs, program)")
            .replace(
                "function dispatch(m, regs, program)",
                "var IY = [handlerA]; function fast(m, regs, program) { for (;;) { (0, IY[program])(m); } } function slow(m, regs, program)",
            )
            .replace(
                "switch (x) { case 0: handlerA(m); break; }",
                "for (;;) { (0, IY[program])(m); }",
            );
        let parsed = ParsedScript::parse("t", &source).unwrap();
        let script = parsed.script();
        let found = find(script).unwrap();
        let functions = functions(&found.body.statements);
        let run = run_function(script, &functions, found.run).unwrap();
        assert_eq!(run.dispatch.function.id.as_ref().unwrap().name, "fast");
    }

    #[test]
    fn dispatch_call_prefers_fast_array_over_switch_decoy() {
        let source = forwarding_dispatch_source(
            "dispatch(m, regs, program); if (ready) { fast(m, regs, program); }",
        )
        .replace(
            "wrapper(m, regs, program);",
            "dispatch(m, regs, program); if (ready) { fast(m, regs, program); }",
        )
        .replace(
            "function handlerA(m) {}",
            "var IY = [handlerA]; function fast(m, regs, program) { for (;;) { (0, IY[program])(m); } } function handlerA(m) {}",
        );
        let parsed = ParsedScript::parse("t", &source).unwrap();
        let script = parsed.script();
        let found = find(script).unwrap();
        let functions = functions(&found.body.statements);
        let run = run_function(script, &functions, found.run).unwrap();
        assert_eq!(run.dispatch.function.id.as_ref().unwrap().name, "fast");
    }

    #[test]
    fn array_dispatch_with_inline_function_expressions() {
        // Array table with inline function expressions.
        let source = array_dispatch_source(
            "[function(m) {}, function(m) {}, function(m) {}]",
            "for (;;) { (0, IY[pc])(m); }",
        );
        let result = extract_array_handlers_from(&source);
        assert!(
            result.is_ok(),
            "array dispatch with inline function expressions should work: {source}"
        );
        let map = result.unwrap();
        assert_eq!(map.len(), 3);
    }

    #[test]
    fn array_dispatch_with_mixed_handlers() {
        // Array table with mixed direct references and inline functions.
        let source = array_dispatch_source(
            "[handlerA, function(m) {}, handlerC]",
            "for (;;) { (0, IY[pc])(m); }",
        );
        let result = extract_array_handlers_from(&source);
        assert!(
            result.is_ok(),
            "array dispatch with mixed handlers should work: {source}"
        );
        let map = result.unwrap();
        assert_eq!(map.len(), 3);
    }

    #[test]
    fn array_dispatch_handler_receives_machine() {
        // Verify that the handler is called with the machine argument.
        let source = array_dispatch_source("[handlerA, handlerB]", "for (;;) { (0, IY[pc])(m); }");
        with_array_handlers_from(&source, |map| {
            assert_eq!(map.len(), 2);
            assert!(matches!(map[&0].arguments[0], Value::Machine));
            assert!(matches!(map[&1].arguments[0], Value::Machine));
        });
    }

    #[test]
    fn array_dispatch_rejects_dynamic_table_initializer() {
        // Table initialized with a non-array expression should fail.
        let source = array_dispatch_source("getTable()", "for (;;) { (0, IY[pc])(m); }");
        let result = extract_array_handlers_from(&source);
        assert!(
            result.is_err(),
            "dynamic table initializer should fail: {source}"
        );
    }

    #[test]
    fn array_dispatch_rejects_spread_elements() {
        // Table with spread elements should fail.
        let source = array_dispatch_source("[...handlers]", "for (;;) { (0, IY[pc])(m); }");
        let result = extract_array_handlers_from(&source);
        assert!(
            result.is_err(),
            "spread elements in table should fail: {source}"
        );
    }

    #[test]
    fn array_dispatch_rejects_non_identifier_table() {
        // Non-identifier table object (e.g., member expression) should fail.
        let source = array_dispatch_source("[handlerA]", "for (;;) { (0, obj.IY[pc])(m); }");
        let result = extract_array_handlers_from(&source);
        assert!(
            result.is_err(),
            "non-identifier table object should fail: {source}"
        );
    }

    #[test]
    fn array_dispatch_accepts_computed_local_opcode_indices() {
        for index in [0, 1] {
            let source = array_dispatch_source(
                "[handlerA, handlerB]",
                &format!("var pair = [0, 1]; for (;;) {{ (0, IY[pair[{index}]])(m); }}"),
            );
            assert_eq!(
                extract_array_handlers_from(&source).ok(),
                Some(vec![0, 1]),
                "local computed opcode index must be accepted: {source}"
            );
        }
    }

    #[test]
    fn array_dispatch_rejects_invalid_computed_opcode_indices() {
        for index in ["pair[2]", "pair[pc]", "m.pc", "other[0]"] {
            let source = array_dispatch_source(
                "[handlerA, handlerB]",
                &format!("var pair = [0, 1, 2]; for (;;) {{ (0, IY[{index}])(m); }}"),
            );
            assert!(
                extract_array_handlers_from(&source).is_err(),
                "invalid computed opcode index must be rejected: {source}"
            );
        }
    }

    #[test]
    fn array_dispatch_rejects_non_local_opcode_index() {
        // Non-local opcode index (e.g., member expression) should fail.
        let source = array_dispatch_source("[handlerA]", "for (;;) { (0, IY[m.pc])(m); }");
        let result = extract_array_handlers_from(&source);
        assert!(
            result.is_err(),
            "non-local opcode index should fail: {source}"
        );
    }

    #[test]
    fn array_dispatch_rejects_invalid_table_entries() {
        // Table with non-function entries should fail.
        let source =
            array_dispatch_source("[handlerA, 42, handlerC]", "for (;;) { (0, IY[pc])(m); }");
        let result = extract_array_handlers_from(&source);
        assert!(
            result.is_err(),
            "invalid table entries should fail: {source}"
        );
    }

    #[test]
    fn array_dispatch_rejects_elision() {
        // Table with elision (holes) should fail.
        let source =
            array_dispatch_source("[handlerA, , handlerC]", "for (;;) { (0, IY[pc])(m); }");
        let result = extract_array_handlers_from(&source);
        assert!(result.is_err(), "elision in table should fail: {source}");
    }

    #[test]
    fn array_dispatch_with_sequence_expression() {
        // The (0, IY[pc])(m) pattern uses a sequence expression.
        let source = array_dispatch_source("[handlerA, handlerB]", "for (;;) { (0, IY[pc])(m); }");
        let result = extract_array_handlers_from(&source);
        assert!(
            result.is_ok(),
            "sequence expression dispatch should work: {source}"
        );
    }

    #[test]
    fn array_dispatch_without_sequence_expression() {
        // Direct IY[pc](m) supplies IY as this and is not detached dispatch.
        let source = array_dispatch_source("[handlerA, handlerB]", "for (;;) { IY[pc](m); }");
        let result = extract_array_handlers_from(&source);
        assert!(
            result.is_err(),
            "direct computed member call must be rejected: {source}"
        );
    }

    #[test]
    fn array_dispatch_preserves_switch_behavior() {
        // Ensure switch-based dispatch still works when array table exists.
        let source = dispatch_source(
            "case 0: handlerA(m); break; \
             case 1: handlerB(m); break;",
        );
        let result = extract_handlers_from(&source);
        assert!(
            result.is_ok(),
            "switch dispatch should still work: {source}"
        );
        let map = result.unwrap();
        assert_eq!(map.len(), 2);
    }

    #[test]
    fn array_dispatch_in_while_loop() {
        // Array dispatch inside a while loop.
        let source =
            array_dispatch_source("[handlerA, handlerB]", "while (true) { (0, IY[pc])(m); }");
        let result = extract_array_handlers_from(&source);
        assert!(
            result.is_ok(),
            "array dispatch in while loop should work: {source}"
        );
    }

    #[test]
    fn array_dispatch_with_nested_function_expressions() {
        // Inline functions with bodies containing statements.
        let source = array_dispatch_source(
            "[function(m) { return m; }, function(m) { m.x = 1; }]",
            "for (;;) { (0, IY[pc])(m); }",
        );
        let result = extract_array_handlers_from(&source);
        assert!(
            result.is_ok(),
            "nested function expressions should work: {source}"
        );
        let map = result.unwrap();
        assert_eq!(map.len(), 2);
    }

    #[test]
    fn array_dispatch_rejects_undefined_table() {
        // Reference to undefined table should fail.
        let source = array_dispatch_source("[handlerA]", "for (;;) { (0, UNDEFINED[pc])(m); }");
        let result = extract_array_handlers_from(&source);
        assert!(
            result.is_err(),
            "undefined table reference should fail: {source}"
        );
    }

    #[test]
    fn array_dispatch_with_arrow_functions() {
        // Array table with arrow functions should work.
        let source = array_dispatch_source(
            "[(m) => m, (m) => { m.x = 1; }]",
            "for (;;) { (0, IY[pc])(m); }",
        );
        with_array_handlers_from(&source, |map| {
            assert_eq!(map.len(), 2);
            assert!(matches!(map[&0].function, HandlerFunction::Arrow(_)));
            assert!(matches!(map[&1].function, HandlerFunction::Arrow(_)));
        });
    }

    #[test]
    fn array_dispatch_empty_table() {
        // Empty array table should result in empty handlers.
        let source = array_dispatch_source("[]", "for (;;) { (0, IY[pc])(m); }");
        let result = extract_array_handlers_from(&source);
        assert!(result.is_ok(), "empty table should work: {source}");
        let map = result.unwrap();
        assert_eq!(map.len(), 0);
    }

    #[test]
    fn array_dispatch_single_handler() {
        // Single handler in table.
        let source = array_dispatch_source("[handlerA]", "for (;;) { (0, IY[pc])(m); }");
        let result = extract_array_handlers_from(&source);
        assert!(result.is_ok(), "single handler should work: {source}");
        let map = result.unwrap();
        assert_eq!(map.len(), 1);
        assert!(map.contains(&0));
    }

    #[test]
    fn array_dispatch_large_table() {
        // Larger table with many handlers.
        let handlers: Vec<String> = (0..10).map(|i| format!("handler{}", i)).collect();
        let table = format!("[{}]", handlers.join(", "));
        let declarations: String = (0..10)
            .map(|i| format!("function handler{}(m) {{}} ", i))
            .collect();
        let source = format!(
            "function f(O) {{ class M {{}} \
             var IY = {}; \
             function run(m, pc, key, cells) {{ dispatch(m); }} \
             function dispatch(m, pc) {{ for (;;) {{ (0, IY[pc])(m); }} }} \
             {} \
             O.vlJM8 = function(p) {{ return run(new M(p), 0, 238, []); }}; }}",
            table, declarations
        );
        let result = extract_array_handlers_from(&source);
        assert!(result.is_ok(), "large table should work: {source}");
        let map = result.unwrap();
        assert_eq!(map.len(), 10);
    }

    #[test]
    fn array_dispatch_supports_buytea_256_entry_layout() {
        let mut entries: Vec<String> = (0..256).map(|_| "function(m) {}".to_owned()).collect();
        entries[149] = "(m) => { m.arrow = 149; }".to_owned();
        entries[170] = "VG".to_owned();
        let source = format!(
            "function f(O) {{ class M {{}} \
             var IY = [{}]; \
             function run(m, pc, key, cells) {{ dispatch(m); }} \
             function dispatch(m, pc) {{ for (;;) {{ (0, IY[pc])(m); }} }} \
             function VG(m) {{}} \
             O.vlJM8 = function(p) {{ return run(new M(p), 0, 238, []); }}; }}",
            entries.join(",")
        );
        with_array_handlers_from(&source, |map| {
            assert_eq!(map.len(), 256);
            assert!(matches!(map[&149].function, HandlerFunction::Arrow(_)));
            assert!(
                matches!(map[&170].function, HandlerFunction::Function(function)
                if function.id.as_ref().is_some_and(|id| id.name == "VG"))
            );
        });
    }

    #[test]
    fn array_dispatch_accepts_bv_table_and_numeric_sequence_prefixes() {
        let source =
            array_dispatch_source("[handlerA, handlerB]", "for (;;) { (0, 1, IY[pc])(m); }")
                .replace("IY", "BV");
        let result = extract_array_handlers_from(&source);
        assert!(
            result.is_ok(),
            "BV table with numeric prefixes should work: {source}"
        );
        assert_eq!(result.unwrap(), vec![0, 1]);
    }

    #[test]
    fn array_dispatch_allows_duplicate_handler_entries() {
        let source = array_dispatch_source("[handlerA, handlerA]", "for (;;) { (0, IY[pc])(m); }");
        with_array_handlers_from(&source, |map| {
            assert_eq!(map.len(), 2);
            let (HandlerFunction::Function(first), HandlerFunction::Function(second)) =
                (map[&0].function, map[&1].function)
            else {
                panic!("direct table entries must be functions");
            };
            assert!(std::ptr::eq(first, second));
        });
    }

    #[test]
    fn array_dispatch_rejects_reassigned_table() {
        let source = array_dispatch_source("[handlerA]", "for (;;) { (0, IY[pc])(m); }")
            .replace("function run", "IY = [handlerB]; function run");
        let result = extract_array_handlers_from(&source);
        assert!(
            result.is_err(),
            "reassigned table must be rejected: {source}"
        );
    }

    #[test]
    fn array_dispatch_rejects_element_and_method_mutation() {
        for mutation in ["IY[0] = handlerB", "IY.push(handlerB)"] {
            let source = array_dispatch_source("[handlerA]", "for (;;) { (0, IY[pc])(m); }")
                .replace("function run", &format!("{mutation}; function run"));
            let result = extract_array_handlers_from(&source);
            assert!(result.is_err(), "table mutation must be rejected: {source}");
        }
    }

    #[test]
    fn array_dispatch_rejects_nonnumeric_sequence_prefix() {
        let source = array_dispatch_source("[handlerA]", "for (;;) { (0, tag, IY[pc])(m); }");
        let result = extract_array_handlers_from(&source);
        assert!(
            result.is_err(),
            "nonnumeric sequence prefix must be rejected: {source}"
        );
    }

    #[test]
    fn array_dispatch_rejects_extra_or_nonmachine_arguments() {
        for call in ["(0, IY[pc])(m, 1)", "(0, IY[pc])(pc)", "(0, IY[pc])(...m)"] {
            let source = array_dispatch_source("[handlerA]", &format!("for (;;) {{ {call}; }}"));
            let result = extract_array_handlers_from(&source);
            assert!(
                result.is_err(),
                "invalid array-dispatch arguments must fail: {source}"
            );
        }
    }

    #[test]
    fn array_dispatch_rejects_global_opcode_index() {
        let source = array_dispatch_source("[handlerA]", "for (;;) { (0, IY[globalPc])(m); }");
        let result = extract_array_handlers_from(&source);
        assert!(
            result.is_err(),
            "global opcode index must be rejected: {source}"
        );
    }

    #[test]
    fn array_dispatch_skips_nested_function_sites() {
        let nested_only = array_dispatch_source(
            "[handlerA]",
            "for (;;) { function nested() { (0, IY[pc])(m); } }",
        );
        assert!(
            extract_array_handlers_from(&nested_only).is_err(),
            "a nested-only dispatch site must not select the table: {nested_only}"
        );
        let outer = array_dispatch_source(
            "[handlerA]",
            "for (;;) { function nested() { (0, IY[pc])(m); } (0, IY[pc])(m); }",
        );
        assert!(
            extract_array_handlers_from(&outer).is_ok(),
            "a nested site must not make the outer dispatch ambiguous: {outer}"
        );
    }

    #[test]
    fn array_dispatch_rejects_ambiguous_sites() {
        let source =
            array_dispatch_source("[handlerA]", "for (;;) { (0, IY[pc])(m); (0, IY[pc])(m); }");
        let result = extract_array_handlers_from(&source);
        assert!(
            result.is_err(),
            "multiple dispatch sites must be rejected: {source}"
        );
    }

    /// Helper: generates source with deferred table assignment (`var IY; ... IY = [...]`).
    fn deferred_array_dispatch_source(table_init: &str, dispatch_body: &str) -> String {
        format!(
            "function f(O) {{ class M {{}} \
             var IY; \
             function run(m, pc, key, cells) {{ dispatch(m); }} \
             function dispatch(m, pc) {{ {dispatch_body} }} \
             function handlerA(m) {{}} \
             function handlerB(m) {{}} \
             function handlerC(m) {{}} \
             IY = {table_init}; \
             O.vlJM8 = function(p) {{ return run(new M(p), 0, 238, []); }}; }}"
        )
    }

    #[test]
    fn array_dispatch_deferred_assignment_resolves_table() {
        // BuyTea pattern: `var IY; ... IY = [handlerA, handlerB]` deferred assignment.
        let source =
            deferred_array_dispatch_source("[handlerA, handlerB]", "for (;;) { (0, IY[pc])(m); }");
        let result = extract_array_handlers_from(&source);
        assert!(
            result.is_ok(),
            "deferred assignment should resolve table: {source}"
        );
        let map = result.unwrap();
        assert_eq!(map.len(), 2);
    }

    #[test]
    fn array_dispatch_deferred_assignment_nested_in_sequence() {
        let source =
            deferred_array_dispatch_source("[handlerA, handlerB]", "for (;;) { (0, IY[pc])(m); }")
                .replace(
                    "IY = [handlerA, handlerB];",
                    "var IK = (0, IY = [handlerA, handlerB], 1);",
                );
        let result = extract_array_handlers_from(&source);
        assert!(
            result.is_ok(),
            "sequence-nested deferred assignment must resolve: {source}"
        );
        assert_eq!(result.unwrap().len(), 2);
    }

    #[test]
    fn array_dispatch_deferred_assignment_rejects_multiple_writes() {
        // Multiple deferred writes to the table must be rejected.
        let source = r#"function f(O) { class M {}
             var IY;
             function run(m, pc, key, cells) { dispatch(m); }
             function dispatch(m, pc) { for (;;) { (0, IY[pc])(m); } }
             function handlerA(m) {}
             function handlerB(m) {}
             IY = [handlerA];
             IY = [handlerA, handlerB];
             O.vlJM8 = function(p) { return run(new M(p), 0, 238, []); }; }"#;
        let result = extract_array_handlers_from(source);
        assert!(
            result.is_err(),
            "multiple deferred writes must be rejected: {source}"
        );
    }

    #[test]
    fn array_dispatch_deferred_assignment_rejects_non_array() {
        // Deferred assignment with non-array value must be rejected.
        let source = deferred_array_dispatch_source("getTable()", "for (;;) { (0, IY[pc])(m); }");
        let result = extract_array_handlers_from(&source);
        assert!(
            result.is_err(),
            "deferred non-array assignment must be rejected: {source}"
        );
    }

    #[test]
    fn array_dispatch_deferred_assignment_rejects_spread() {
        // Deferred assignment with spread elements must be rejected.
        let source =
            deferred_array_dispatch_source("[...handlers]", "for (;;) { (0, IY[pc])(m); }");
        let result = extract_array_handlers_from(&source);
        assert!(
            result.is_err(),
            "deferred spread elements must be rejected: {source}"
        );
    }

    #[test]
    fn array_dispatch_deferred_assignment_rejects_elision() {
        // Deferred assignment with elision must be rejected.
        let source = deferred_array_dispatch_source(
            "[handlerA, , handlerC]",
            "for (;;) { (0, IY[pc])(m); }",
        );
        let result = extract_array_handlers_from(&source);
        assert!(
            result.is_err(),
            "deferred elision must be rejected: {source}"
        );
    }

    #[test]
    fn array_dispatch_initialized_table_still_rejects_reassignment() {
        // A table with an initializer must still reject any writes.
        let source = r#"function f(O) { class M {}
             var IY = [handlerA, handlerB];
             function run(m, pc, key, cells) { dispatch(m); }
             function dispatch(m, pc) { for (;;) { (0, IY[pc])(m); } }
             function handlerA(m) {}
             function handlerB(m) {}
             IY = [handlerA];
             O.vlJM8 = function(p) { return run(new M(p), 0, 238, []); }; }"#;
        let result = extract_array_handlers_from(source);
        assert!(
            result.is_err(),
            "initialized table with reassignment must be rejected: {source}"
        );
    }

    #[test]
    fn finds_a_runner_installed_through_a_realm_factory() {
        let source = r#"
            var pk;
            O._helper = (function() {
            pk = O._realmRunner = (function(realm, bridge, names) {
                return (function() {
                    var handlers;
                    handlers = [noop, , (m) => {}];
                    function noop(m) {}
                    class M {}
                    function cells(m) { return []; }
                    function run(m, pc, key, cells) { return execute(m, pc, key, cells); }
                    function execute(m, pc, key, cells) {
                        var registers, cellIndex, program;
                        registers = m.i;
                        cellIndex = m.o;
                        program = m.da;
                        write(registers, cellIndex, cells);
                        program = read(registers, program);
                        return dispatch(m, registers, [], program);
                    }
                    function read(registers, index) {}
                    function write(registers, index, value) {}
                    function dispatch(m, registers, stack, program) {
                        while (stack.length !== 0) {
                            var opcode;
                            opcode = 1;
                            (0, handlers[opcode])(m);
                        }
                    }
                    function start(p, g, r, b, extra) {
                        var m;
                        m = new M(p, g, r, b);
                        m.extra = extra;
                        try {
                            let result = b[29](m.S, () => run(m, 0, 218, cells(m)));
                            return result;
                        } finally {}
                    }
                    return function(r, b) {
                        return function(p, g) {
                            return start(p, g, r, b, null);
                        };
                    };
                })()(realm, bridge);
            })(realm, bridge, names);
            return {};
            })();
        "#;
        let parsed = ParsedScript::parse("t", source).expect("test script must parse");
        let script = parsed.script();
        let found = find(script).expect("expected the factory-installed VM");
        assert_eq!(found.entry, Position::new(0, 218));
        assert_eq!(found.run.id.as_ref().unwrap().name, "execute");
        assert_eq!(found.arguments.len(), 3);
        assert!(
            matches!(found.arguments[2].1, Expression::Identifier(name) if name.name == "names")
        );
        let declarations = functions(&found.body.statements);
        let run = run_function(script, &declarations, found.run)
            .expect("expected the array-dispatch run layout");
        assert_eq!(run.dispatch.function.id.as_ref().unwrap().name, "dispatch");
        let handler_map = handlers(script, &declarations, &run.dispatch)
            .expect("expected handlers from the array");
        assert_eq!(handler_map.len(), 2);
        assert!(
            matches!(handler_map[&0].function, HandlerFunction::Function(function)
            if function.id.as_ref().unwrap().name == "noop")
        );
        assert!(!handler_map.contains_key(&1));
        assert!(matches!(
            handler_map[&2].function,
            HandlerFunction::Arrow(_)
        ));
        assert_eq!(runner_name(script).as_deref(), Some("_realmRunner"));
    }

    #[test]
    fn a_bare_return_is_not_a_realm_factory() {
        let parsed = ParsedScript::parse(
            "t",
            "function outer() { function start(p, g, r, b, extra) {} return function(r, b) { return; }; }",
        )
        .expect("test script must parse");
        let script = parsed.script();
        let Statement::FunctionDeclaration(outer) = &script.program.body[0] else {
            panic!("expected the outer function");
        };
        let body = outer
            .body
            .as_deref()
            .expect("the outer function has a body");
        let Statement::FunctionDeclaration(start) = &body.statements[0] else {
            panic!("expected the starter");
        };
        assert_eq!(realm_factory(script, body, start), Some(false));
    }

    #[test]
    fn runner_rejects_disjoint_realm_definition_candidates() {
        let candidate = |name| {
            format!(
                "function {name}() {{ \
                    class M {{}} \
                    function run(m, pc, key, cells) {{}} \
                    function start(p, g, r, b, extra) {{ \
                        var m; m = new M(p, g, r, b); \
                        run(m, 0, 218, []); \
                    }} \
                    return function(p, g) {{ return start(p, g, r, b, null); }}; \
                }}"
            )
        };
        let source = format!(
            "O.runner = [{}, {}];",
            candidate("first"),
            candidate("second")
        );
        let parsed = ParsedScript::parse("t", &source).expect("test script must parse");
        let script = parsed.script();
        let [Statement::ExpressionStatement(statement)] = &script.program.body[..] else {
            panic!("expected one assignment statement");
        };
        let Expression::AssignmentExpression(assignment) = &statement.expression else {
            panic!("expected the runner assignment");
        };

        assert!(
            Runner::installed_by(script, assignment).is_none(),
            "disjoint realm definitions must not select an arbitrary candidate: {source}"
        );
    }

    #[test]
    fn forwarded_starter_realm_factory_direct() {
        // Direct test of realm_factory with the forwarded-starter pattern.
        // The wrapper `function(p, g)` forwards p/g as arguments[1]/[2].
        // arguments[0] is the starter identifier.
        let source = r#"
            function outer() {
                function start(p, g, r, b, extra) {}
                var f7 = [start];
                return function(r, b) {
                    return function(p, g) {
                        return (0, f7[0])(start, p, g, r, b, null);
                    };
                };
            }
        "#;
        let parsed = ParsedScript::parse("t", source).expect("test script must parse");
        let script = parsed.script();
        let Statement::FunctionDeclaration(outer) = &script.program.body[0] else {
            panic!("expected the outer function");
        };
        let body = outer
            .body
            .as_deref()
            .expect("the outer function has a body");
        let Statement::FunctionDeclaration(start) = &body.statements[0] else {
            panic!("expected the starter");
        };
        assert_eq!(realm_factory(script, body, start), Some(true));
    }

    #[test]
    fn forwarded_starter_realm_factory() {
        // The wrapper returns `(..., f7[0])(start, fs, fG, fP, f5, fQ)` where start is the
        // starter identifier and fs/fG forward the wrapper's two formal parameters.
        let source = r#"
            var pk;
            O._helper = (function() {
            pk = O._realmRunner = (function(realm, bridge, names) {
                return (function() {
                    var handlers;
                    handlers = [noop, , (m) => {}];
                    function noop(m) {}
                    class M {}
                    function cells(m) { return []; }
                    function run(m, pc, key, cells) { return execute(m, pc, key, cells); }
                    function execute(m, pc, key, cells) {
                        var registers, cellIndex, program;
                        registers = m.i;
                        cellIndex = m.o;
                        program = m.da;
                        write(registers, cellIndex, cells);
                        program = read(registers, program);
                        return dispatch(m, registers, [], program);
                    }
                    function read(registers, index) {}
                    function write(registers, index, value) {}
                    function dispatch(m, registers, stack, program) {
                        while (stack.length !== 0) {
                            var opcode;
                            opcode = 1;
                            (0, handlers[opcode])(m);
                        }
                    }
                    function start(p, g, r, b, extra) {
                        var m;
                        m = new M(p, g, r, b);
                        m.extra = extra;
                        try {
                            let result = b[29](m.S, () => run(m, 0, 218, cells(m)));
                            return result;
                        } finally {}
                    }
                    var f7 = [start];
                    return function(r, b) {
                        return function(p, g) {
                            return (0, f7[0])(start, p, g, r, b, null);
                        };
                    };
                })()(realm, bridge);
            })(realm, bridge, names);
            return {};
            })();
        "#;
        let parsed = ParsedScript::parse("t", source).expect("test script must parse");
        let script = parsed.script();
        let found = find(script).expect("expected the forwarded-starter factory VM");
        assert_eq!(found.entry, Position::new(0, 218));
        assert_eq!(found.run.id.as_ref().unwrap().name, "execute");
        assert_eq!(runner_name(script).as_deref(), Some("_realmRunner"));
    }

    #[test]
    fn forwarded_starter_rejects_wrong_forwarding() {
        // The six-argument helper receives the starter, but p/g are swapped.
        let source = r#"
            function outer() {
                function start(p, g, r, b, extra) {}
                var f7 = [start];
                return function(r, b) {
                    return function(p, g) {
                        return (0, f7[0])(start, g, p, r, b, null);
                    };
                };
            }
        "#;
        let parsed = ParsedScript::parse("t", source).expect("test script must parse");
        let script = parsed.script();
        let Statement::FunctionDeclaration(outer) = &script.program.body[0] else {
            panic!("expected the outer function");
        };
        let body = outer
            .body
            .as_deref()
            .expect("the outer function has a body");
        let Statement::FunctionDeclaration(start) = &body.statements[0] else {
            panic!("expected the starter");
        };
        assert_eq!(realm_factory(script, body, start), Some(false));
    }

    #[test]
    fn forwarded_starter_rejects_non_starter_first_arg() {
        // Neither a non-Identifier nor an identifier for another function names the starter.
        let template = r#"
            function outer() {
                function start(p, g, r, b, extra) {}
                function other(p, g, r, b, extra) {}
                var f7 = [start];
                return function(r, b) {
                    return function(p, g) {
                        return (0, f7[0])(__FIRST_ARG__, p, g, r, b, null);
                    };
                };
            }
        "#;
        for first_arg in ["42", "other"] {
            let source = template.replace("__FIRST_ARG__", first_arg);
            let parsed = ParsedScript::parse("t", &source).expect("test script must parse");
            let script = parsed.script();
            let Statement::FunctionDeclaration(outer) = &script.program.body[0] else {
                panic!("expected the outer function");
            };
            let body = outer
                .body
                .as_deref()
                .expect("the outer function has a body");
            let Statement::FunctionDeclaration(start) = &body.statements[0] else {
                panic!("expected the starter");
            };
            assert_eq!(
                realm_factory(script, body, start),
                Some(false),
                "first argument must name the starter: {first_arg}"
            );
        }
    }

    #[test]
    fn definition_from_script_on_forwarded_starter_member_machine_constant_fold_fixture() {
        // End-to-end: Definition::from_script on a forwarded-starter realm factory.
        // The real starter stores its machine in a member and folds the entry pc/key with XOR.
        // The fixture uses no elisions so Dispatch::from_loop's resolve_table_array accepts it.
        let source = r#"
            var pk;
            O._helper = (function() {
            pk = O._realmRunner = (function(realm, bridge, names) {
                return (function() {
                    var entryMask = 0x10, entryKey = 0xD8 ^ 0x02;
                    var handlers;
                    handlers = [noop, (m) => {}];
                    function noop(m) {}
                    class M {}
                    function cells(m) { return []; }
                    function run(m, pc, key, cells) { return execute(m, pc, key, cells); }
                    function execute(m, pc, key, cells) {
                        var registers, cellIndex, program;
                        registers = m.i;
                        cellIndex = m.o;
                        program = m.da;
                        write(registers, cellIndex, cells);
                        program = read(registers, program);
                        return dispatch(m, registers, [], program);
                    }
                    function read(registers, index) {}
                    function write(registers, index, value) {}
                    function dispatch(m, registers, stack, program) {
                        while (stack.length !== 0) {
                            var opcode;
                            opcode = 1;
                            (0, handlers[opcode])(m);
                        }
                    }
                    function start(p, g, r, b, extra) {
                        var f6 = [];
                        f6[0] = new M(p, g, r, b);
                        f6[0].extra = extra;
                        try {
                            let result = b[29](f6[0].S, () => run(
                                f6[0], 0x10 ^ entryMask, entryKey, cells(f6[0])));
                            return result;
                        } finally {}
                    }
                    var f7 = [start];
                    return function(r, b) {
                        return function(p, g) {
                            return (0, f7[0])(start, p, g, r, b, null);
                        };
                    };
                })()(realm, bridge);
            })(realm, bridge, names);
            return {};
            })();
        "#;
        let parsed = ParsedScript::parse("t", source).expect("test script must parse");
        let definition = crate::vm::Definition::from_script(parsed.script())
            .expect("forwarded-starter fixture must produce a definition");
        assert_eq!(definition.entry, Position::new(0, 218));
        assert_eq!(
            definition.run.dispatch.function.id.as_ref().unwrap().name,
            "dispatch"
        );
    }

    fn realm_start_entry(source: &str) -> Option<(f64, f64)> {
        let parsed = ParsedScript::parse("t", source).expect("test script must parse");
        let script = parsed.script();
        let Statement::FunctionDeclaration(outer) = &script.program.body[0] else {
            panic!("expected the outer function");
        };
        let body = outer
            .body
            .as_deref()
            .expect("the outer function has a body");
        let declarations = functions(&body.statements);
        let class = body
            .statements
            .iter()
            .find_map(|statement| match statement {
                Statement::ClassDeclaration(class) => Some(class.id.as_ref()?.symbol_id()),
                _ => None,
            })
            .expect("the fixture declares its machine class");
        let start = declarations
            .values()
            .find(|function| function.id.as_ref().is_some_and(|id| id.name == "start"))
            .copied()
            .expect("the fixture declares its starter");
        realm_start(script, &declarations, class, start).map(|(_, pc, key)| (pc, key))
    }

    fn realm_start_found(source: &str) -> bool {
        realm_start_entry(source).is_some()
    }

    #[test]
    fn realm_start_folds_plain_function_length_constants() {
        for initializer in [
            "(a=>a).length+909940092",
            "(function(a){return a;}).length+909940092",
        ] {
            let source = format!(
                "function outer() {{\
                    var mask = {initializer};\
                    class M {{}}\
                    function run(m, pc, key, cells) {{}}\
                    function start(p, g, r, b, extra) {{\
                        var f6 = [];\
                        f6[0] = new M(p, g, r, b);\
                        run(f6[0], 0x6be75a84 ^ mask, 0, []);\
                    }}\
                }}"
            );
            assert_eq!(
                realm_start_entry(&source),
                Some((0x5ddbcff9 as f64, 0.0)),
                "one plain formal parameter must contribute function.length = 1: {initializer}"
            );
        }
    }

    #[test]
    fn realm_start_rejects_default_and_rest_function_length_constants() {
        for initializer in [
            "((a=1)=>a).length+909940092",
            "((...args)=>args).length+909940092",
            "(function(a=1){return a;}).length+909940092",
            "(function(...args){return args;}).length+909940092",
        ] {
            let source = format!(
                "function outer() {{\
                    var mask = {initializer};\
                    class M {{}}\
                    function run(m, pc, key, cells) {{}}\
                    function start(p, g, r, b, extra) {{\
                        var f6 = [];\
                        f6[0] = new M(p, g, r, b);\
                        run(f6[0], 0x6be75a84 ^ mask, 0, []);\
                    }}\
                }}"
            );
            assert_eq!(
                realm_start_entry(&source),
                None,
                "default/rest parameters must not use the plain-parameter shortcut: {initializer}"
            );
        }
    }

    #[test]
    fn realm_start_maps_pc_first_selector_to_its_switch_case_ordinal() {
        for (selector, expected_pc) in [(0x6be75a84, 0.0), (0x7c5cb2f9, 1.0)] {
            let source = format!(
                "function outer() {{\
                    var mask = 909940093;\
                    class M {{}}\
                    function gbb(hbb, oab, pab, qab, rab) {{\
                        switch (hbb ^ mask) {{\
                            case 0x6be75a84: break;\
                            case 0x7c5cb2f9: break;\
                        }}\
                    }}\
                    function start(p, g, r, b, extra) {{\
                        var f6 = [];\
                        f6[0] = new M(p, g, r, b);\
                        gbb({selector} ^ mask, f6[0], 0, [], null);\
                    }}\
                }}"
            );
            assert_eq!(
                realm_start_entry(&source),
                Some((expected_pc, 0.0)),
                "the selector must choose a case ordinal, not a byte-offset-sized raw value"
            );
        }
    }

    #[test]
    fn realm_start_rejects_a_selector_without_a_matching_case() {
        let source = r#"
            function outer() {
                var mask = 909940093;
                class M {}
                function gbb(hbb, oab, pab, qab, rab) {
                    switch (hbb ^ mask) {
                        case 0x6be75a84: break;
                        case 0x7c5cb2f9: break;
                    }
                }
                function start(p, g, r, b, extra) {
                    var f6 = [];
                    f6[0] = new M(p, g, r, b);
                    gbb(0x12345678 ^ mask, f6[0], 0, [], null);
                }
            }
        "#;
        assert_eq!(realm_start_entry(source), None);
    }

    fn reject_legacy_entry(pc: &str, key: &str, prefix: &str) {
        let source = format!(
            "function outer() {{\
                class M {{}}\
                function run(m, pc, key, cells) {{}}\
                function start(p, g, r, b, extra) {{\
                    {prefix}\
                    var f6 = [];\
                    f6[0] = new M(p, g, r, b);\
                    run(f6[0], {pc}, {key}, []);\
                }}\
            }}"
        );
        assert!(
            !realm_start_found(&source),
            "invalid entry must be rejected: pc={pc}, key={key}, prefix={prefix}"
        );
    }

    #[test]
    fn realm_start_rejects_nonconstant_entry_expressions() {
        for (pc, key) in [("p", "218"), ("0", "g"), ("p ^ 1", "218")] {
            reject_legacy_entry(pc, key, "");
        }
    }

    #[test]
    fn realm_start_rejects_reassigned_constant() {
        reject_legacy_entry("0x10 ^ mask", "218", "var mask = 0x10; mask = 1;");
    }

    #[test]
    fn realm_start_rejects_duplicate_constant_declaration() {
        reject_legacy_entry("0x10 ^ mask", "218", "var mask = 0x10; var mask = 0x10;");
    }

    #[test]
    fn realm_start_rejects_updated_constant() {
        reject_legacy_entry("0x10 ^ mask", "218", "var mask = 0x10; mask++;");
    }

    #[test]
    fn realm_start_rejects_deleted_constant() {
        reject_legacy_entry("0x10 ^ mask", "218", "var mask = 0x10; delete mask;");
    }

    #[test]
    fn definition_from_script_supports_pc_first_five_parameter_realm_run() {
        let source = r#"
            var pk;
            O._helper = (function() {
            pk = O._realmRunner = (function(realm, bridge, names) {
                return (function() {
                    var handlers;
                    handlers = [noop, (m) => {}];
                    function noop(m) {}
                    class M {
                        constructor() {
                            this.i = [];
                            this.o = 3;
                            this.da = 2;
                            this.pc = 0;
                            this.key = 1;
                            this.special = 4;
                            var registers = this.i;
                            registers.G = this.pc;
                            registers.I = this.key;
                            registers.N = this.special;
                        }
                    }
                    function cells(m) { return []; }
                    function gbb(hbb, oab, pab, qab, rab) {
                        var registers, cellIndex, program, writeCells, loadProgram, decoyAlias;
                        registers = oab.i;
                        cellIndex = oab.o;
                        program = oab.da;
                        write(registers, cellIndex, rab);
                        program = read(registers, program);
                        return dispatch(oab, registers, [], program);
                    }
                    function read(registers, index) {}
                    function write(registers, index, value) {}
                    function dispatch(m, registers, stack, program) {
                        while (stack.length !== 0) {
                            var opcode;
                            opcode = 0;
                            switch (opcode) {
                                case 0: noop(m); break;
                            }
                        }
                    }
                    function start(p, g, r, b, extra) {
                        var f6 = [];
                        f6[0] = new M(p, g, r, b);
                        f6[0].extra = extra;
                        try {
                            let result = b[29](f6[0].S, () => gbb(
                                0x10 ^ 0x10, f6[0], 0xD8 ^ 0x02, null, cells(f6[0])));
                            return result;
                        } finally {}
                    }
                    return function(r, b) {
                        return function(p, g) {
                            return start(p, g, r, b, null);
                        };
                    };
                })()(realm, bridge);
            })(realm, bridge, names);
            return {};
            })();
        "#;
        let parsed = ParsedScript::parse("t", source).expect("test script must parse");
        let definition = crate::vm::Definition::from_script(parsed.script())
            .expect("pc-first five-parameter realm run must produce a definition");
        assert_eq!(definition.entry, Position::new(0, 218));
        assert_eq!(definition.run.cells, "o");
        assert_eq!(
            definition.run.dispatch.arguments,
            [
                Argument::Machine,
                Argument::Registers,
                Argument::Other,
                Argument::Program
            ]
        );
        let machine = crate::vm::Machine::try_new(&definition)
            .expect("the five-parameter machine mapping must initialize the VM");
        assert_eq!(machine.session.layout.cells, 3);
    }

    #[test]
    fn real_realm_selector_shape_produces_the_first_native_instruction() {
        let source = r#"
            var pk;
            O._helper = (function() {
            pk = O._realmRunner = (function(realm, bridge, names) {
                return (function() {
                    var _0x38df2b = (a=>a).length + 909940092;
                    function noop(m) {
                        if (m.i.i === 1 && m.i.l === 62) { m.i.i = 6; m.i.l = 210; }
                    }
                    class M {
                        constructor() {
                            this.i = [];
                            this.o = 3;
                            this.da = 2;
                            this.j = 2;
                            this.pc = 0;
                            this.key = 1;
                            this.special = this.pc ^ 4;
                            var registers = this.i;
                            registers.G = this.pc;
                            registers.I = this.key;
                            registers.N = this.special;
                        }
                    }
                    function cells(m) { return []; }
                    var e;
                    e = function(sv, sA, so, G0) {
                        var sS;
                        switch (sS = [sv, G0], 495 ^ sS[0]) {
                            case 51809: return sA(so, sS[55711^(50191^(5476^~-2294))]);
                            case 595600: return sA(so, sS[54058^(28902^(~-47207^7083))]);
                            case 899369: return sA(so, sS[1]);
                        }
                    };
                    function gbb(hbb, oab, pab, qab, rab) {
                        var registers, cellIndex, program, initialize, writeKey, writeCells, loadProgram;
                        var decoyAlias, setup, ignored, cbb, Nab, Qab;
                        switch (hbb ^ _0x38df2b) {
                            case 0x6be75a84:
                                return gbb(0x7c5cb2f9 ^ _0x38df2b, oab, pab, qab, rab);
                            case 0x7c5cb2f9:
                                for (initialize = () => {
                                         setup = (registers = oab.i, cellIndex = oab.o,
                                                  Nab = oab.j,
                                                  Qab = Nab ^ (909940133 ^ _0x38df2b),
                                                  program = oab.da, ignored = decoy());
                                     },
                                     writeKey = () => write(registers, qab),
                                     writeCells = () => write(registers, cellIndex, rab),
                                     loadProgram = function() { program = e(899270, read, registers, Qab); },
                                     decoyAlias = () => {
                                         program = read(registers, oab.pc);
                                         write(registers, cellIndex, rab);
                                     },
                                     cbb = 5; cbb !== -1;)
                                    switch (cbb) {
                                        case 0: cbb = (program = loadProgram(), 2); break;
                                        case 1: cbb = -1; break;
                                        case 2: cbb = 1; break;
                                        case 3: try { cbb = ((0, writeKey)(), 4); } finally { cbb = 4; } break;
                                        case 4: cbb = ((0, writeCells)(), 0); break;
                                        case 5: cbb = ((0, initialize)(), 7); break;
                                        case 6: cbb = 3; break;
                                        case 7: cbb = 6; break;
                                    }
                                return dispatch(oab, registers, [], program);
                                function decoy() { program = read(registers, oab.pc); }
                                var decoyArrow = () => { program = read(registers, oab.pc); };
                        }
                    }
                    function read(registers, index) {}
                    function write(registers, index, value) {}
                    function dispatch(m, registers, stack, program) {
                        while (stack.length !== 0) {
                            var opcode;
                            registers.i = 1;
                            registers.l = 62;
                            opcode = program[0];
                            switch (opcode) {
                                case 43: noop(m); break;
                            }
                        }
                    }
                    function pV(f5, f9, fP, fu, fQ) {
                        var f6 = [];
                        f6[0] = new M(f5, f9, fP, fu);
                        gbb(0x6be75a84 ^ _0x38df2b, f6[0], 0, null, cells(f6[0]));
                    }
                    var f7 = [pV];
                    return function(fs, fG) {
                        return (0, f7[0])(pV, fs, fG, fP, f5, fQ);
                    };
                })()(realm, bridge);
            })(realm, bridge, names);
            return {};
            })();
        "#;
        let parsed = ParsedScript::parse("t", source).expect("test script must parse");
        let definition = crate::vm::Definition::from_script(parsed.script())
            .expect("the real selector/forwarding shape must produce a definition");
        assert_eq!(definition.entry, Position::new(0, 0));

        let machine = crate::vm::Machine::try_new(&definition)
            .expect("the real selector/forwarding shape must construct its machine");
        assert_eq!(machine.entry(), Position::new(0, 0));
        assert_eq!(machine.session.layout.program, 216);
        let instruction = machine
            .instruction(&[43], definition.entry.pc, definition.entry.key)
            .expect("case ordinal zero must decode byte zero rather than the raw selector");
        assert_eq!(
            (instruction.pc, instruction.key, instruction.opcode),
            (0, 0, 43)
        );
        assert_eq!(instruction.paths.len(), 1);
        assert_eq!(
            instruction.paths[0].exit,
            crate::vm::output::Exit::Next { pc: 6, key: 210 }
        );

        let rejected = source.replace(
            "case 899369: return sA(so, sS[1]);",
            "case 899369: return sA(so, so);",
        );
        let parsed = ParsedScript::parse("t", &rejected).expect("decoy script must parse");
        assert!(
            crate::vm::Definition::from_script(parsed.script()).is_err(),
            "a wrapper with the wrong register/index role must not become a register read"
        );

        for (before, after) in [
            ("Nab = oab.j", "Nab = other.j"),
            (
                "Qab = Nab ^ (909940133 ^ _0x38df2b)",
                "Qab = Nab ^ unknownMask",
            ),
        ] {
            let rejected = source.replace(before, after);
            let parsed = ParsedScript::parse("t", &rejected).expect("decoy script must parse");
            assert!(
                crate::vm::Definition::from_script(parsed.script()).is_err(),
                "unknown register-index input must be rejected: {before} -> {after}"
            );
        }
    }

    fn real_pi_shape_source() -> &'static str {
        r#"
            var pk;
            O._helper = (function() {
            pk = O._realmRunner = (function(realm, bridge, names) {
                return (function() {
                    var _0x38df2b = (a=>a).length + 909940092;
                    var handlers;
                    handlers = [noop];
                    var other = {};
                    other["_0x42f6f1"] = function() { return 999; };
                    var is = {};
                    is["_0x42f6f1"] = function(f5, f6) {
                        return P(595839, f5, f6);
                    };
                    var iO = is;
                    var P = function(so, sS, sA) {
                        switch (495 ^ so) {
                            case 51809: return sS(sA);
                            case 595600: return sS(sA);
                            case 899369: return sS(sA);
                        }
                    };
                    var interrupted = delete 0, H3 = iO["_0x42f6f1"];
                    function noop(m) {}
                    class M {
                        constructor() {
                            this.i = [];
                            this.o = 3;
                            this.j = 120;
                            this.da = this.j ^ 83;
                            this.pc = 0;
                            this.key = 1;
                            var registers = this.i;
                            registers.G = this.pc;
                            registers.I = this.key;
                            registers.N = this.j ^ 216;
                        }
                    }
                    function cells(m) { return []; }
                    var e;
                    e = function(sv, sA, so, G0) {
                        var sS;
                        switch (sS = [sv, G0], 495 ^ sS[0]) {
                            case 51809: return sA(so, sS[55711^(50191^(5476^~-2294))]);
                            case 595600: return sA(so, sS[54058^(28902^(~-47207^7083))]);
                            case 899369: return sA(so, sS[1]);
                        }
                    };
                    function gbb(hbb, oab, pab, qab, rab) {
                        var registers, cellIndex, Pab, third, Nab, Qab, Tab, Vab;
                        registers = oab.i;
                        cellIndex = oab.o;
                        Nab = oab.j;
                        Pab = oab.da;
                        Tab = () => {
                            Qab = Nab ^ (909940133 ^ _0x38df2b),
                            third = e(899270, read, registers, Qab);
                        };
                        Vab = () => { Pab = read(registers, Pab); };
                        write(registers, cellIndex, rab);
                        (0, Tab)();
                        (0, Vab)();
                        return pi(oab, registers, third, Pab);
                    }
                    function Bj(registers) { return registers.v; }
                    function read(registers, index) {}
                    function write(registers, index, value) {}
                    function pi(fP, f6, fQ, f8) {
                        var f5;
                        for (f5 = [void 0, void 0]; fQ["length"] === 0;) {
                            f5[0] = H3(Bj, f6);
                            f5[0] = f8[f5[0]];
                            (0, handlers[f5[0]])(fP);
                        }
                    }
                    function start(p, g, r, b, extra) {
                        var f6 = [];
                        f6[0] = new M(p, g, r, b);
                        f6[0].extra = extra;
                        try {
                            let result = b[29](f6[0].S, () => gbb(
                                0x10 ^ 0x10, f6[0], 0, null, cells(f6[0])));
                            return result;
                        } finally {}
                    }
                    return function(r, b) {
                        return function(p, g) {
                            return start(p, g, r, b, null);
                        };
                    };
                })()(realm, bridge);
            })(realm, bridge, names);
            return {};
            })();
        "#
    }

    #[test]
    fn real_pi_shape_uses_da_program_and_resolves_unavailable_h3() {
        let source = real_pi_shape_source();
        let parsed = ParsedScript::parse("t", source).expect("test script must parse");
        let definition = crate::vm::Definition::from_script(parsed.script())
            .expect("the real pi argument shape must produce a definition");
        assert_eq!(definition.entry, Position::new(0, 0));
        assert_eq!(definition.run.program, RegisterIndex::Field("da".into()));
        assert_ne!(
            definition.run.program,
            RegisterIndex::Xor {
                field: "j".into(),
                xor: 216,
            },
            "the third argument's Qab read must not become the program layout fallback"
        );
        assert_eq!(
            definition.run.dispatch.arguments,
            [
                Argument::Machine,
                Argument::Registers,
                Argument::Other,
                Argument::Program,
            ]
        );

        let machine = crate::vm::Machine::try_new(&definition)
            .expect("the real pi/H3 shape must construct its machine");
        assert_eq!(machine.session.layout.program, 83);
        let instruction = machine
            .instruction(&[0], definition.entry.pc, definition.entry.key)
            .expect("H3 must forward Bj and the fourth argument must supply program bytes");
        assert_eq!(instruction.opcode, 0);
        assert_eq!(instruction.paths.len(), 1);
    }

    #[test]
    fn real_pi_shape_without_da_self_read_rejects_qab_fallback() {
        let rejected = real_pi_shape_source().replace("(0, Vab)();", "");
        let parsed = ParsedScript::parse("t", &rejected).expect("decoy script must parse");
        let error = crate::vm::Definition::from_script(parsed.script())
            .err()
            .expect("without the direct Pab self-read, Qab must not become the program fallback");
        assert!(
            error
                .to_string()
                .contains("dispatch byte-read argument 3 does not receive the selected program"),
            "unexpected rejection: {error:#}"
        );
    }

    #[test]
    fn inner_selector_rejects_an_ambiguous_transition_branch() {
        let source = r#"
            function gbb(hbb, oab, pab, qab, rab) {
                var cbb;
                for (cbb = 0; cbb !== -1;)
                    switch (cbb) {
                        case 0: if (flag) { cbb = -1; } else { cbb = 0; } break;
                    }
            }
        "#;
        let parsed = ParsedScript::parse("t", source).expect("test script must parse");
        let script = parsed.script();
        let Statement::FunctionDeclaration(run) = &script.program.body[0] else {
            panic!("expected the run function");
        };
        let functions = realm_functions(script, run.body.as_deref().unwrap());
        let error = match run_function(script, &functions, run) {
            Err(error) => error,
            Ok(_) => panic!("different selector successors on either branch must be rejected"),
        };
        assert!(
            error.to_string().contains("ambiguous selector transition"),
            "unexpected error: {error:#}"
        );
    }

    fn reject_pc_first_entry(parameters: &str, arguments: &str) {
        let source = format!(
            "function outer() {{\
                class M {{}}\
                function gbb({parameters}) {{}}\
                function start(p, g, r, b, extra) {{\
                    var f6 = [];\
                    f6[0] = new M(p, g, r, b);\
                    gbb({arguments});\
                }}\
            }}"
        );
        assert!(
            !realm_start_found(&source),
            "invalid pc-first run must be rejected: parameters={parameters}, arguments={arguments}"
        );
    }

    #[test]
    fn realm_start_rejects_wrong_pc_first_arity() {
        for (parameters, arguments) in [
            ("hbb, oab, pab, qab", "0, f6[0], 218, [], null"),
            ("hbb, oab, pab, qab, rab", "f6[0], 0, 218, []"),
        ] {
            reject_pc_first_entry(parameters, arguments);
        }
    }

    #[test]
    fn realm_start_rejects_nonconstant_pc_first_key() {
        reject_pc_first_entry("hbb, oab, pab, qab, rab", "0, f6[0], g, [], null");
    }

    #[test]
    fn realm_indexed_handlers_skip_elisions_but_legacy_array_rejects() {
        // Realm dispatch (indexed handlers) skips deferred elisions.
        // Legacy dispatch (array handlers) rejects elisions.
        let realm_source = r#"
            var pk;
            O._helper = (function() {
            pk = O._realmRunner = (function(realm, bridge, names) {
                return (function() {
                    var handlers;
                    handlers = [noop, , (m) => {}];
                    function noop(m) {}
                    class M {}
                    function cells(m) { return []; }
                    function run(m, pc, key, cells) { return execute(m, pc, key, cells); }
                    function execute(m, pc, key, cells) {
                        var registers, cellIndex, program;
                        registers = m.i;
                        cellIndex = m.o;
                        program = m.da;
                        write(registers, cellIndex, cells);
                        program = read(registers, program);
                        return dispatch(m, registers, [], program);
                    }
                    function read(registers, index) {}
                    function write(registers, index, value) {}
                    function dispatch(m, registers, stack, program) {
                        while (stack.length !== 0) {
                            var opcode;
                            opcode = 1;
                            (0, handlers[opcode])(m);
                        }
                    }
                    function start(p, g, r, b, extra) {
                        var m;
                        m = new M(p, g, r, b);
                        m.extra = extra;
                        try {
                            let result = b[29](m.S, () => run(m, 0, 218, cells(m)));
                            return result;
                        } finally {}
                    }
                    return function(r, b) {
                        return function(p, g) {
                            return start(p, g, r, b, null);
                        };
                    };
                })()(realm, bridge);
            })(realm, bridge, names);
            return {};
            })();
        "#;
        let parsed = ParsedScript::parse("t", realm_source).expect("realm script must parse");
        let script = parsed.script();
        let found = find(script).expect("expected the realm factory VM");
        let declarations = functions(&found.body.statements);
        let run =
            run_function(script, &declarations, found.run).expect("expected the realm run layout");
        assert!(run.members.is_realm(), "realm run must have realm members");
        let handler_map = handlers(script, &declarations, &run.dispatch)
            .expect("realm indexed handlers must skip elisions");
        assert_eq!(handler_map.len(), 2);
        assert!(!handler_map.contains_key(&1));

        // Legacy array-dispatch rejects elisions.
        let legacy_source = deferred_array_dispatch_source(
            "[handlerA, , handlerC]",
            "for (;;) { (0, IY[pc])(m); }",
        );
        let result = extract_array_handlers_from(&legacy_source);
        assert!(
            result.is_err(),
            "legacy array dispatch must reject elisions: {legacy_source}"
        );
    }

    #[test]
    fn nested_gbb_in_realm_factory() {
        // Real gbb is nested ~13 levels inside the realm factory, so `functions(&body.statements)`
        // only finds direct declarations and `RealmStart.functions.get(gbb)` returns None.
        let source = r#"
            var pk;
            O._helper = (function() {
            pk = O._realmRunner = (function(realm, bridge, names) {
                return (function() {
                    var handlers;
                    handlers = [noop, (m) => {}];
                    function noop(m) {}
                    class M {
                        constructor() {
                            this.i = [];
                            this.o = 3;
                            this.da = 2;
                            this.pc = 0;
                            this.key = 1;
                            this.special = 4;
                            var registers = this.i;
                            registers.G = this.pc;
                            registers.I = this.key;
                            registers.N = this.special;
                        }
                    }
                    function cells(m) { return []; }
                    function start(p, g, r, b, extra) {
                        var f6 = [];
                        f6[0] = new M(p, g, r, b);
                        f6[0].extra = extra;
                        // gbb is nested inside start, not a direct declaration of the body
                        function gbb(hbb, oab, pab, qab, rab) {
                            var registers, cellIndex, program;
                            registers = oab.i;
                            cellIndex = oab.o;
                            program = oab.da;
                            write(registers, cellIndex, rab);
                            program = read(registers, program);
                            return dispatch(oab, registers, [], program);
                        }
                        function read(registers, index) {}
                        function write(registers, index, value) {}
                        function dispatch(m, registers, stack, program) {
                            while (stack.length !== 0) {
                                var opcode;
                                opcode = 0;
                                switch (opcode) {
                                    case 0: noop(m); break;
                                }
                            }
                        }
                        try {
                            let result = b[29](f6[0].S, () => gbb(
                                0x10 ^ 0x10, f6[0], 0xD8 ^ 0x02, null, cells(f6[0])));
                            return result;
                        } finally {}
                    }
                    return function(r, b) {
                        return function(p, g) {
                            return start(p, g, r, b, null);
                        };
                    };
                })()(realm, bridge);
            })(realm, bridge, names);
            return {};
            })();
        "#;
        let parsed = ParsedScript::parse("t", source).expect("test script must parse");
        let definition = crate::vm::Definition::from_script(parsed.script())
            .expect("nested gbb realm factory must produce a definition");
        assert_eq!(definition.entry, Position::new(0, 218));
        assert_eq!(definition.run.cells, "o");
        assert_eq!(
            definition.run.dispatch.arguments,
            [
                Argument::Machine,
                Argument::Registers,
                Argument::Other,
                Argument::Program
            ]
        );
        let machine = crate::vm::Machine::try_new(&definition)
            .expect("nested gbb machine mapping must initialize the VM");
        assert_eq!(machine.session.layout.cells, 3);
    }

    #[test]
    fn nested_gbb_five_param_pc_first() {
        // Test nested gbb with five-parameter pc-first form
        let source = r#"
            var pk;
            O._helper = (function() {
            pk = O._realmRunner = (function(realm, bridge, names) {
                return (function() {
                    var handlers;
                    handlers = [noop, (m) => {}];
                    function noop(m) {}
                    class M {
                        constructor() {
                            this.i = [];
                            this.o = 3;
                            this.da = 2;
                            this.pc = 0;
                            this.key = 1;
                            this.special = 4;
                            var registers = this.i;
                            registers.G = this.pc;
                            registers.I = this.key;
                            registers.N = this.special;
                        }
                    }
                    function cells(m) { return []; }
                    function start(p, g, r, b, extra) {
                        var f6 = [];
                        f6[0] = new M(p, g, r, b);
                        f6[0].extra = extra;
                        // gbb is nested inside start with five-param pc-first form
                        function gbb(hbb, oab, pab, qab, rab) {
                            var registers, cellIndex, program;
                            registers = oab.i;
                            cellIndex = oab.o;
                            program = oab.da;
                            write(registers, cellIndex, rab);
                            program = read(registers, program);
                            return dispatch(oab, registers, [], program);
                        }
                        function read(registers, index) {}
                        function write(registers, index, value) {}
                        function dispatch(m, registers, stack, program) {
                            while (stack.length !== 0) {
                                var opcode;
                                opcode = 0;
                                switch (opcode) {
                                    case 0: noop(m); break;
                                }
                            }
                        }
                        try {
                            let result = b[29](f6[0].S, () => gbb(
                                0x10 ^ 0x10, f6[0], 0xD8 ^ 0x02, null, cells(f6[0])));
                            return result;
                        } finally {}
                    }
                    return function(r, b) {
                        return function(p, g) {
                            return start(p, g, r, b, null);
                        };
                    };
                })()(realm, bridge);
            })(realm, bridge, names);
            return {};
            })();
        "#;
        let parsed = ParsedScript::parse("t", source).expect("test script must parse");
        let definition = crate::vm::Definition::from_script(parsed.script())
            .expect("nested gbb five-param pc-first must produce a definition");
        assert_eq!(definition.entry, Position::new(0, 218));
        let machine = crate::vm::Machine::try_new(&definition)
            .expect("nested gbb five-param machine must initialize");
        assert_eq!(machine.session.layout.cells, 3);
    }

    #[test]
    fn nested_gbb_member_machine() {
        // Test nested gbb with member machine (f6[0] instead of plain identifier)
        let source = r#"
            var pk;
            O._helper = (function() {
            pk = O._realmRunner = (function(realm, bridge, names) {
                return (function() {
                    var handlers;
                    handlers = [noop, (m) => {}];
                    function noop(m) {}
                    class M {
                        constructor() {
                            this.i = [];
                            this.o = 3;
                            this.da = 2;
                            this.pc = 0;
                            this.key = 1;
                            this.special = 4;
                            var registers = this.i;
                            registers.G = this.pc;
                            registers.I = this.key;
                            registers.N = this.special;
                        }
                    }
                    function cells(m) { return []; }
                    function start(p, g, r, b, extra) {
                        var f6 = [];
                        f6[0] = new M(p, g, r, b);
                        f6[0].extra = extra;
                        // gbb is nested inside start, called with member machine f6[0]
                        function gbb(hbb, oab, pab, qab, rab) {
                            var registers, cellIndex, program;
                            registers = oab.i;
                            cellIndex = oab.o;
                            program = oab.da;
                            write(registers, cellIndex, rab);
                            program = read(registers, program);
                            return dispatch(oab, registers, [], program);
                        }
                        function read(registers, index) {}
                        function write(registers, index, value) {}
                        function dispatch(m, registers, stack, program) {
                            while (stack.length !== 0) {
                                var opcode;
                                opcode = 0;
                                switch (opcode) {
                                    case 0: noop(m); break;
                                }
                            }
                        }
                        try {
                            let result = b[29](f6[0].S, () => gbb(
                                0, f6[0], 218, null, cells(f6[0])));
                            return result;
                        } finally {}
                    }
                    return function(r, b) {
                        return function(p, g) {
                            return start(p, g, r, b, null);
                        };
                    };
                })()(realm, bridge);
            })(realm, bridge, names);
            return {};
            })();
        "#;
        let parsed = ParsedScript::parse("t", source).expect("test script must parse");
        let definition = crate::vm::Definition::from_script(parsed.script())
            .expect("nested gbb member machine must produce a definition");
        assert_eq!(definition.entry, Position::new(0, 218));
        let machine = crate::vm::Machine::try_new(&definition)
            .expect("nested gbb member machine must initialize");
        assert_eq!(machine.session.layout.cells, 3);
    }

    #[test]
    fn nested_gbb_xor_entry() {
        // Test nested gbb with XOR entry expressions
        let source = r#"
            var pk;
            O._helper = (function() {
            pk = O._realmRunner = (function(realm, bridge, names) {
                return (function() {
                    var handlers;
                    handlers = [noop, (m) => {}];
                    function noop(m) {}
                    class M {
                        constructor() {
                            this.i = [];
                            this.o = 3;
                            this.da = 2;
                            this.pc = 0;
                            this.key = 1;
                            this.special = 4;
                            var registers = this.i;
                            registers.G = this.pc;
                            registers.I = this.key;
                            registers.N = this.special;
                        }
                    }
                    function cells(m) { return []; }
                    function start(p, g, r, b, extra) {
                        var f6 = [];
                        f6[0] = new M(p, g, r, b);
                        f6[0].extra = extra;
                        // gbb is nested inside start, called with XOR entry
                        function gbb(hbb, oab, pab, qab, rab) {
                            var registers, cellIndex, program;
                            registers = oab.i;
                            cellIndex = oab.o;
                            program = oab.da;
                            write(registers, cellIndex, rab);
                            program = read(registers, program);
                            return dispatch(oab, registers, [], program);
                        }
                        function read(registers, index) {}
                        function write(registers, index, value) {}
                        function dispatch(m, registers, stack, program) {
                            while (stack.length !== 0) {
                                var opcode;
                                opcode = 0;
                                switch (opcode) {
                                    case 0: noop(m); break;
                                }
                            }
                        }
                        try {
                            let result = b[29](f6[0].S, () => gbb(
                                0x10 ^ 0x10, f6[0], 0xD8 ^ 0x02, null, cells(f6[0])));
                            return result;
                        } finally {}
                    }
                    return function(r, b) {
                        return function(p, g) {
                            return start(p, g, r, b, null);
                        };
                    };
                })()(realm, bridge);
            })(realm, bridge, names);
            return {};
            })();
        "#;
        let parsed = ParsedScript::parse("t", source).expect("test script must parse");
        let definition = crate::vm::Definition::from_script(parsed.script())
            .expect("nested gbb XOR entry must produce a definition");
        assert_eq!(definition.entry, Position::new(0, 218));
        let machine = crate::vm::Machine::try_new(&definition)
            .expect("nested gbb XOR entry machine must initialize");
        assert_eq!(machine.session.layout.cells, 3);
    }

    #[test]
    fn realm_definition_nested_class_and_starter_in_switch_block() {
        // Regression: class and starter are nested inside switch/block statements,
        // so `body.statements` only sees direct declarations and misses them.
        // realm_definition must find ClassDeclaration nodes recursively within
        // body.span using script.nodes, and use realm_functions for start candidates.
        let source = r#"
            var pk;
            O._helper = (function() {
            pk = O._realmRunner = (function(realm, bridge, names) {
                return (function() {
                    var handlers;
                    handlers = [noop, (m) => {}];
                    function noop(m) {}
                    // Class and starter are nested inside a block statement
                    {
                        class M {
                            constructor() {
                                this.i = [];
                                this.o = 3;
                                this.da = 2;
                                this.pc = 0;
                                this.key = 1;
                                this.special = 4;
                                var registers = this.i;
                                registers.G = this.pc;
                                registers.I = this.key;
                                registers.N = this.special;
                            }
                        }
                        function cells(m) { return []; }
                        function start(p, g, r, b, extra) {
                            var f6 = [];
                            f6[0] = new M(p, g, r, b);
                            f6[0].extra = extra;
                            // gbb is nested inside start
                            function gbb(hbb, oab, pab, qab, rab) {
                                var registers, cellIndex, program;
                                registers = oab.i;
                                cellIndex = oab.o;
                                program = oab.da;
                                write(registers, cellIndex, rab);
                                program = read(registers, program);
                                return dispatch(oab, registers, [], program);
                            }
                            function read(registers, index) {}
                            function write(registers, index, value) {}
                            function dispatch(m, registers, stack, program) {
                                while (stack.length !== 0) {
                                    var opcode;
                                    opcode = 0;
                                    switch (opcode) {
                                        case 0: noop(m); break;
                                    }
                                }
                            }
                            try {
                                let result = b[29](f6[0].S, () => gbb(
                                    0x10 ^ 0x10, f6[0], 0xD8 ^ 0x02, null, cells(f6[0])));
                                return result;
                            } finally {}
                        }
                    }
                    var f7 = [start];
                    return function(r, b) {
                        return function(p, g) {
                            return (0, f7[0])(start, p, g, r, b, null);
                        };
                    };
                })()(realm, bridge);
            })(realm, bridge, names);
            return {};
            })();
        "#;
        let parsed = ParsedScript::parse("t", source).expect("test script must parse");
        let definition = crate::vm::Definition::from_script(parsed.script())
            .expect("nested class+starter in block must produce a definition");
        assert_eq!(definition.entry, Position::new(0, 218));
        let machine = crate::vm::Machine::try_new(&definition)
            .expect("nested class+starter machine must initialize");
        assert_eq!(machine.session.layout.cells, 3);
    }

    #[test]
    fn realm_definition_nested_class_and_starter_in_switch() {
        // Regression: class and starter are nested inside a switch statement body.
        let source = r#"
            var pk;
            O._helper = (function() {
            pk = O._realmRunner = (function(realm, bridge, names) {
                return (function() {
                    var handlers;
                    handlers = [noop, (m) => {}];
                    function noop(m) {}
                    switch (0) {
                        case 0: {
                            class M {
                                constructor() {
                                    this.i = [];
                                    this.o = 3;
                                    this.da = 2;
                                    this.pc = 0;
                                    this.key = 1;
                                    this.special = 4;
                                    var registers = this.i;
                                    registers.G = this.pc;
                                    registers.I = this.key;
                                    registers.N = this.special;
                                }
                            }
                            function cells(m) { return []; }
                            function start(p, g, r, b, extra) {
                                var f6 = [];
                                f6[0] = new M(p, g, r, b);
                                f6[0].extra = extra;
                                function gbb(hbb, oab, pab, qab, rab) {
                                    var registers, cellIndex, program;
                                    registers = oab.i;
                                    cellIndex = oab.o;
                                    program = oab.da;
                                    write(registers, cellIndex, rab);
                                    program = read(registers, program);
                                    return dispatch(oab, registers, [], program);
                                }
                                function read(registers, index) {}
                                function write(registers, index, value) {}
                                function dispatch(m, registers, stack, program) {
                                    while (stack.length !== 0) {
                                        var opcode;
                                        opcode = 0;
                                        switch (opcode) {
                                            case 0: noop(m); break;
                                        }
                                    }
                                }
                                try {
                                    let result = b[29](f6[0].S, () => gbb(
                                        0, f6[0], 218, null, cells(f6[0])));
                                    return result;
                                } finally {}
                            }
                            break;
                        }
                    }
                    var f7 = [start];
                    return function(r, b) {
                        return function(p, g) {
                            return (0, f7[0])(start, p, g, r, b, null);
                        };
                    };
                })()(realm, bridge);
            })(realm, bridge, names);
            return {};
            })();
        "#;
        let parsed = ParsedScript::parse("t", source).expect("test script must parse");
        let definition = crate::vm::Definition::from_script(parsed.script())
            .expect("nested class+starter in switch must produce a definition");
        assert_eq!(definition.entry, Position::new(0, 218));
        let machine = crate::vm::Machine::try_new(&definition)
            .expect("nested class+starter in switch machine must initialize");
        assert_eq!(machine.session.layout.cells, 3);
    }

}
