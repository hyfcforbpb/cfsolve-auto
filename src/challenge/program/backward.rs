//! Demand-driven backward data-flow recovery for payload templates.
//!
//! Only values reached from a `send` anchor are traced. Definitions, calls and writes retain
//! their function scope and execution order; no global object-equivalence map is constructed.

use std::collections::{HashMap, HashSet};

use anyhow::Result;
use indexmap::IndexMap;
use oxc::ast::AstKind;
use oxc::ast::ast::{
    Argument, ArrowFunctionExpression, AssignmentExpression, AssignmentTarget, BindingPattern,
    CallExpression, Expression, FormalParameters, Function, FunctionBody, FunctionType, MemberExpression,
    Statement, VariableDeclarator, WhileStatement,
};
use oxc::ast_visit::{Visit, walk};
use oxc::semantic::{ScopeFlags, ScopeId};
use oxc::span::Span;

use super::flow_order::{self, LinearDispatcher};
use crate::challenge::{expression, source};
use crate::challenge::payload::Field;
use crate::js::ast::{self, Binding, Script};
use crate::js::{JsValue, Options};

/// Fixed integer counters describing backward-flow outcomes. No source names are exposed.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub(super) struct FlowDiagnostics {
    pub send_anchors: usize,
    pub complete: usize,
    pub ambiguous: usize,
    pub unsupported: usize,
    pub ordered_dispatchers: usize,
    pub unsupported_dispatchers: usize,
    pub writes: usize,
    pub creations: usize,
    pub traces: usize,
    pub origins: usize,
    pub max_fields: usize,
    pub challenge_misses: usize,
    pub raw_configured: usize,
    pub filtered_unconfigured: usize,
    pub complete_anchors: usize,
    pub unique_signatures: usize,
    pub filtered_retry_origins: usize,
}

impl FlowDiagnostics {
    /// Stable, source-free counters for maintenance diagnostics.
    #[must_use]
    pub(super) fn shape_summary(self) -> String {
        format!(
            "flow_shapes=send_anchors:{},complete:{},ambiguous:{},unsupported:{},ordered_dispatchers:{},unsupported_dispatchers:{},writes:{},creations:{},traces:{},origins:{},max_fields:{},challenge_misses:{},raw_configured:{},filtered_unconfigured:{},complete_anchors:{},unique_signatures:{},filtered_retry_origins:{}",
            self.send_anchors,
            self.complete,
            self.ambiguous,
            self.unsupported,
            self.ordered_dispatchers,
            self.unsupported_dispatchers,
            self.writes,
            self.creations,
            self.traces,
            self.origins,
            self.max_fields,
            self.challenge_misses,
            self.raw_configured,
            self.filtered_unconfigured,
            self.complete_anchors,
            self.unique_signatures,
            self.filtered_retry_origins,
        )
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
struct Scope {
    id: ScopeId,
    function: Span,
}

#[derive(Clone, Copy)]
struct Definition<'a> {
    target: Binding<'a>,
    value: &'a Expression<'a>,
    scope: Scope,
    order: usize,
}

#[derive(Clone, Copy)]
struct CallSite<'a> {
    call: &'a CallExpression<'a>,
    scope: Scope,
    order: usize,
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
struct Creation<'a> {
    factory: FactoryId<'a>,
    scope: Scope,
    order: usize,
}

#[derive(Clone)]
struct Write<'a> {
    target: Binding<'a>,
    factory: FactoryId<'a>,
    key: Option<&'a str>,
    value: &'a Expression<'a>,
    scope: Scope,
    order: usize,
}

#[derive(Clone, Copy)]
struct Callable<'a> {
    scope: Scope,
    params: &'a FormalParameters<'a>,
    body: CallableBody<'a>,
}

#[derive(Clone, Copy)]
enum CallableBody<'a> {
    Function(&'a FunctionBody<'a>),
    Expression(&'a Expression<'a>),
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
struct FactoryId<'a> {
    root: Binding<'a>,
    path: Vec<&'a str>,
}

#[derive(Default)]
struct Graph<'a> {
    definitions: Vec<Definition<'a>>,
    calls: Vec<CallSite<'a>>,
    creations: Vec<Creation<'a>>,
    writes: Vec<Write<'a>>,
    callables: HashMap<Binding<'a>, Callable<'a>>,
    functions: Vec<Callable<'a>>,
    ordered_dispatchers: usize,
    unsupported_dispatchers: usize,
}

#[derive(Clone, Copy)]
struct Context<'a> {
    scope: Scope,
    before: usize,
    bindings: &'a [Option<Value<'a>>],
}

#[derive(Clone, Copy)]
enum Value<'a> {
    Expression(&'a Expression<'a>, Context<'a>),
    Parameter(Binding<'a>, Context<'a>),
}

#[derive(Clone)]
struct Trace<'a> {
    value: Value<'a>,
    segments: Vec<Context<'a>>,
    targets: Vec<Value<'a>>,
    raw_configured: bool,
}

/// Demand-driven backward extractor. The collected graph contains syntax facts, not aliases.
pub(super) struct BackwardTemplates<'a> {
    script: Script<'a>,
    options: &'a Options,
    graph: Graph<'a>,
}

impl<'a> BackwardTemplates<'a> {
    #[must_use]
    pub(super) fn new(script: Script<'a>, options: &'a Options) -> Self {
        Self { script, options, graph: Graph::default() }
    }

    pub(super) fn finish(&mut self) -> (Vec<Result<Vec<Field>>>, FlowDiagnostics) {
        let mut collector = Collector {
            script: self.script,
            graph: &mut self.graph,
            scope: Scope { id: self.script.scoping.root_scope_id(), function: Span::default() },
            order: 0,
        };
        collector.preregister(self.script.program);
        collector.visit_program(self.script.program);

        let mut diagnostics = FlowDiagnostics {
            ordered_dispatchers: self.graph.ordered_dispatchers,
            unsupported_dispatchers: self.graph.unsupported_dispatchers,
            writes: self.graph.writes.len(),
            creations: self.graph.creations.len(),
            ..FlowDiagnostics::default()
        };
        let mut candidates = Vec::new();
        let mut raw_candidates = Vec::new();
        let mut timer_candidates = Vec::new();
        let mut complete_anchors = HashSet::new();
        let mut unique_signatures = HashSet::new();
        let anchors: Vec<_> = self
            .graph
            .calls
            .iter()
            .copied()
            .filter(|site| {
                site.call.callee.without_parentheses().as_member_expression().is_some_and(
                    |member| ast::member_str(member) == Some("send"),
                ) && site.call.arguments.first().and_then(Argument::as_expression).is_some()
            })
            .collect();
        diagnostics.send_anchors = anchors.len();
        let mut seen = HashSet::new();
        for anchor in anchors {
            let argument = anchor.call.arguments[0].as_expression().expect("filtered above");
            let context = Context { scope: anchor.scope, before: anchor.order, bindings: &[] };
            let traces = self.trace_encoded(argument, context, &mut HashSet::new());
            diagnostics.traces += traces.len();
            if traces.is_empty() {
                diagnostics.unsupported += 1;
            }
            for trace in traces {
                match self.recover(trace, &mut diagnostics) {
                    Some((fields, raw_configured, timer_origin)) => {
                        let duplicate = fields.as_ref().ok().is_some_and(|fields| {
                            let signature: Vec<(String, String)> = fields
                                .iter()
                                .map(|field| (field.name.clone(), field.text.clone()))
                                .collect();
                            !seen.insert((anchor.scope, anchor.order, signature))
                        });
                        if !duplicate {
                            diagnostics.complete += 1;
                            complete_anchors.insert((anchor.scope, anchor.order));
                            if let Ok(fields) = &fields {
                                unique_signatures.insert(
                                    fields
                                        .iter()
                                        .map(|field| (field.name.clone(), field.text.clone()))
                                        .collect::<Vec<_>>(),
                                );
                            }
                            candidates.push(fields);
                            raw_candidates.push(raw_configured);
                            timer_candidates.push(timer_origin);
                        }
                    }
                    None => diagnostics.unsupported += 1,
                }
            }
        }
        diagnostics.raw_configured = raw_candidates.iter().filter(|&&raw| raw).count();
        diagnostics.complete_anchors = complete_anchors.len();
        diagnostics.unique_signatures = unique_signatures.len();
        if candidates.len() > 1 && diagnostics.raw_configured == 1 {
            let keep = raw_candidates.iter().position(|&raw| raw).expect("one raw candidate");
            let fields = candidates.remove(keep);
            diagnostics.filtered_unconfigured = candidates.len();
            candidates.clear();
            candidates.push(fields);
            diagnostics.complete = 1;
        }
        if candidates.len() > 1
            && diagnostics.complete_anchors == 1
            && diagnostics.raw_configured == candidates.len()
            && timer_candidates.iter().all(|&timer| timer)
        {
            let fields = candidates.remove(0);
            diagnostics.filtered_retry_origins = candidates.len();
            candidates.clear();
            candidates.push(fields);
            diagnostics.complete = 1;
        }
        if candidates.len() > 1 {
            diagnostics.ambiguous = 1;
        }
        diagnostics.unsupported += self.graph.unsupported_dispatchers;
        (candidates, diagnostics)
    }

    fn recover(
        &self,
        trace: Trace<'a>,
        diagnostics: &mut FlowDiagnostics,
    ) -> Option<(Result<Vec<Field>>, bool, bool)> {
        let raw_configured = trace.raw_configured;
        let timer_origin = !trace.segments.is_empty();
        let (creation, _, creation_context) = self.origin(trace.value)?;
        diagnostics.origins += 1;
        let mut fields = IndexMap::<&str, &Expression>::new();
        let contexts = [creation_context].into_iter().chain(trace.segments.iter().copied());
        let targets = [trace.value].into_iter().chain(trace.targets.iter().copied());
        for (index, (segment, target)) in contexts.zip(targets).enumerate() {
            let upper = match target {
                Value::Expression(_, context) | Value::Parameter(_, context) => context.before,
            };
            let writes = self.graph.writes.iter().filter(|write| {
                write.scope.function == segment.scope.function
                    && (index != 0 || write.order >= creation.order)
                    && write.order <= upper
                    && write.factory == creation.factory
                    && self.value_binding(target) == Some(write.target)
            });
            for write in writes {
                let key = write.key?;
                fields.insert(key, write.value);
            }
        }
        diagnostics.max_fields = diagnostics.max_fields.max(fields.len());
        if fields.len() <= 20 {
            return None;
        }
        if !source::reads_challenge_option(fields.values().copied(), self.options) {
            diagnostics.challenge_misses += 1;
            return None;
        }
        let fields = fields
            .into_iter()
            .map(|(name, value)| {
                Field::parse(
                    name.to_owned(),
                    self.script.text(value).to_owned(),
                    expression::static_value(self.script, value, self.options),
                )
            })
            .collect();
        Some((fields, raw_configured, timer_origin))
    }

    fn trace_encoded(
        &self,
        expression: &'a Expression<'a>,
        context: Context<'a>,
        visiting: &mut HashSet<(Binding<'a>, usize)>,
    ) -> Vec<Trace<'a>> {
        let expression = expression.without_parentheses();
        match expression {
            Expression::Identifier(identifier) => {
                let binding = self.script.binding(identifier);
                if let Some(value) = self.bound_parameter(binding, context) {
                    return self.trace_value(value, visiting);
                }
                let Some(definition) = self.reaching(binding, context) else { return Vec::new(); };
                if self.graph.creations.iter().any(|creation| {
                    creation.scope.id == definition.scope.id && creation.order == definition.order
                }) {
                    return vec![Trace {
                        value: Value::Expression(expression, context),
                        segments: Vec::new(),
                        targets: Vec::new(),
                        raw_configured: false,
                    }];
                }
                self.trace_encoded_value(Value::Expression(definition.value, Context {
                    scope: definition.scope,
                    before: definition.order,
                    bindings: context.bindings,
                }), visiting)
            }
            Expression::CallExpression(call) => {
                let Some(payload) = call.arguments.first().and_then(Argument::as_expression) else {
                    return Vec::new();
                };
                let callee = call.callee.without_parentheses();
                if let Expression::Identifier(identifier) = callee {
                    let binding = self.script.binding(identifier);
                    // Check for a static-bool second argument (e.g. `envelope(encoded, true)`).
                    // When present, the call is a configured envelope: allow tracing the first
                    // argument regardless of whether the callable is transparent/identity.
                    let configured = matches!(call.arguments.get(1).and_then(Argument::as_expression),
                        Some(value) if matches!(expression::static_value(self.script, value, self.options),
                            Some(JsValue::Bool(true))));
                    if configured {
                        let mut traces = self.trace_encoded(payload, context, visiting);
                        for trace in &mut traces {
                            trace.raw_configured = true;
                        }
                        return traces;
                    }
                    if let Some(callable) = self.callable(binding, context) {
                        if self.transparent_return(callable).is_some_and(|returned| self.same_parameter(returned, callable, 0)) {
                            return self.trace_encoded(payload, context, visiting);
                        }
                        return Vec::new();
                    }
                    // An unresolved envelope without a bool second arg is not recognized.
                    return Vec::new();
                }
                // A member call is an encoder only because this send chain reached it.
                self.trace_payload(payload, context, visiting)
            }
            _ => Vec::new(),
        }
    }

    fn trace_payload(
        &self,
        expression: &'a Expression<'a>,
        context: Context<'a>,
        visiting: &mut HashSet<(Binding<'a>, usize)>,
    ) -> Vec<Trace<'a>> {
        let expression = expression.without_parentheses();
        match expression {
            Expression::Identifier(identifier) => {
                let binding = self.script.binding(identifier);
                if let Some(value) = self.bound_parameter(binding, context) {
                    return self.trace_value(value, visiting);
                }
                let Some(definition) = self.reaching(binding, context) else { return Vec::new(); };
                self.trace_value(Value::Expression(definition.value, Context {
                    scope: definition.scope,
                    before: definition.order,
                    bindings: context.bindings,
                }), visiting)
            }
            Expression::CallExpression(call) => {
                let Expression::Identifier(identifier) = call.callee.without_parentheses() else {
                    return Vec::new();
                };
                let Some(callable) = self.callable(self.script.binding(identifier), context) else {
                    return Vec::new();
                };
                let Some(argument) = call.arguments.first().and_then(Argument::as_expression) else {
                    return Vec::new();
                };
                if !self.transparent_return(callable).is_some_and(|returned| self.same_parameter(returned, callable, 0)) {
                    return Vec::new();
                }
                self.trace_payload(argument, context, visiting)
            }
            _ => Vec::new(),
        }
    }

    fn trace_value(&self, value: Value<'a>, visiting: &mut HashSet<(Binding<'a>, usize)>) -> Vec<Trace<'a>> {
        match value {
            Value::Expression(expression, context) => {
                if let Expression::Identifier(identifier) = expression.without_parentheses() {
                    let binding = self.script.binding(identifier);
                    if visiting.insert((binding, context.before)) {
                        let result = self.trace_payload(expression, context, visiting);
                        visiting.remove(&(binding, context.before));
                        return result;
                    }
                    return Vec::new();
                }
                self.trace_payload(expression, context, visiting)
            }
            Value::Parameter(binding, context) => {
                let Some(callable) = self.callable_in_scope(context.scope) else { return Vec::new(); };
                let Some(position) = callable.params.items.iter().position(|parameter| {
                    matches!(&parameter.pattern, BindingPattern::BindingIdentifier(identifier)
                        if Binding::Symbol(identifier.symbol_id()) == binding)
                }) else { return Vec::new(); };
                let calls: Vec<_> = self.graph.calls.iter().copied().filter(|site| {
                    self.script.is_global(&site.call.callee, "setTimeout")
                        && site.call.arguments.first().and_then(Argument::as_expression).is_some_and(|callback| {
                            self.resolve_callable(callback, Context { scope: site.scope, before: site.order, bindings: &[] })
                                .is_some_and(|candidate| candidate.scope == callable.scope)
                        }) || self.callee_binding(site.call).is_some_and(|callee| {
                            self.callable(callee, Context { scope: site.scope, before: site.order, bindings: &[] })
                                .is_some_and(|candidate| candidate.scope == callable.scope)
                        })
                }).collect();
                calls.into_iter().filter_map(|site| {
                    let timer = self.script.is_global(&site.call.callee, "setTimeout");
                    let argument = if timer {
                        site.call.arguments.get(position + 2)
                    } else {
                        site.call.arguments.get(position)
                    }?.as_expression()?;
                    let next = Context { scope: site.scope, before: site.order, bindings: &[] };
                    let value = Value::Expression(argument, next);
                    Some(Trace {
                        value,
                        segments: vec![context],
                        targets: vec![Value::Parameter(binding, context)],
                        raw_configured: false,
                    })
                }).collect()
            }
        }
    }

    fn trace_encoded_value(
        &self,
        value: Value<'a>,
        visiting: &mut HashSet<(Binding<'a>, usize)>,
    ) -> Vec<Trace<'a>> {
        match value {
            Value::Expression(expression, context) => self.trace_encoded(expression, context, visiting),
            Value::Parameter(_, _) => self.trace_value(value, visiting),
        }
    }

    fn origin(&self, value: Value<'a>) -> Option<(Creation<'a>, Value<'a>, Context<'a>)> {
        match value {
            Value::Expression(expression, context) => {
                let Expression::Identifier(identifier) = expression.without_parentheses() else { return None; };
                let definition = self.reaching(self.script.binding(identifier), context)?;
                let creation = self.graph.creations.iter().find(|creation| {
                    creation.scope.id == definition.scope.id && creation.order == definition.order
                })?;
                Some((creation.clone(), value, Context { scope: definition.scope, before: definition.order, bindings: &[] }))
            }
            Value::Parameter(_, _) => None,
        }
    }

    fn reaching(&self, binding: Binding<'a>, context: Context<'a>) -> Option<Definition<'a>> {
        self.graph.definitions.iter().copied().filter(|definition| {
            definition.target == binding
                && definition.order < context.before
                && self.script.scoping.scope_ancestors(context.scope.id).any(|scope| scope == definition.scope.id)
        }).max_by_key(|definition| definition.order)
    }

    fn bound_parameter(&self, binding: Binding<'a>, context: Context<'a>) -> Option<Value<'a>> {
        let position = self.graph.callables.values().chain(self.graph.functions.iter()).find(|callable| callable.scope == context.scope)?
            .params.items.iter().position(|parameter| matches!(&parameter.pattern,
                BindingPattern::BindingIdentifier(identifier) if Binding::Symbol(identifier.symbol_id()) == binding))?;
        Some(context.bindings.get(position).copied().flatten().unwrap_or(
            Value::Parameter(binding, context),
        ))
    }

    fn callable(&self, binding: Binding<'a>, context: Context<'a>) -> Option<Callable<'a>> {
        self.graph.callables.get(&binding).copied().or_else(|| {
            let definition = self.reaching(binding, context)?;
            self.graph.callables.values().chain(self.graph.functions.iter()).copied().find(|callable| match definition.value.without_parentheses() {
                Expression::FunctionExpression(function) => callable.scope.function == function.span,
                Expression::ArrowFunctionExpression(function) => callable.scope.function == function.span,
                _ => false,
            })
        })
    }

    fn callable_in_scope(&self, scope: Scope) -> Option<Callable<'a>> {
        self.graph.callables.values().chain(self.graph.functions.iter()).copied().find(|callable| callable.scope == scope)
    }

    fn resolve_callable(&self, expression: &Expression<'a>, context: Context<'a>) -> Option<Callable<'a>> {
        match expression.without_parentheses() {
            Expression::Identifier(identifier) => self.callable(self.script.binding(identifier), context),
            Expression::FunctionExpression(function) => self.graph.callables.values().chain(self.graph.functions.iter()).copied().find(|callable| callable.scope.function == function.span),
            Expression::ArrowFunctionExpression(function) => self.graph.callables.values().chain(self.graph.functions.iter()).copied().find(|callable| callable.scope.function == function.span),
            _ => None,
        }
    }

    fn callee_binding(&self, call: &CallExpression<'a>) -> Option<Binding<'a>> {
        match call.callee.without_parentheses() {
            Expression::Identifier(identifier) => Some(self.script.binding(identifier)),
            _ => None,
        }
    }

    fn transparent_return(&self, callable: Callable<'a>) -> Option<&'a Expression<'a>> {
        match callable.body {
            CallableBody::Expression(expression) => Some(expression),
            CallableBody::Function(body) => match body.statements.as_slice() {
                [Statement::ReturnStatement(statement)] => statement.argument.as_ref(),
                _ => None,
            },
        }
    }

    fn same_parameter(&self, expression: &Expression<'a>, callable: Callable<'a>, position: usize) -> bool {
        let Expression::Identifier(identifier) = expression.without_parentheses() else { return false; };
        matches!(callable.params.items.get(position).map(|parameter| &parameter.pattern),
            Some(BindingPattern::BindingIdentifier(parameter)) if self.script.binding(identifier) == Binding::Symbol(parameter.symbol_id()))
    }

    fn value_binding(&self, value: Value<'a>) -> Option<Binding<'a>> {
        match value {
            Value::Expression(Expression::Identifier(identifier), _) => Some(self.script.binding(identifier)),
            Value::Parameter(binding, _) => Some(binding),
            _ => None,
        }
    }

}

struct Collector<'b, 'a> {
    script: Script<'a>,
    graph: &'b mut Graph<'a>,
    scope: Scope,
    order: usize,
}

impl<'a> Collector<'_, 'a> {
    fn preregister(&mut self, program: &'a oxc::ast::ast::Program<'a>) {
        struct Functions<'b, 'c, 'a>(&'b mut Collector<'c, 'a>);
        impl<'a> Visit<'a> for Functions<'_, '_, 'a> {
            fn visit_function(&mut self, function: &Function<'a>, _: ScopeFlags) {
                let function = self.0.script.lend(function, AstKind::as_function);
                if function.r#type == FunctionType::FunctionDeclaration
                    && let Some(id) = &function.id
                    && let Some(body) = &function.body
                {
                    self.0.graph.callables.insert(Binding::Symbol(id.symbol_id()), Callable {
                        scope: Scope { id: function.scope_id(), function: function.span },
                        params: &function.params,
                        body: CallableBody::Function(body),
                    });
                }
                if function.r#type == FunctionType::FunctionExpression
                    && let Some(body) = &function.body
                {
                    self.0.graph.functions.push(Callable {
                        scope: Scope { id: function.scope_id(), function: function.span },
                        params: &function.params,
                        body: CallableBody::Function(body),
                    });
                }
                walk::walk_function(self, function, ScopeFlags::Function);
            }
            fn visit_arrow_function_expression(&mut self, arrow: &ArrowFunctionExpression<'a>) {
                let arrow = self.0.script.lend(arrow, AstKind::as_arrow_function_expression);
                self.0.graph.functions.push(Callable {
                    scope: Scope { id: arrow.scope_id(), function: arrow.span },
                    params: &arrow.params,
                    body: match &arrow.body {
                        oxc::ast::ast::ArrowFunctionBody::FunctionBody(body) => CallableBody::Function(body),
                        expression => CallableBody::Expression(expression.to_expression()),
                    },
                });
                walk::walk_arrow_function_expression(self, arrow);
            }
        }
        Functions(self).visit_program(program);
    }

    fn in_scope(&mut self, scope: Scope, visit: impl FnOnce(&mut Self)) {
        let previous = self.scope;
        self.scope = scope;
        visit(self);
        self.scope = previous;
    }

    fn factory(&self, member: &MemberExpression<'a>, slot: usize) -> Option<FactoryId<'a>> {
        let MemberExpression::ComputedMemberExpression(slot_member) = member else { return None; };
        if ast::array_index(ast::fold_number(&slot_member.expression, &|_| None)?) != Some(slot) {
            return None;
        }
        let mut path = Vec::new();
        let mut current = slot_member.object.without_parentheses();
        while let Some(member) = current.as_member_expression() {
            path.push(ast::member_str(member)?);
            current = member.object().without_parentheses();
        }
        let Expression::Identifier(root) = current else { return None; };
        path.reverse();
        Some(FactoryId { root: self.script.binding(root), path })
    }

    fn same_parameter(&self, expression: &Expression<'a>, callable: Callable<'a>, position: usize) -> bool {
        let Expression::Identifier(identifier) = expression.without_parentheses() else { return false; };
        matches!(callable.params.items.get(position).map(|parameter| &parameter.pattern),
            Some(BindingPattern::BindingIdentifier(parameter)) if self.script.binding(identifier) == Binding::Symbol(parameter.symbol_id()))
    }
}

impl<'a> Visit<'a> for Collector<'_, 'a> {
    fn visit_function(&mut self, function: &Function<'a>, flags: ScopeFlags) {
        let function = self.script.lend(function, AstKind::as_function);
        let scope = Scope { id: function.scope_id(), function: function.span };
        self.in_scope(scope, |this| walk::walk_function(this, function, flags));
    }

    fn visit_arrow_function_expression(&mut self, arrow: &ArrowFunctionExpression<'a>) {
        let arrow = self.script.lend(arrow, AstKind::as_arrow_function_expression);
        let scope = Scope { id: arrow.scope_id(), function: arrow.span };
        self.in_scope(scope, |this| walk::walk_arrow_function_expression(this, arrow));
    }

    fn visit_variable_declarator(&mut self, declarator: &VariableDeclarator<'a>) {
        self.order += 1;
        let declarator = self.script.lend(declarator, AstKind::as_variable_declarator);
        if let BindingPattern::BindingIdentifier(target) = &declarator.id
            && let Some(value) = &declarator.init
        {
            self.graph.definitions.push(Definition {
                target: Binding::Symbol(target.symbol_id()), value, scope: self.scope, order: self.order,
            });
            if let Expression::CallExpression(call) = value.without_parentheses()
                && call.arguments.is_empty()
                && let Some(factory) = call.callee.without_parentheses().as_member_expression()
                    .and_then(|member| self.factory(member, 1))
            {
                self.graph.creations.push(Creation { factory, scope: self.scope, order: self.order });
            }
        }
        walk::walk_variable_declarator(self, declarator);
    }

    fn visit_assignment_expression(&mut self, assignment: &AssignmentExpression<'a>) {
        self.order += 1;
        let assignment = self.script.lend(assignment, AstKind::as_assignment_expression);
        if let AssignmentTarget::AssignmentTargetIdentifier(target) = &assignment.left {
            self.graph.definitions.push(Definition {
                target: self.script.binding(target), value: &assignment.right,
                scope: self.scope, order: self.order,
            });
            if let Expression::CallExpression(call) = assignment.right.without_parentheses()
                && call.arguments.is_empty()
                && let Some(factory) = call.callee.without_parentheses().as_member_expression()
                    .and_then(|member| self.factory(member, 1))
            {
                self.graph.creations.push(Creation { factory, scope: self.scope, order: self.order });
            }
        }
        walk::walk_assignment_expression(self, assignment);
    }

    fn visit_call_expression(&mut self, call: &CallExpression<'a>) {
        self.order += 1;
        let call = self.script.lend(call, AstKind::as_call_expression);
        let site = CallSite { call, scope: self.scope, order: self.order };
        self.graph.calls.push(site);
        if let Some(member) = call.callee.without_parentheses().as_member_expression()
            && let Some(factory) = self.factory(member, 6)
            && let [target, key, value] = &call.arguments[..]
            && let Some(Expression::Identifier(target)) = target.as_expression()
        {
            self.graph.writes.push(Write {
                target: self.script.binding(target), factory,
                key: key.as_expression().and_then(ast::static_str),
                value: value.as_expression().expect("three expression arguments"),
                scope: self.scope, order: self.order,
            });
        } else if let Expression::Identifier(helper) = call.callee.without_parentheses()
            && let Some(callable) = self.graph.callables.get(&self.script.binding(helper)).copied()
            && let CallableBody::Function(body) = callable.body
            && let [Statement::ReturnStatement(returned)] = body.statements.as_slice()
            && let Some(Expression::CallExpression(inner)) = returned.argument.as_ref()
            && let Some(member) = inner.callee.without_parentheses().as_member_expression()
            && let Some(factory) = self.factory(member, 6)
            && call.arguments.len() == 3
            && inner.arguments.len() == 3
            && (0..3).all(|index| self.same_parameter(
                inner.arguments[index].as_expression().expect("helper argument"), callable, index))
            && let Some(Expression::Identifier(target)) = call.arguments[0].as_expression()
        {
            self.graph.writes.push(Write {
                target: self.script.binding(target), factory,
                key: call.arguments[1].as_expression().and_then(ast::static_str),
                value: call.arguments[2].as_expression().expect("three helper arguments"),
                scope: self.scope, order: self.order,
            });
        }
        walk::walk_call_expression(self, call);
    }

    fn visit_while_statement(&mut self, while_stmt: &WhileStatement<'a>) {
        let while_stmt = self.script.lend(while_stmt, AstKind::as_while_statement);
        match flow_order::linear_dispatch(while_stmt) {
            LinearDispatcher::Ordered(cases) => {
                self.graph.ordered_dispatchers += 1;
                // Visit each case's statements in execution order, preserving statement
                // order within each case. The integer case test needs no walk.
                for case in cases {
                    for statement in &case.consequent {
                        self.visit_statement(statement);
                        // Direct `continue` ends the current case; direct `return`/`throw`
                        // is visited (including its argument) and then terminates the
                        // dispatcher without visiting later cases.
                        match statement {
                            Statement::ContinueStatement(_) => break,
                            Statement::ReturnStatement(_) | Statement::ThrowStatement(_) => return,
                            _ => {}
                        }
                    }
                }
                // Do not call visit_switch_case/walk_switch_statement for recognized
                // cases or walk them a second time.
            }
            LinearDispatcher::Unsupported => {
                self.graph.unsupported_dispatchers += 1;
                // Do not recover a candidate from the malformed dispatcher.
            }
            LinearDispatcher::NotDispatcher => {
                walk::walk_while_statement(self, while_stmt);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::candidates;
    use crate::js::ast::ParsedScript;
    use crate::js::JsValue;

    fn extract(source: &str) -> (Vec<Result<Vec<Field>>>, FlowDiagnostics) {
        let parsed = ParsedScript::parse("test.js", source).unwrap();
        let options = Options::from_iter([(
            "challenge_type".to_owned(),
            JsValue::from("interactive"),
        )]);
        let mut backward = BackwardTemplates::new(parsed.script(), &options);
        backward.finish()
    }

    /// A complete 24-field flow. The callback appears first in source to prove that field order
    /// follows creation-to-send data flow rather than source position or visitor order.
    fn complete_source() -> String {
        let mut fields = String::new();
        for index in 0..22 {
            let value = match index {
                0 => "opts.challenge_type".to_owned(),
                10 => "opts.timestamp".to_owned(),
                17 => "''".to_owned(),
                18 => "vm.factory[2]()".to_owned(),
                19 => "undefined".to_owned(),
                _ => format!("{index}"),
            };
            if index % 2 == 0 {
                fields.push_str(&format!("    put(o, 'f{index}', {value});\n"));
            } else {
                fields.push_str(&format!("    vm.factory[6](o, 'f{index}', {value});\n"));
            }
        }
        format!(
            r#"(function() {{
    var vm = {{ factory: {{}} }};
    vm.factory[1] = function() {{ return {{}}; }};
    vm.factory[6] = function(o, k, v) {{ o[k] = v; }};
    function put(o, k, v) {{ return vm.factory[6](o, k, v); }}
    function callback(url, payload, p3, p4, p5, p6, p7, p8) {{
        put(payload, 'f22', Date.now() - opts.started);
        put(payload, 'f23', opts.opaque);
        var encoded = namespace._encode(payload);
        var local = wrap(encoded);
        xhr.send(local);
    }}
    var opts = {{ challenge_type: 'interactive' }};
    var xhr = {{ send: function(body) {{ return body; }} }};
    var namespace = {{ _encode: function(x) {{ return x; }} }};
    function encode(x) {{ return x; }}
    function wrap(x) {{ return x; }}
    var o = vm.factory[1]();
{fields}    setTimeout(callback, 100, 'url', o);
}})();"#
        )
    }

    #[test]
    fn comprehensive_fixture_returns_one_ordered_24_field_template() {
        let (candidates, diag) = extract(&complete_source());
        assert_eq!(candidates.len(), 1);
        let fields = candidates.into_iter().next().unwrap().unwrap();
        let names: Vec<&str> = fields.iter().map(|field| field.name.as_str()).collect();
        let expected: Vec<String> = (0..24).map(|index| format!("f{index}")).collect();
        assert_eq!(names, expected.iter().map(String::as_str).collect::<Vec<_>>());
        assert_eq!(diag.send_anchors, 1);
        assert_eq!(diag.complete, 1);
        assert_eq!(diag.ambiguous, 0);
        assert_eq!(diag.unsupported, 0);
    }

    #[test]
    fn direct_send_encode_payload_remains_valid() {
        let source = complete_source().replace(
            "var encoded = namespace._encode(payload);\n        var local = wrap(encoded);\n        xhr.send(local);",
            "xhr.send(encode(payload));",
        );
        let (candidates, diag) = extract(&source);
        assert_eq!(candidates.len(), 1);
        assert_eq!(candidates.into_iter().next().unwrap().unwrap().len(), 24);
        assert_eq!(diag.send_anchors, 1);
        assert_eq!(diag.complete, 1);
    }

    #[test]
    fn inline_arrow_callback_binds_only_supplied_positions() {
        let source = complete_source()
            .replace(
                "function callback(url, payload, p3, p4, p5, p6, p7, p8) {",
                "var callback = (url, payload, unused) => {",
            )
            .replace("    }\n    var opts", "    };\n    var opts");
        let (candidates, diag) = extract(&source);
        assert_eq!(candidates.len(), 1);
        assert_eq!(candidates.into_iter().next().unwrap().unwrap().len(), 24);
        assert_eq!(diag.complete, 1);
    }

    #[test]
    fn duplicate_timer_callsites_deduplicate_only_the_same_complete_origin() {
        let source = complete_source().replace(
            "setTimeout(callback, 100, 'url', o);",
            "setTimeout(callback, 100, 'url', o); setTimeout(callback, 100, 'url', o);",
        );
        let (candidates, diag) = extract(&source);
        assert_eq!(candidates.len(), 1);
        assert_eq!(diag.origins, 2);
        assert_eq!(diag.complete, 1);
        assert_eq!(diag.ambiguous, 0);
    }

    #[test]
    fn one_send_deduplicates_identical_templates_from_distinct_origins() {
        let mut writes = String::new();
        for index in 0..22 {
            let value = match index {
                0 => "opts.challenge_type".to_owned(),
                10 => "opts.timestamp".to_owned(),
                17 => "''".to_owned(),
                18 => "vm.factory[2]()".to_owned(),
                19 => "undefined".to_owned(),
                _ => format!("{index}"),
            };
            writes.push_str(&format!("put(p, 'f{index}', {value});"));
        }
        let source = complete_source()
            .replace(
                "var o = vm.factory[1]();",
                "var o = vm.factory[1](); var p = vm.factory[1]();",
            )
            .replace(
                "setTimeout(callback, 100, 'url', o);",
                &format!(
                    "{writes}setTimeout(callback, 100, 'url', o); setTimeout(callback, 100, 'url', p);",
                ),
            );
        let (candidates, diag) = extract(&source);
        assert_eq!(candidates.len(), 1);
        assert_eq!(diag.origins, 2);
        assert_eq!(diag.complete, 1);
        assert_eq!(diag.complete_anchors, 1);
        assert_eq!(diag.unique_signatures, 1);
        assert_eq!(diag.ambiguous, 0);
    }

    #[test]
    fn same_origin_reaching_two_send_anchors_remains_ambiguous() {
        let source = complete_source().replace(
            "xhr.send(local);",
            "xhr.send(local); xhr.send(local);",
        );
        let (candidates, diag) = extract(&source);
        assert_eq!(candidates.len(), 2);
        assert_eq!(diag.complete, 2);
        assert_eq!(diag.ambiguous, 1);
    }

    #[test]
    fn one_raw_configured_origin_is_preferred_over_unconfigured_reports() {
        let source = format!("{}{}", complete_source(), dispatcher_source());
        let (candidates, diag) = extract(&source);
        assert_eq!(candidates.len(), 1);
        assert_eq!(diag.raw_configured, 1);
        assert_eq!(diag.filtered_unconfigured, 1);
        assert_eq!(diag.complete, 1);
        assert_eq!(diag.ambiguous, 0);
    }

    fn two_distinct_timer_templates(configured: bool) -> String {
        let mut writes = String::new();
        for index in 0..22 {
            let value = match index {
                0 => "opts.challenge_type".to_owned(),
                1 => "999".to_owned(),
                10 => "opts.timestamp".to_owned(),
                17 => "''".to_owned(),
                18 => "vm.factory[2]()".to_owned(),
                19 => "undefined".to_owned(),
                _ => format!("{index}"),
            };
            writes.push_str(&format!("put(p, 'f{index}', {value});"));
        }
        let source = complete_source()
            .replace(
                "var o = vm.factory[1]();",
                "var o = vm.factory[1](); var p = vm.factory[1]();",
            )
            .replace(
                "setTimeout(callback, 100, 'url', o);",
                &format!(
                    "{writes}setTimeout(callback, 100, 'url', o); setTimeout(callback, 100, 'url', p);",
                ),
            );
        if configured {
            source
                .replace(
                    "function wrap(x) { return x; }",
                    "var wrap = function(x) { return x + 'encoded'; };",
                )
                .replace("var local = wrap(encoded);", "var local = wrap(encoded, true);")
        } else {
            source
        }
    }

    #[test]
    fn earliest_raw_timer_template_is_initial_and_later_retries_are_filtered() {
        let (candidates, diag) = extract(&two_distinct_timer_templates(true));
        assert_eq!(candidates.len(), 1);
        let fields = candidates.into_iter().next().unwrap().unwrap();
        assert_eq!(fields[1].text, "1");
        assert_eq!(diag.complete_anchors, 1);
        assert_eq!(diag.unique_signatures, 2);
        assert_eq!(diag.filtered_retry_origins, 1);
        assert_eq!(diag.complete, 1);
        assert_eq!(diag.ambiguous, 0);
    }

    #[test]
    fn unconfigured_distinct_timer_templates_remain_ambiguous() {
        let (candidates, diag) = extract(&two_distinct_timer_templates(false));
        assert_eq!(candidates.len(), 2);
        assert_eq!(diag.complete_anchors, 1);
        assert_eq!(diag.unique_signatures, 2);
        assert_eq!(diag.filtered_retry_origins, 0);
        assert_eq!(diag.ambiguous, 1);
    }

    #[test]
    fn two_complete_origins_remain_ambiguous() {
        let source = complete_source().repeat(2);
        let (candidates, diag) = extract(&source);
        assert!(candidates::exactly_one(candidates, "first payload template").is_err());
        assert_eq!(diag.ambiguous, 1);
    }

    #[test]
    fn missing_timer_payload_produces_no_candidate() {
        let source = complete_source().replace("setTimeout(callback, 100, 'url', o);", "setTimeout(callback, 100, 'url');");
        let (candidates, diag) = extract(&source);
        assert!(candidates.is_empty());
        assert_eq!(diag.unsupported, 1);
    }

    #[test]
    fn dynamic_setter_keys_produce_no_candidate() {
        let source = complete_source().replace(
            "put(o, 'f0', opts.challenge_type);",
            "put(o, dynamicKey, opts.challenge_type);",
        );
        let (candidates, diag) = extract(&source);
        assert!(candidates.is_empty());
        assert_eq!(diag.unsupported, 1);
    }

    #[test]
    fn unrelated_member_calls_without_send_produce_no_candidate() {
        let (candidates, diag) = extract("o.foo(); o.bar(1, 2);");
        assert!(candidates.is_empty());
        assert_eq!(diag.send_anchors, 0);
    }

    #[test]
    fn nontransparent_wrapper_produces_no_candidate() {
        let source = complete_source().replace(
            "function wrap(x) { return x; }",
            "function wrap(x) { return other; }",
        );
        let (candidates, diag) = extract(&source);
        assert!(candidates.is_empty());
        assert_eq!(diag.unsupported, 1);
    }

    #[test]
    fn factory_mismatch_produces_no_candidate() {
        let source = complete_source().replace("vm.factory[6]", "other.factory[6]");
        let (candidates, diag) = extract(&source);
        assert!(candidates.is_empty());
        assert_eq!(diag.unsupported, 1);
    }

    #[test]
    fn overwritten_encoded_local_does_not_trace_to_payload() {
        let source = complete_source().replace(
            "var local = wrap(encoded);",
            "var local = wrap(encoded); local = 'overwritten';",
        );
        let (candidates, diag) = extract(&source);
        assert!(candidates.is_empty());
        assert_eq!(diag.unsupported, 1);
    }

    #[test]
    fn diagnostics_contain_no_raw_names_or_source_output() {
        let diag = FlowDiagnostics {
            send_anchors: 3,
            complete: 1,
            ambiguous: 1,
            unsupported: 2,
            ..FlowDiagnostics::default()
        };
        let text = format!("{diag:?}");
        assert!(text.contains("send_anchors: 3"));
        assert!(text.contains("complete: 1"));
        assert!(text.contains("ambiguous: 1"));
        assert!(text.contains("unsupported: 2"));
        assert!(!text.contains("payload"));
        assert!(!text.contains("encode"));
        assert!(!text.contains("send("));
        let summary = diag.shape_summary();
        assert!(summary.starts_with("flow_shapes=send_anchors:3,complete:1,ambiguous:1,unsupported:2,ordered_dispatchers:0"));
        assert!(!summary.contains("payload"));
        assert!(!summary.contains("encode"));
        assert!(!summary.contains("send("));
    }

    /// Comprehensive 27-case dispatcher fixture with scrambled source order.
    /// Execution order is determined by the static string's UTF-16 code units (cases 100-126).
    /// Entries 0-2: setup, entry 3: creation with alias, entries 4-25: 22 mixed writes,
    /// entry 26: timer handoff. Source order deliberately places timer before creation.
    fn dispatcher_source() -> String {
        let mut cases = String::new();
        // Build cases in source order (scrambled): timer (126) first, then creation (103),
        // then setup (100-102), then writes (104-125) in reverse
        let execution_to_source = [
            126, 103, 100, 101, 102, 125, 124, 123, 122, 121, 120, 119, 118, 117, 116, 115, 114,
            113, 112, 111, 110, 109, 108, 107, 106, 105, 104,
        ];
        for &label in &execution_to_source {
            let body = match label {
                100 => "var vm = { factory: {} };".to_owned(),
                101 => "vm.factory[1] = function() { return {}; };".to_owned(),
                102 => "vm.factory[6] = function(o, k, v) { o[k] = v; };".to_owned(),
                103 => "var alias = o = vm.factory[1]();".to_owned(),
                126 => "setTimeout(callback, 100, 'url', o);".to_owned(),
                n if (104..=125).contains(&n) => {
                    let index = n - 104;
                    let value = match index {
                        0 => "opts.challenge_type".to_owned(),
                        10 => "opts.timestamp".to_owned(),
                        17 => "''".to_owned(),
                        18 => "vm.factory[2]()".to_owned(),
                        19 => "undefined".to_owned(),
                        _ => format!("{index}"),
                    };
                    if index % 2 == 0 {
                        format!("put(o, 'f{index}', {value});")
                    } else {
                        format!("vm.factory[6](o, 'f{index}', {value});")
                    }
                }
                _ => unreachable!(),
            };
            cases.push_str(&format!("                case {label}: {body} continue;\n"));
        }
        // The static string encodes execution order: charCodeAt(0)=100, charCodeAt(1)=101, etc.
        // We need a string where charCodeAt(i) maps to the i-th execution label.
        // For simplicity, use a string of 27 chars where each char's code unit is the label.
        let mut encoded = String::new();
        for i in 0..27 {
            encoded.push(char::from_u32(100 + i).unwrap());
        }
        format!(
            r#"(function() {{
    var o;
    var opts = {{ challenge_type: 'interactive' }};
    var xhr = {{ send: function(body) {{ return body; }} }};
    var namespace = {{ _encode: function(x) {{ return x; }} }};
    function encode(x) {{ return x; }}
    var envelope = function(value, raw) {{ return value + 'encoded'; }};
    function put(o, k, v) {{ return vm.factory[6](o, k, v); }}
    function callback(url, payload, p3, p4, p5, p6, p7, p8) {{
        put(payload, 'f22', Date.now() - opts.started);
        put(payload, 'f23', opts.opaque);
        var encoded = namespace._encode(payload);
        var local = envelope(encoded, true);
        xhr.send(local);
    }}
    var counter = 0;
    while (true) {{
        switch ("{encoded}".charCodeAt(counter++)) {{
{cases}        }}
    }}
}})();"#
        )
    }

    #[test]
    fn dispatcher_recovers_one_ordered_24_field_template() {
        let (candidates, diag) = extract(&dispatcher_source());
        assert_eq!(candidates.len(), 1);
        let fields = candidates.into_iter().next().unwrap().unwrap();
        let names: Vec<&str> = fields.iter().map(|field| field.name.as_str()).collect();
        let expected: Vec<String> = (0..24).map(|index| format!("f{index}")).collect();
        assert_eq!(names, expected.iter().map(String::as_str).collect::<Vec<_>>());
        assert_eq!(diag.send_anchors, 1);
        assert_eq!(diag.complete, 1);
        assert_eq!(diag.ambiguous, 0);
        assert_eq!(diag.unsupported, 0);
    }

    #[test]
    fn repeated_dispatcher_source_remains_ambiguous() {
        let source = dispatcher_source().repeat(2);
        let (candidates, diag) = extract(&source);
        assert_eq!(candidates.len(), 2);
        assert_eq!(diag.complete, 2);
        assert_eq!(diag.raw_configured, 2);
        assert_eq!(diag.filtered_unconfigured, 0);
        assert!(candidates::exactly_one(candidates, "first payload template").is_err());
        assert_eq!(diag.ambiguous, 1);
    }
}
