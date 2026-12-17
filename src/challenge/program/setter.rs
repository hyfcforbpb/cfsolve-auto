//! Recovers payload templates built through a VM factory and property setters.
//!
//! Object identity comes from creation, not from a setter's name. Transparent forwarding helpers
//! preserve that identity across functions; encoder/setter calls deliberately do not create
//! aliases, so unrelated payloads cannot merge merely because they share a helper.

use std::collections::{BTreeMap, BTreeSet, HashMap};

use anyhow::Result;
use oxc::semantic::SymbolId;
use oxc::ast::ast::{
    Argument, ArrowFunctionBody, ArrowFunctionExpression, AssignmentExpression, AssignmentTarget,
    BindingPattern, CallExpression, Expression, FormalParameters, Function, FunctionBody, Statement,
    VariableDeclarator,
};

use crate::challenge::payload::Field;
use crate::challenge::{expression, source};
use crate::js::ast::{self, Binding, Script};
use crate::js::Options;

/// A resolvable callable: a declared/expressed function or an arrow function. Both carry the
/// parameter list and body needed to follow argument identity through forwarding calls.
#[derive(Clone, Copy)]
pub(super) enum Callable<'a> {
    Function(&'a Function<'a>),
    Arrow(&'a ArrowFunctionExpression<'a>),
}

impl<'a> Callable<'a> {
    pub(super) fn params(self) -> &'a FormalParameters<'a> {
        match self {
            Callable::Function(function) => &function.params,
            Callable::Arrow(function) => &function.params,
        }
    }

    pub(super) fn body(self) -> Option<&'a FunctionBody<'a>> {
        match self {
            Callable::Function(function) => function.body.as_deref(),
            Callable::Arrow(function) => match &function.body {
                ArrowFunctionBody::FunctionBody(body) => Some(body.as_ref()),
                _ => None,
            },
        }
    }
}

#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
struct FactoryId<'a> {
    root: Binding<'a>,
    path: Vec<String>,
}

struct Write<'a> {
    object: Binding<'a>,
    factory: FactoryId<'a>,
    name: String,
    field: Result<Field>,
    challenge: bool,
}

struct ParameterAlias<'a> {
    parameter: Binding<'a>,
    argument: Binding<'a>,
    callee: Binding<'a>,
}

/// Setter writes and data-flow edges collected while Components visits reachable code.
#[derive(Default)]
pub(super) struct SetterTemplates<'a> {
    aliases: HashMap<Binding<'a>, Binding<'a>>,
    writes: Vec<Write<'a>>,
    creations: Vec<(Binding<'a>, FactoryId<'a>)>,
    encoder_inputs: Vec<Binding<'a>>,
    encoded_values: HashMap<Binding<'a>, BTreeSet<Binding<'a>>>,
    parameter_aliases: Vec<ParameterAlias<'a>>,
    static_key_calls: usize,
    direct_static_key_calls: usize,
    computed_static_key_calls: usize,
    computed_zero_arg_calls: usize,
    string_slot_calls: usize,
    recognized_helpers: usize,
    direct_bound_callees: usize,
    direct_indexed_functions: usize,
    direct_only_call: usize,
    direct_only_computed: usize,
    direct_only_slot6: usize,
    computed_slot6: usize,
    zero_slot1: usize,
    zero_factory_slot1: usize,
    encoded_starts: usize,
    encoded_copies: usize,
    encoded_sends: usize,
}

/// Fixed-shape evidence for failed template selection. Never contains source identifiers.
#[derive(Default)]
pub(super) struct SetterDiagnostics {
    pub writes: usize,
    pub creations: usize,
    pub encoder_inputs: usize,
    pub aliases: usize,
    pub objects: usize,
    pub created_objects: usize,
    pub consumed_objects: usize,
    pub challenged_objects: usize,
    pub eligible: usize,
    pub literal: usize,
    pub candidates: usize,
    pub static_key_calls: usize,
    pub direct_static_key_calls: usize,
    pub computed_static_key_calls: usize,
    pub computed_zero_arg_calls: usize,
    pub string_slot_calls: usize,
    pub recognized_helpers: usize,
    pub direct_bound_callees: usize,
    pub direct_indexed_functions: usize,
    pub direct_only_call: usize,
    pub direct_only_computed: usize,
    pub direct_only_slot6: usize,
    pub computed_slot6: usize,
    pub zero_slot1: usize,
    pub zero_factory_slot1: usize,
    pub merged_created_objects: usize,
    pub created_challenged: usize,
    pub consumed_challenged: usize,
    pub created_consumed: usize,
    pub created_consumed_challenged: usize,
    pub factory_mismatches: usize,
    pub fields_over_20: usize,
    pub complete_chain: usize,
    pub max_fields: usize,
    pub created_max_fields: usize,
    pub consumed_max_fields: usize,
    pub challenged_max_fields: usize,
    pub encoded_starts: usize,
    pub encoded_copies: usize,
    pub encoded_sends: usize,
    pub encoded_values_size: usize,
    pub consumed_unmatched: usize,
}

impl SetterDiagnostics {
    pub(super) fn shape_text(&self) -> String {
        format!(
            "template_shapes=writes:{},creations:{},encoder_inputs:{},aliases:{},objects:{},created_objects:{},consumed_objects:{},challenged_objects:{},eligible:{},literal:{},candidates:{},static_key_calls:{},direct_static_key_calls:{},computed_static_key_calls:{},computed_zero_arg_calls:{},string_slot_calls:{},recognized_helpers:{},direct_bound_callees:{},direct_indexed_functions:{},direct_only_call:{},direct_only_computed:{},direct_only_slot6:{},computed_slot6:{},zero_slot1:{},zero_factory_slot1:{},merged_created_objects:{},created_challenged:{},consumed_challenged:{},created_consumed:{},created_consumed_challenged:{},factory_mismatches:{},fields_over_20:{},complete_chain:{},max_fields:{},created_max_fields:{},consumed_max_fields:{},challenged_max_fields:{},encoded_starts:{},encoded_copies:{},encoded_sends:{},encoded_values_size:{},consumed_unmatched:{}",
            self.writes,
            self.creations,
            self.encoder_inputs,
            self.aliases,
            self.objects,
            self.created_objects,
            self.consumed_objects,
            self.challenged_objects,
            self.eligible,
            self.literal,
            self.candidates,
            self.static_key_calls,
            self.direct_static_key_calls,
            self.computed_static_key_calls,
            self.computed_zero_arg_calls,
            self.string_slot_calls,
            self.recognized_helpers,
            self.direct_bound_callees,
            self.direct_indexed_functions,
            self.direct_only_call,
            self.direct_only_computed,
            self.direct_only_slot6,
            self.computed_slot6,
            self.zero_slot1,
            self.zero_factory_slot1,
            self.merged_created_objects,
            self.created_challenged,
            self.consumed_challenged,
            self.created_consumed,
            self.created_consumed_challenged,
            self.factory_mismatches,
            self.fields_over_20,
            self.complete_chain,
            self.max_fields,
            self.created_max_fields,
            self.consumed_max_fields,
            self.challenged_max_fields,
            self.encoded_starts,
            self.encoded_copies,
            self.encoded_sends,
            self.encoded_values_size,
            self.consumed_unmatched,
        )
    }
}

impl<'a> SetterTemplates<'a> {
    fn observe_call(
        &mut self,
        script: Script<'a>,
        functions: &HashMap<SymbolId, Callable<'a>>,
        call: &CallExpression<'a>,
    ) {
        if call.arguments.is_empty()
            && matches!(
                call.callee.without_parentheses(),
                Expression::ComputedMemberExpression(_)
            )
        {
            self.computed_zero_arg_calls += 1;
            if SetterTemplates::computed_index(call) == Some(1) {
                self.zero_slot1 += 1;
            }
            if SetterTemplates::factory_slot(script, call, 1).is_some() {
                self.zero_factory_slot1 += 1;
            }
        }
        let [object, key, _] = &call.arguments[..] else {
            return;
        };
        if !matches!(
            ast::argument_expression(object).without_parentheses(),
            Expression::Identifier(_)
        ) || ast::static_str(ast::argument_expression(key)).is_none()
        {
            return;
        }
        self.static_key_calls += 1;
        match call.callee.without_parentheses() {
            Expression::Identifier(callee) => {
                self.direct_static_key_calls += 1;
                if script.symbol(callee.as_ref()).is_some() {
                    self.direct_bound_callees += 1;
                }
                if let Some(function) = SetterTemplates::called_function(script, functions, call) {
                    self.direct_indexed_functions += 1;
                    if let Some(forwarded) = SetterTemplates::only_call(function) {
                        self.direct_only_call += 1;
                        if matches!(
                            forwarded.callee.without_parentheses(),
                            Expression::ComputedMemberExpression(_)
                        ) {
                            self.direct_only_computed += 1;
                        }
                        if SetterTemplates::factory_slot(script, forwarded, 6).is_some() {
                            self.direct_only_slot6 += 1;
                        }
                    }
                }
            }
            Expression::ComputedMemberExpression(member) => {
                self.computed_static_key_calls += 1;
                if matches!(member.expression.without_parentheses(), Expression::StringLiteral(_)) {
                    self.string_slot_calls += 1;
                }
                if SetterTemplates::computed_index(call) == Some(6) {
                    self.computed_slot6 += 1;
                }
            }
            _ => {}
        }
    }
}

impl<'a> SetterTemplates<'a> {
    fn find(&mut self, binding: Binding<'a>) -> Binding<'a> {
        let mut root = binding;
        for _ in 0..64 {
            let Some(parent) = self.aliases.get(&root).copied() else {
                break;
            };
            if parent == root {
                break;
            }
            root = parent;
        }
        root
    }

    fn alias(&mut self, left: Binding<'a>, right: Binding<'a>) {
        let left = self.find(left);
        let right = self.find(right);
        if left != right {
            self.aliases.insert(left, right);
        }
    }

    fn computed_index(call: &CallExpression<'_>) -> Option<usize> {
        let Expression::ComputedMemberExpression(member) = call.callee.without_parentheses()
        else {
            return None;
        };
        ast::array_index(ast::fold_number(&member.expression, &|_| None)?)
    }

    fn factory_slot(
        script: Script<'a>,
        call: &CallExpression<'a>,
        slot: usize,
    ) -> Option<FactoryId<'a>> {
        if Self::computed_index(call) != Some(slot) {
            return None;
        }
        let Expression::ComputedMemberExpression(member) = call.callee.without_parentheses()
        else {
            return None;
        };
        Self::factory_identity(script, &member.object)
    }

    fn factory_identity(script: Script<'a>, value: &Expression<'a>) -> Option<FactoryId<'a>> {
        match value.without_parentheses() {
            Expression::Identifier(name) => Some(FactoryId {
                root: script.binding(name.as_ref()),
                path: Vec::new(),
            }),
            Expression::StaticMemberExpression(member) => {
                let mut factory = Self::factory_identity(script, &member.object)?;
                factory.path.push(member.property.name.to_string());
                Some(factory)
            }
            Expression::ComputedMemberExpression(member) => {
                let property = ast::static_str(&member.expression)?;
                let mut factory = Self::factory_identity(script, &member.object)?;
                factory.path.push(property.to_owned());
                Some(factory)
            }
            _ => None,
        }
    }

    fn only_call(function: Callable<'a>) -> Option<&'a CallExpression<'a>> {
        let [statement] = function.body()?.statements.as_slice() else {
            return None;
        };
        match statement {
            Statement::ExpressionStatement(statement) => match &statement.expression {
                Expression::CallExpression(call) => Some(call),
                _ => None,
            },
            Statement::ReturnStatement(statement) => match &statement.argument {
                Some(Expression::CallExpression(call)) => Some(call),
                _ => None,
            },
            _ => None,
        }
    }

    fn called_function(
        script: Script<'a>,
        functions: &HashMap<SymbolId, Callable<'a>>,
        call: &CallExpression<'a>,
    ) -> Option<Callable<'a>> {
        let Expression::Identifier(callee) = call.callee.without_parentheses() else {
            return None;
        };
        let symbol = script.symbol(callee.as_ref())?;
        functions.get(&symbol).copied()
    }

    /// Records argument identity for later union. Known setters are excluded here and known
    /// encoders are excluded in finish, after all encoder bindings have been collected.
    fn record_parameter_aliases(
        &mut self,
        script: Script<'a>,
        functions: &HashMap<SymbolId, Callable<'a>>,
        call: &CallExpression<'a>,
    ) {
        let Expression::Identifier(callee) = call.callee.without_parentheses() else {
            return;
        };
        // The built-in setTimeout forwards its trailing arguments to the callback: the first
        // argument is the callback, the second is the delay, and the rest bind the callback's
        // parameters in order. Only the unresolved global setTimeout applies.
        if callee.name == "setTimeout" && script.symbol(callee.as_ref()).is_none() {
            self.record_timeout_aliases(script, functions, call);
            return;
        }
        let Some(function) = script
            .symbol(callee.as_ref())
            .and_then(|symbol| functions.get(&symbol).copied())
        else {
            return;
        };
        if Self::transparent_setter(script, functions, call).is_some() {
            return;
        }
        let callee = script.binding(callee.as_ref());
        self.map_parameters(script, function, callee, &call.arguments);
    }

    /// Maps `setTimeout(callback, delay, ...args)` pairwise to the callback's parameters.
    /// Missing parameters are undefined and surplus arguments are ignored, so no values are guessed.
    fn record_timeout_aliases(
        &mut self,
        script: Script<'a>,
        functions: &HashMap<SymbolId, Callable<'a>>,
        call: &CallExpression<'a>,
    ) {
        let Some(callback) = call.arguments.first().and_then(Argument::as_expression) else {
            return;
        };
        // A callback and a delay are required before any forwarded argument exists.
        if call.arguments.len() < 2 {
            return;
        }
        let function = Self::resolve_callback(script, functions, callback);
        let Some(function) = function else {
            return;
        };
        let arguments = &call.arguments[2..];
        // The callee binding lets finish() drop aliases that feed an encoder directly. An inline
        // callback is never a named encoder, so a placeholder global that matches nothing is safe.
        let callee = match callback.without_parentheses() {
            Expression::Identifier(reference) => script.binding(reference.as_ref()),
            _ => Binding::Global("<setTimeout callback>"),
        };
        self.map_parameters(script, function, callee, arguments);
    }

    /// Resolves a setTimeout callback expression to a callable: an identifier referencing a known
    /// function, or an inline function/arrow expression.
    fn resolve_callback(
        script: Script<'a>,
        functions: &HashMap<SymbolId, Callable<'a>>,
        callback: &Expression<'a>,
    ) -> Option<Callable<'a>> {
        match callback.without_parentheses() {
            Expression::Identifier(reference) => functions
                .get(&script.symbol(reference.as_ref())?)
                .copied(),
            Expression::FunctionExpression(function) => Some(Callable::Function(
                script.lend(function.as_ref(), oxc::ast::AstKind::as_function),
            )),
            Expression::ArrowFunctionExpression(function) => Some(Callable::Arrow(
                script.lend(
                    function.as_ref(),
                    oxc::ast::AstKind::as_arrow_function_expression,
                ),
            )),
            _ => None,
        }
    }

    /// Pushes a parameter alias for each identifier argument paired with an identifier parameter.
    fn map_parameters(
        &mut self,
        script: Script<'a>,
        function: Callable<'a>,
        callee: Binding<'a>,
        arguments: &[Argument<'a>],
    ) {
        for (parameter, outer) in function.params().items.iter().zip(arguments) {
            let BindingPattern::BindingIdentifier(parameter) = &parameter.pattern else {
                continue;
            };
            let Expression::Identifier(outer) = ast::argument_expression(outer).without_parentheses()
            else {
                continue;
            };
            self.parameter_aliases.push(ParameterAlias {
                parameter: Binding::Symbol(parameter.symbol_id()),
                argument: script.binding(outer.as_ref()),
                callee,
            });
        }
    }

    fn transparent_setter(
        script: Script<'a>,
        functions: &HashMap<SymbolId, Callable<'a>>,
        call: &CallExpression<'a>,
    ) -> Option<FactoryId<'a>> {
        let function = Self::called_function(script, functions, call)?;
        let forwarded = Self::only_call(function)?;
        let factory = Self::factory_slot(script, forwarded, 6)?;
        if forwarded.arguments.len() != function.params().items.len() {
            return None;
        }
        for (parameter, argument) in function.params().items.iter().zip(&forwarded.arguments) {
            let BindingPattern::BindingIdentifier(parameter) = &parameter.pattern else {
                return None;
            };
            let Expression::Identifier(argument) =
                ast::argument_expression(argument).without_parentheses()
            else {
                return None;
            };
            if script.symbol(argument.as_ref()) != Some(parameter.symbol_id()) {
                return None;
            }
        }
        Some(factory)
    }

    fn record_setter(
        &mut self,
        script: Script<'a>,
        functions: &HashMap<SymbolId, Callable<'a>>,
        call: &CallExpression<'a>,
        options: &Options,
    ) {
        let [object, key, value] = &call.arguments[..] else {
            return;
        };
        let Expression::Identifier(object) =
            ast::argument_expression(object).without_parentheses()
        else {
            return;
        };
        let Some(name) = ast::static_str(ast::argument_expression(key)) else {
            return;
        };
        let direct = Self::factory_slot(script, call, 6);
        let helper = direct
            .is_none()
            .then(|| Self::transparent_setter(script, functions, call))
            .flatten();
        if helper.is_some() {
            self.recognized_helpers += 1;
        }
        let Some(factory) = direct.or(helper) else {
            return;
        };
        let value = ast::argument_expression(value);
        self.writes.push(Write {
            object: script.binding(object.as_ref()),
            factory,
            name: name.to_owned(),
            field: Field::parse(
                name.to_owned(),
                script.text(value).to_owned(),
                expression::static_value(script, value, options),
            ),
            challenge: source::is_challenge_option_read(value, options),
        });
    }

    pub(super) fn record_call(
        &mut self,
        script: Script<'a>,
        functions: &HashMap<SymbolId, Callable<'a>>,
        call: &CallExpression<'a>,
        options: &Options,
    ) {
        self.observe_call(script, functions, call);
        self.record_parameter_aliases(script, functions, call);
        self.record_setter(script, functions, call, options);
    }

    pub(super) fn record_variable(
        &mut self,
        script: Script<'a>,
        functions: &HashMap<SymbolId, Callable<'a>>,
        declaration: &VariableDeclarator<'a>,
    ) {
        let Some(init) = &declaration.init else {
            return;
        };
        let BindingPattern::BindingIdentifier(object) = &declaration.id else {
            return;
        };
        if let Some(factory) = Self::creation_factory(script, functions, init) {
            self.creations
                .push((Binding::Symbol(object.symbol_id()), factory));
        }
        self.record_encoded(
            script,
            Binding::Symbol(object.symbol_id()),
            init,
        );
    }

    pub(super) fn record_assignment(
        &mut self,
        script: Script<'a>,
        functions: &HashMap<SymbolId, Callable<'a>>,
        assignment: &AssignmentExpression<'a>,
    ) {
        let AssignmentTarget::AssignmentTargetIdentifier(object) = &assignment.left else {
            return;
        };
        let target = script.binding(object.as_ref());
        if let Some(factory) = Self::creation_factory(script, functions, &assignment.right) {
            self.creations.push((target, factory));
        }
        self.record_encoded(script, target, &assignment.right);
    }

    /// Tracks the payload whose encoded result reaches a local send. Member encoder calls start
    /// the chain; identifier copies and wrappers propagate it without changing the payload identity.
    fn record_encoded(
        &mut self,
        script: Script<'a>,
        target: Binding<'a>,
        value: &Expression<'a>,
    ) {
        if let Expression::Identifier(source) = value.without_parentheses() {
            if let Some(payloads) = self
                .encoded_values
                .get(&script.binding(source.as_ref()))
                .cloned()
            {
                self.encoded_values.entry(target).or_default().extend(payloads);
                self.encoded_copies += 1;
            }
            return;
        }
        let Expression::CallExpression(call) = value.without_parentheses() else {
            return;
        };
        let Some(first) = call.arguments.first().and_then(Argument::as_expression) else {
            return;
        };
        let Expression::Identifier(source) = first.without_parentheses() else {
            return;
        };
        let source = script.binding(source.as_ref());
        if let Some(payloads) = self.encoded_values.get(&source).cloned() {
            self.encoded_values.entry(target).or_default().extend(payloads);
            self.encoded_copies += 1;
            return;
        }
        if call.callee.without_parentheses().as_member_expression().is_some()
            && !matches!(Self::computed_index(call), Some(1 | 6))
        {
            self.encoded_values.entry(target).or_default().insert(source);
            self.encoded_starts += 1;
        }
    }

    pub(super) fn consume_encoded(&mut self, script: Script<'a>, value: &Expression<'a>) {
        let Expression::Identifier(encoded) = value.without_parentheses() else {
            return;
        };
        if let Some(payloads) = self
            .encoded_values
            .get(&script.binding(encoded.as_ref()))
            .cloned()
        {
            for payload in payloads {
                self.encoder_inputs.push(payload);
                self.encoded_sends += 1;
            }
        }
    }

    fn creation_factory(
        script: Script<'a>,
        functions: &HashMap<SymbolId, Callable<'a>>,
        value: &Expression<'a>,
    ) -> Option<FactoryId<'a>> {
        let Expression::CallExpression(call) = value.without_parentheses() else {
            return None;
        };
        if !call.arguments.is_empty() {
            return None;
        }
        if let Some(factory) = Self::factory_slot(script, call, 1) {
            return Some(factory);
        }
        let function = Self::called_function(script, functions, call)?;
        if !function.params().items.is_empty() {
            return None;
        }
        Self::factory_slot(script, Self::only_call(function)?, 1)
    }

    pub(super) fn consume(&mut self, script: Script<'a>, value: &Expression<'a>) {
        if let Expression::Identifier(object) = value.without_parentheses() {
            self.encoder_inputs.push(script.binding(object.as_ref()));
        }
    }

    /// Selects only objects with a complete creation -> ordered writes -> encoder chain and a
    /// challenge-option field. Multiple qualifying objects remain ambiguous for exactly_one.
    pub(super) fn finish(
        mut self,
        encoders: &BTreeSet<Binding<'a>>,
    ) -> (Vec<Result<Vec<Field>>>, SetterDiagnostics) {
        for alias in std::mem::take(&mut self.parameter_aliases) {
            if !encoders.contains(&alias.callee) {
                self.alias(alias.parameter, alias.argument);
            }
        }
        let mut diagnostics = SetterDiagnostics {
            writes: self.writes.len(),
            creations: self.creations.len(),
            encoder_inputs: self.encoder_inputs.len(),
            aliases: self.aliases.len(),
            static_key_calls: self.static_key_calls,
            direct_static_key_calls: self.direct_static_key_calls,
            computed_static_key_calls: self.computed_static_key_calls,
            computed_zero_arg_calls: self.computed_zero_arg_calls,
            string_slot_calls: self.string_slot_calls,
            recognized_helpers: self.recognized_helpers,
            direct_bound_callees: self.direct_bound_callees,
            direct_indexed_functions: self.direct_indexed_functions,
            direct_only_call: self.direct_only_call,
            direct_only_computed: self.direct_only_computed,
            direct_only_slot6: self.direct_only_slot6,
            computed_slot6: self.computed_slot6,
            zero_slot1: self.zero_slot1,
            zero_factory_slot1: self.zero_factory_slot1,
            encoded_starts: self.encoded_starts,
            encoded_copies: self.encoded_copies,
            encoded_sends: self.encoded_sends,
            encoded_values_size: self.encoded_values.len(),
            ..Default::default()
        };
        let mut created: BTreeMap<Binding<'a>, Option<FactoryId<'a>>> = BTreeMap::new();
        for (object, factory) in std::mem::take(&mut self.creations) {
            let object = self.find(object);
            created
                .entry(object)
                // Repeated construction may merge different runtime objects; do not guess.
                .and_modify(|existing| {
                    if existing.is_some() {
                        diagnostics.merged_created_objects += 1;
                    }
                    *existing = None;
                })
                .or_insert(Some(factory));
        }
        let consumed: BTreeSet<Binding<'a>> = std::mem::take(&mut self.encoder_inputs)
            .into_iter()
            .map(|object| self.find(object))
            .collect();
        let mut grouped: BTreeMap<Binding<'a>, Vec<Write<'a>>> = BTreeMap::new();
        for write in std::mem::take(&mut self.writes) {
            let object = self.find(write.object);
            grouped.entry(object).or_default().push(write);
        }
        diagnostics.objects = grouped.len();
        diagnostics.created_objects = created.values().filter(|value| value.is_some()).count();
        diagnostics.consumed_objects = consumed.len();
        diagnostics.challenged_objects = grouped
            .values()
            .filter(|writes| writes.iter().any(|write| write.challenge))
            .count();
        diagnostics.consumed_unmatched = consumed
            .iter()
            .filter(|object| !grouped.contains_key(*object))
            .count();

        let mut templates = Vec::new();
        for (object, writes) in grouped {
            let factory = created.get(&object).and_then(|factory| factory.as_ref());
            let is_created = factory.is_some();
            let is_consumed = consumed.contains(&object);
            let challenged = writes.iter().any(|write| write.challenge);
            let factory_matches = factory.is_some_and(|factory| {
                writes.iter().all(|write| &write.factory == factory)
            });
            diagnostics.created_challenged += usize::from(is_created && challenged);
            diagnostics.consumed_challenged += usize::from(is_consumed && challenged);
            diagnostics.created_consumed += usize::from(is_created && is_consumed);
            diagnostics.created_consumed_challenged +=
                usize::from(is_created && is_consumed && challenged);
            diagnostics.factory_mismatches += usize::from(is_created && !factory_matches);
            let complete = is_created && is_consumed && challenged && factory_matches;
            diagnostics.complete_chain += usize::from(complete);

            // Last write wins, while the first occurrence keeps the original field position.
            let mut fields: BTreeMap<String, (usize, Result<Field>)> = BTreeMap::new();
            for (index, write) in writes.into_iter().enumerate() {
                if let Some((_, field)) = fields.get_mut(&write.name) {
                    *field = write.field;
                } else {
                    fields.insert(write.name, (index, write.field));
                }
            }
            let mut fields: Vec<(usize, Result<Field>)> = fields.into_values().collect();
            fields.sort_by_key(|(index, _)| *index);
            let field_count = fields.len();
            diagnostics.max_fields = diagnostics.max_fields.max(field_count);
            if is_created {
                diagnostics.created_max_fields = diagnostics.created_max_fields.max(field_count);
            }
            if is_consumed {
                diagnostics.consumed_max_fields = diagnostics.consumed_max_fields.max(field_count);
            }
            if challenged {
                diagnostics.challenged_max_fields =
                    diagnostics.challenged_max_fields.max(field_count);
            }
            diagnostics.fields_over_20 += usize::from(field_count > source::PAYLOAD_FIELDS);
            if complete && field_count > source::PAYLOAD_FIELDS {
                diagnostics.eligible += 1;
                templates.push(fields.into_iter().map(|(_, field)| field).collect());
            }
        }
        (templates, diagnostics)
    }
}
