//! Recovers payload templates built through a VM factory and property setters.
//!
//! Object identity comes from creation, not from a setter's name. Transparent forwarding helpers
//! preserve that identity across functions; encoder/setter calls deliberately do not create
//! aliases, so unrelated payloads cannot merge merely because they share a helper.

use std::collections::{BTreeMap, BTreeSet, HashMap};

use anyhow::Result;
use oxc::ast::ast::{
    AssignmentExpression, AssignmentTarget, BindingPattern, CallExpression, Expression, Function,
    Statement, VariableDeclarator,
};

use crate::challenge::payload::Field;
use crate::challenge::{expression, source};
use crate::js::ast::{self, Binding, Script};
use crate::js::Options;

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

/// Setter writes and data-flow edges collected while Components visits reachable code.
#[derive(Default)]
pub(super) struct SetterTemplates<'a> {
    aliases: HashMap<Binding<'a>, Binding<'a>>,
    writes: Vec<Write<'a>>,
    creations: Vec<(Binding<'a>, FactoryId<'a>)>,
    encoder_inputs: Vec<Binding<'a>>,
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
}

impl SetterDiagnostics {
    pub(super) fn shape_text(&self) -> String {
        format!(
            "template_shapes=writes:{},creations:{},encoder_inputs:{},aliases:{},objects:{},created_objects:{},consumed_objects:{},challenged_objects:{},eligible:{},literal:{},candidates:{},static_key_calls:{},direct_static_key_calls:{},computed_static_key_calls:{},computed_zero_arg_calls:{},string_slot_calls:{},recognized_helpers:{},direct_bound_callees:{},direct_indexed_functions:{},direct_only_call:{},direct_only_computed:{},direct_only_slot6:{},computed_slot6:{},zero_slot1:{},zero_factory_slot1:{}",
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
        )
    }
}

impl<'a> SetterTemplates<'a> {
    fn observe_call(
        &mut self,
        script: Script<'a>,
        functions: &HashMap<oxc::semantic::SymbolId, &'a Function<'a>>,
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

    fn only_call<'body, 'ast>(
        function: &'body Function<'ast>,
    ) -> Option<&'body CallExpression<'ast>> {
        let [statement] = function.body.as_deref()?.statements.as_slice() else {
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
        functions: &HashMap<oxc::semantic::SymbolId, &'a Function<'a>>,
        call: &CallExpression<'a>,
    ) -> Option<&'a Function<'a>> {
        let Expression::Identifier(callee) = call.callee.without_parentheses() else {
            return None;
        };
        let symbol = script.symbol(callee.as_ref())?;
        functions.get(&symbol).copied()
    }

    fn is_forwarder(script: Script<'_>, function: &Function<'_>) -> bool {
        let Some(forwarded) = Self::only_call(function) else {
            return false;
        };
        if !matches!(forwarded.callee.without_parentheses(), Expression::Identifier(_))
            || forwarded.arguments.len() != function.params.items.len()
        {
            return false;
        }
        function.params.items.iter().zip(&forwarded.arguments).all(
            |(parameter, argument)| {
                let BindingPattern::BindingIdentifier(parameter) = &parameter.pattern else {
                    return false;
                };
                let Expression::Identifier(argument) =
                    ast::argument_expression(argument).without_parentheses()
                else {
                    return false;
                };
                script.symbol(argument.as_ref()) == Some(parameter.symbol_id())
            },
        )
    }

    /// Aliases only when the caller or callee is a one-call forwarder. Setters and encoders do
    /// not merge otherwise-distinct objects merely because they share a helper.
    fn forward_aliases(
        &mut self,
        script: Script<'a>,
        functions: &HashMap<oxc::semantic::SymbolId, &'a Function<'a>>,
        call: &CallExpression<'a>,
        caller: Option<&Function<'a>>,
    ) {
        let Some(function) = Self::called_function(script, functions, call) else {
            return;
        };
        if !Self::is_forwarder(script, function)
            && !caller.is_some_and(|caller| Self::is_forwarder(script, caller))
        {
            return;
        }
        for (parameter, outer) in function.params.items.iter().zip(&call.arguments) {
            let BindingPattern::BindingIdentifier(parameter) = &parameter.pattern else {
                continue;
            };
            let Expression::Identifier(outer) = ast::argument_expression(outer).without_parentheses()
            else {
                continue;
            };
            self.alias(
                Binding::Symbol(parameter.symbol_id()),
                script.binding(outer.as_ref()),
            );
        }
    }

    fn transparent_setter(
        script: Script<'a>,
        functions: &HashMap<oxc::semantic::SymbolId, &'a Function<'a>>,
        call: &CallExpression<'a>,
    ) -> Option<FactoryId<'a>> {
        let function = Self::called_function(script, functions, call)?;
        let forwarded = Self::only_call(function)?;
        let factory = Self::factory_slot(script, forwarded, 6)?;
        if forwarded.arguments.len() != function.params.items.len() {
            return None;
        }
        for (parameter, argument) in function.params.items.iter().zip(&forwarded.arguments) {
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
        functions: &HashMap<oxc::semantic::SymbolId, &'a Function<'a>>,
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
        functions: &HashMap<oxc::semantic::SymbolId, &'a Function<'a>>,
        call: &CallExpression<'a>,
        options: &Options,
        caller: Option<&Function<'a>>,
    ) {
        self.observe_call(script, functions, call);
        self.forward_aliases(script, functions, call, caller);
        self.record_setter(script, functions, call, options);
    }

    pub(super) fn record_variable(
        &mut self,
        script: Script<'a>,
        functions: &HashMap<oxc::semantic::SymbolId, &'a Function<'a>>,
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
    }

    pub(super) fn record_assignment(
        &mut self,
        script: Script<'a>,
        functions: &HashMap<oxc::semantic::SymbolId, &'a Function<'a>>,
        assignment: &AssignmentExpression<'a>,
    ) {
        let AssignmentTarget::AssignmentTargetIdentifier(object) = &assignment.left else {
            return;
        };
        if let Some(factory) = Self::creation_factory(script, functions, &assignment.right) {
            self.creations.push((script.binding(object.as_ref()), factory));
        }
    }

    fn creation_factory(
        script: Script<'a>,
        functions: &HashMap<oxc::semantic::SymbolId, &'a Function<'a>>,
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
        if !function.params.items.is_empty() {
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
    pub(super) fn finish(mut self) -> (Vec<Result<Vec<Field>>>, SetterDiagnostics) {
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
            ..Default::default()
        };
        let mut created: BTreeMap<Binding<'a>, Option<FactoryId<'a>>> = BTreeMap::new();
        for (object, factory) in std::mem::take(&mut self.creations) {
            let object = self.find(object);
            created
                .entry(object)
                // Repeated construction may merge different runtime objects; do not guess.
                .and_modify(|existing| *existing = None)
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

        let mut templates = Vec::new();
        for (object, writes) in grouped {
            let Some(Some(factory)) = created.get(&object) else {
                continue;
            };
            if !consumed.contains(&object) || !writes.iter().any(|write| write.challenge) {
                continue;
            }
            if writes
                .iter()
                .any(|write| &write.factory != factory)
            {
                continue;
            }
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
            if fields.len() > source::PAYLOAD_FIELDS {
                diagnostics.eligible += 1;
                templates.push(fields.into_iter().map(|(_, field)| field).collect());
            }
        }
        (templates, diagnostics)
    }
}
