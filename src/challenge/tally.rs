//! Recovers the tally the iframe keeps of the visitor's input events, and counts events into it
//! as the iframe's listener would.

use std::collections::{BTreeMap, BTreeSet};

use anyhow::{Context, Result, ensure};
use oxc::ast::AstKind;
use oxc::ast::ast::{
    AssignmentExpression, AssignmentTarget, BindingPattern, CallExpression, Expression, Function,
    FunctionBody, IdentifierReference, IfStatement, MemberExpression, Statement, UpdateExpression,
    VariableDeclarator,
};
use oxc::ast_visit::{Visit, walk};
use oxc::syntax::operator::{AssignmentOperator, UpdateOperator};

use crate::candidates;
use crate::challenge::expression::{self, BuiltObject, ObjectField};
use crate::js::ast::{self, Binding, Script};
use crate::js::{JsValue, Window, json};

/// Minimum number of zeroed fields used to recognize an interaction tally.
const COUNTERS: usize = 4;
/// Input event types counted by the iframe listener. Native tally updates require all mappings.
const COUNTED_EVENTS: [&str; 7] = [
    "mousemove",
    "pointermove",
    "pointerover",
    "touchstart",
    "click",
    "keydown",
    "wheel",
];

/// The tally the script keeps of the visitor's interactions.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Tally {
    pub global: String,
    pub counters: Vec<String>,
}

/// Counts input events using the iframe listener's event mapping.
#[derive(Debug)]
pub struct CounterEvents {
    /// The global holding the tally.
    pub global: String,
    /// Each counted event type, mapped to the field its branch increments.
    pub events: BTreeMap<String, String>,
    /// The field every counted event increments as well.
    pub total: String,
}

impl CounterEvents {
    pub(super) fn recover(script: Script<'_>, tally: &Tally) -> Result<Self> {
        let mut aliases = Aliases {
            script,
            global: &tally.global,
            found: BTreeSet::new(),
        };
        aliases.visit_program(script.program);
        let mut handlers = Handlers {
            script,
            aliases: &aliases.found,
            names: &tally.counters,
            events: BTreeMap::new(),
        };
        handlers.visit_program(script.program);
        let used: BTreeSet<_> = handlers.events.values().collect();
        let remaining = tally.counters.iter().filter(|name| !used.contains(name));
        let total = candidates::exactly_one(remaining, "unhandled counter")
            .context("finding the input event tally's total")?
            .clone();
        ensure!(
            handlers.events.len() == COUNTED_EVENTS.len() && used.len() == COUNTED_EVENTS.len(),
            "the input listener counts {} of the {} input events, into {} distinct counters",
            handlers.events.len(),
            COUNTED_EVENTS.len(),
            used.len()
        );
        Ok(Self {
            global: tally.global.clone(),
            events: handlers.events,
            total,
        })
    }

    /// Counts supported `events` in the tally stored on `window`. Ignores event types the
    /// iframe listener does not count.
    pub fn record(&self, window: &mut Window, events: &[&str]) -> Result<()> {
        let tally = window
            .get_mut(&self.global)
            .and_then(JsValue::as_object_mut)
            .context("iframe has no input event tally")?;
        for event in events {
            let Some(field) = self.events.get(*event) else {
                continue;
            };
            for field in [field, &self.total] {
                let count = tally
                    .get(field)
                    .and_then(JsValue::as_u64)
                    .context("input event tally is not an integer")?;
                tally.insert(field.clone(), json!(count + 1));
            }
        }
        Ok(())
    }
}

/// The locals the tally's global is copied into: `local = <namespace>.<global>`.
struct Aliases<'tally, 'a> {
    script: Script<'a>,
    global: &'tally str,
    found: BTreeSet<Binding<'a>>,
}

impl<'a> Visit<'a> for Aliases<'_, 'a> {
    fn visit_assignment_expression(&mut self, assignment: &AssignmentExpression<'a>) {
        if let AssignmentTarget::AssignmentTargetIdentifier(local) = &assignment.left
            && let Some(member) = assignment.right.as_member_expression()
            && ast::member_str(member) == Some(self.global)
        {
            self.found.insert(self.script.binding(local));
        }
        walk::walk_assignment_expression(self, assignment);
    }

    fn visit_variable_declarator(&mut self, variable: &VariableDeclarator<'a>) {
        if let BindingPattern::BindingIdentifier(local) = &variable.id
            && let Some(member) = variable
                .init
                .as_ref()
                .and_then(Expression::as_member_expression)
            && ast::member_str(member) == Some(self.global)
        {
            self.found.insert(Binding::Symbol(local.symbol_id()));
        }
        walk::walk_variable_declarator(self, variable);
    }
}

/// The tally fields incremented through an alias: `<alias>.<field>++`.
struct Updates<'tally, 'a> {
    script: Script<'a>,
    aliases: &'tally BTreeSet<Binding<'a>>,
    names: &'tally [String],
    found: BTreeSet<String>,
}

impl<'a> Visit<'a> for Updates<'_, 'a> {
    fn visit_update_expression(&mut self, update: &UpdateExpression<'a>) {
        if update.operator == UpdateOperator::Increment
            && let Some(member) = update.argument.as_member_expression()
            && let Expression::Identifier(object) = member.object()
            && self.aliases.contains(&self.script.binding(object))
            && let Some(field) = ast::member_str(member)
            && self.names.iter().any(|name| name == field)
        {
            self.found.insert(field.to_owned());
        }
        walk::walk_update_expression(self, update);
    }
}

/// Maps each individually tested event type to the counter incremented by its branch.
struct Handlers<'tally, 'a> {
    script: Script<'a>,
    aliases: &'tally BTreeSet<Binding<'a>>,
    names: &'tally [String],
    events: BTreeMap<String, String>,
}

impl<'a> Visit<'a> for Handlers<'_, 'a> {
    fn visit_if_statement(&mut self, branch: &IfStatement<'a>) {
        let events = ast::string_literals(|literals| literals.visit_expression(&branch.test))
            .into_iter()
            .filter(|text| COUNTED_EVENTS.contains(&text.as_str()));
        let mut updates = Updates {
            script: self.script,
            aliases: self.aliases,
            names: self.names,
            found: BTreeSet::new(),
        };
        updates.visit_statement(&branch.consequent);
        if let Ok(event) = candidates::exactly_one(events, "event type")
            && let Ok(field) = candidates::exactly_one(updates.found, "incremented field")
        {
            self.events.insert(event, field);
        }
        walk::walk_if_statement(self, branch);
    }
}

/// Finds the first interaction tally published as `<namespace>.<global> = {...}`. Accepts
/// direct assignment, assignment through a local, or a proven zero-argument object builder.
pub(super) fn published_tally<'a>(script: Script<'a>, body: &FunctionBody<'a>) -> Option<Tally> {
    let mut built: Vec<BuiltObject> = Vec::new();
    for assignment in expression::assignments(body) {
        if expression::track(script, &mut built, assignment) {
            continue;
        }
        let counters = match &assignment.right {
            Expression::Identifier(ident) => {
                let local = script.binding(ident);
                built
                    .iter()
                    .rfind(|object| object.local == local)
                    .and_then(|object| zeroed(&object.fields))
            }
            Expression::CallExpression(call)
                if assignment.operator == AssignmentOperator::Assign =>
            {
                builder_counters(script, call)
            }
            right => expression::object_fields(right).as_deref().and_then(zeroed),
        };
        if let Some(member) = assignment.left.as_member_expression()
            && let Some(global) = ast::ident_property(member)
            && let Some(counters) = counters
        {
            return Some(Tally {
                global: global.to_owned(),
                counters,
            });
        }
    }
    None
}

/// Recovers a local object created by a realm's `[1]()` factory and zeroed through its `[6]`
/// setter. Only proven inert helper initialization and aliases may precede the factory.
fn builder_counters<'a>(script: Script<'a>, call: &CallExpression<'a>) -> Option<Vec<String>> {
    let builder = declared_builder(script, call)?;
    let body = builder.body.as_deref()?;
    let (returned, statements) = body.statements.split_last()?;
    let Statement::ReturnStatement(returned) = returned else {
        return None;
    };
    let Expression::Identifier(returned) = returned.argument.as_ref()? else {
        return None;
    };
    let returned = script.binding(returned);
    let mut locals = BTreeSet::new();
    let mut helpers = BTreeMap::new();
    let mut sealed_helpers = BTreeSet::new();
    let mut aliases = BTreeSet::new();
    let mut built: Option<BuiltObject> = None;
    for (index, statement) in statements.iter().enumerate() {
        match statement {
            Statement::VariableDeclaration(declaration) => {
                for variable in &declaration.declarations {
                    if variable.init.is_some() {
                        return None;
                    }
                    let BindingPattern::BindingIdentifier(local) = &variable.id else {
                        return None;
                    };
                    locals.insert(Binding::Symbol(local.symbol_id()));
                }
            }
            Statement::ExpressionStatement(statement) => match &statement.expression {
                Expression::AssignmentExpression(assignment) => {
                    if built.is_some() {
                        return None;
                    }
                    if let Some(local) = factory_object(script, assignment) {
                        if !locals.contains(&local) {
                            return None;
                        }
                        let prefix: BTreeSet<_> = helpers
                            .keys()
                            .copied()
                            .chain(aliases.iter().copied())
                            .collect();
                        if prefix.contains(&local) {
                            return None;
                        }
                        let mut uses = BindingUses {
                            script,
                            bindings: &prefix,
                            found: false,
                        };
                        uses.visit_expression(&assignment.right);
                        for later in &body.statements[index + 1..] {
                            uses.visit_statement(later);
                        }
                        if uses.found {
                            return None;
                        }
                        built = Some(BuiltObject {
                            local,
                            fields: Vec::new(),
                        });
                    } else {
                        inert_prefix(
                            script,
                            assignment,
                            &locals,
                            &mut helpers,
                            &mut sealed_helpers,
                            &mut aliases,
                        )?;
                    }
                }
                Expression::CallExpression(call) => {
                    let setter = direct_property_setter(script, call)?;
                    if !matches!(
                        setter.value,
                        Expression::NumericLiteral(number) if number.value == 0.0
                    ) {
                        return None;
                    }
                    let object = built
                        .as_mut()
                        .filter(|object| object.local == setter.target)?;
                    match object
                        .fields
                        .iter_mut()
                        .find(|field| field.key == setter.name)
                    {
                        Some(field) => field.value = setter.value,
                        None => object.fields.push(ObjectField {
                            key: setter.name,
                            value: setter.value,
                        }),
                    }
                }
                _ => return None,
            },
            _ => return None,
        }
    }
    let built = built?;
    if built.local != returned {
        return None;
    }
    zeroed(&built.fields)
}

/// Accepts an empty helper object, a relay function property, or an unused alias of one. These
/// writes affect only fresh local helpers, never the tally being returned.
fn inert_prefix<'a>(
    script: Script<'a>,
    assignment: &AssignmentExpression<'a>,
    locals: &BTreeSet<Binding<'a>>,
    helpers: &mut BTreeMap<Binding<'a>, BTreeSet<String>>,
    sealed: &mut BTreeSet<Binding<'a>>,
    aliases: &mut BTreeSet<Binding<'a>>,
) -> Option<()> {
    if assignment.operator != AssignmentOperator::Assign {
        return None;
    }
    if let AssignmentTarget::AssignmentTargetIdentifier(local) = &assignment.left
        && let Expression::ObjectExpression(object) = &assignment.right
        && object.properties.is_empty()
    {
        let local = script.binding(local);
        if !locals.contains(&local) || helpers.contains_key(&local) || aliases.contains(&local) {
            return None;
        }
        helpers.insert(local, BTreeSet::new());
        return Some(());
    }
    if let AssignmentTarget::AssignmentTargetIdentifier(alias) = &assignment.left
        && let Some(member) = assignment.right.as_member_expression()
        && let Expression::Identifier(object) = member.object()
    {
        let object = script.binding(object);
        let key = ast::member_str(member)?;
        let alias = script.binding(alias);
        if !locals.contains(&alias) || helpers.contains_key(&alias) || aliases.contains(&alias) {
            return None;
        }
        if !helpers
            .get(&object)
            .is_some_and(|fields| fields.contains(key))
        {
            return None;
        }
        aliases.insert(alias);
        sealed.insert(object);
        return Some(());
    }
    let member = assignment.left.as_member_expression()?;
    let Expression::Identifier(object) = member.object() else {
        return None;
    };
    let object = script.binding(object);
    if sealed.contains(&object) {
        return None;
    }
    let fields = helpers.get_mut(&object)?;
    let key = ast::member_str(member)?;
    if key == "__proto__" {
        return None;
    }
    let Expression::FunctionExpression(function) = &assignment.right else {
        return None;
    };
    if !inert_helper(script, function) {
        return None;
    }
    fields.insert(key.to_owned());
    Some(())
}

/// Matches a function that only returns its first parameter called with the remaining parameters.
fn inert_helper(script: Script<'_>, function: &Function<'_>) -> bool {
    if function.r#async
        || function.generator
        || function.params.rest.is_some()
        || function.params.items.is_empty()
    {
        return false;
    }
    let Some(body) = function.body.as_deref() else {
        return false;
    };
    let [Statement::ReturnStatement(returned)] = &body.statements[..] else {
        return false;
    };
    let Some(Expression::CallExpression(call)) = returned.argument.as_ref() else {
        return false;
    };
    let Some(callee) = function.params.items.first() else {
        return false;
    };
    let Some(callee) = callee.pattern.get_binding_identifier() else {
        return false;
    };
    if !script.refers_to(&call.callee, callee.symbol_id())
        || call.arguments.len() + 1 != function.params.items.len()
    {
        return false;
    }
    function
        .params
        .items
        .iter()
        .skip(1)
        .zip(&call.arguments)
        .all(|(parameter, argument)| {
            parameter
                .pattern
                .get_binding_identifier()
                .is_some_and(|parameter| {
                    argument
                        .as_expression()
                        .is_some_and(|argument| script.refers_to(argument, parameter.symbol_id()))
                })
        })
}

/// Finds reads of prefix bindings in the factory or the tally data flow that follows it.
struct BindingUses<'bindings, 'a> {
    script: Script<'a>,
    bindings: &'bindings BTreeSet<Binding<'a>>,
    found: bool,
}

impl<'a> Visit<'a> for BindingUses<'_, 'a> {
    fn visit_identifier_reference(&mut self, identifier: &IdentifierReference<'a>) {
        if self.bindings.contains(&self.script.binding(identifier)) {
            self.found = true;
        }
    }
}

/// Resolves a direct call to a declared function with no call arguments or declared parameters.
fn declared_builder<'a>(script: Script<'a>, call: &CallExpression<'a>) -> Option<&'a Function<'a>> {
    if !call.arguments.is_empty() {
        return None;
    }
    let Expression::Identifier(callee) = &call.callee else {
        return None;
    };
    let symbol = script.symbol(callee)?;
    let node = script.scoping.symbol_declaration(symbol);
    let AstKind::Function(function) = script.nodes.kind(node) else {
        return None;
    };
    (function.is_declaration()
        && !function.r#async
        && !function.generator
        && function.params.items.is_empty()
        && function.params.rest.is_none())
    .then_some(function)
}

/// Matches `local = <realm>[1]()` for a local binding.
fn factory_object<'a>(
    script: Script<'a>,
    assignment: &AssignmentExpression<'a>,
) -> Option<Binding<'a>> {
    if assignment.operator != AssignmentOperator::Assign {
        return None;
    }
    let AssignmentTarget::AssignmentTargetIdentifier(local) = &assignment.left else {
        return None;
    };
    let Expression::CallExpression(call) = &assignment.right else {
        return None;
    };
    if !call.arguments.is_empty() || !indexed_callee(call, 1.0) {
        return None;
    }
    let local = script.binding(local);
    matches!(local, Binding::Symbol(_)).then_some(local)
}

struct PropertySetter<'a> {
    target: Binding<'a>,
    name: &'a str,
    value: &'a Expression<'a>,
}

/// Matches a direct `<realm>[6](target, name, value)` call with three ordinary arguments.
fn direct_property_setter<'a>(
    script: Script<'a>,
    call: &'a CallExpression<'a>,
) -> Option<PropertySetter<'a>> {
    if !indexed_callee(call, 6.0) {
        return None;
    }
    let [target, name, value] = &call.arguments[..] else {
        return None;
    };
    let (Some(target), Some(name), Some(value)) = (
        target.as_expression(),
        name.as_expression(),
        value.as_expression(),
    ) else {
        return None;
    };
    let Expression::Identifier(target) = target else {
        return None;
    };
    Some(PropertySetter {
        target: script.binding(target),
        name: ast::static_str(name)?,
        value,
    })
}

fn indexed_callee(call: &CallExpression<'_>, index: f64) -> bool {
    matches!(
        call.callee.as_member_expression(),
        Some(MemberExpression::ComputedMemberExpression(member))
            if ast::number(&member.expression) == Some(index)
                && inert_callee_object(&member.object)
    )
}

/// Accepts identifier/member chains without calls, assignments, sequences, or other evaluation
/// effects in the callee object.
fn inert_callee_object(expression: &Expression<'_>) -> bool {
    match expression {
        Expression::Identifier(_) => true,
        Expression::StaticMemberExpression(member) => inert_callee_object(&member.object),
        Expression::ComputedMemberExpression(member) => {
            ast::static_str(&member.expression).is_some() && inert_callee_object(&member.object)
        }
        Expression::ParenthesizedExpression(parenthesized) => {
            inert_callee_object(&parenthesized.expression)
        }
        _ => false,
    }
}

/// Returns counter names when there are enough fields and every value starts at zero.
fn zeroed(fields: &[ObjectField<'_, '_>]) -> Option<Vec<String>> {
    if fields.len() < COUNTERS {
        return None;
    }
    fields
        .iter()
        .map(|field| {
            matches!(field.value, Expression::NumericLiteral(number) if number.value == 0.0)
                .then(|| field.key.to_owned())
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::challenge::state::ScriptState;

    fn setter_built_tally_source() -> &'static str {
        r#"
            function Hlb_0() {
                sj._1cf5f9073f20a805eea0ce56 = Mo();
            }
            function Mo() {
                var DJ_0_5;
                DJ_0_5 = sj._337a18a17c78f6344557ebad[1]();
                sj._337a18a17c78f6344557ebad[6](DJ_0_5, `_7f6ce4fccb0573b8c94792b9`, 0);
                sj._337a18a17c78f6344557ebad[6](DJ_0_5, `_e7bb412bf0c8ef7bb1b477ea`, 0);
                sj._337a18a17c78f6344557ebad[6](DJ_0_5, `_23bb8856b565db7b2024d2ab`, 0);
                sj._337a18a17c78f6344557ebad[6](DJ_0_5, `_361bedd6ec5dd82514b46102`, 0);
                sj._337a18a17c78f6344557ebad[6](DJ_0_5, `_06cc20b65e3c3031cb831a9b`, 0);
                sj._337a18a17c78f6344557ebad[6](DJ_0_5, `_5fefd666f44e15b3497f80aa`, 0);
                sj._337a18a17c78f6344557ebad[6](DJ_0_5, `_de5404760ea064794d455285`, 0);
                sj._337a18a17c78f6344557ebad[6](DJ_0_5, `_ee716d0797025f1a59dac614`, 0);
                return DJ_0_5;
            }"#
    }

    #[test]
    fn recovers_an_indexed_setter_built_tally_published_by_a_caller() {
        let script = ScriptState::from_javascript(setter_built_tally_source()).unwrap();
        assert_eq!(
            script.counters,
            Some(Tally {
                global: "_1cf5f9073f20a805eea0ce56".into(),
                counters: [
                    "_7f6ce4fccb0573b8c94792b9",
                    "_e7bb412bf0c8ef7bb1b477ea",
                    "_23bb8856b565db7b2024d2ab",
                    "_361bedd6ec5dd82514b46102",
                    "_06cc20b65e3c3031cb831a9b",
                    "_5fefd666f44e15b3497f80aa",
                    "_de5404760ea064794d455285",
                    "_ee716d0797025f1a59dac614",
                ]
                .map(str::to_owned)
                .to_vec(),
            })
        );
    }

    #[test]
    fn ignores_setter_builders_with_unproven_data_flow() {
        let valid = setter_built_tally_source();
        let wrong_forwarding = format!(
            "{} function set(target, name, value) {{ return sj._337a18a17c78f6344557ebad[6](target, value, name); }}",
            valid.replace("sj._337a18a17c78f6344557ebad[6](", "set(")
        );
        let invalid = [
            valid.replace(
                "sj._1cf5f9073f20a805eea0ce56 = Mo();",
                "sj._1cf5f9073f20a805eea0ce56 = Mo(1);",
            ),
            valid.replace("function Mo()", "function Mo(unused)"),
            valid.replace("function Mo()", "async function Mo()"),
            valid.replace("function Mo()", "function* Mo()"),
            valid.replace("return DJ_0_5;", "sideEffect(); return DJ_0_5;"),
            valid.replace("[1]()", "[1](1)"),
            format!("var DJ_0_5; {}", valid.replace("var DJ_0_5;", "")),
            valid.replace(
                "sj._337a18a17c78f6344557ebad[1]()",
                "(sideEffect(), sj._337a18a17c78f6344557ebad)[1]()",
            ),
            valid.replace("sj._337a18a17c78f6344557ebad[1]()", "getRealm()[1]()"),
            valid.replacen(
                "sj._337a18a17c78f6344557ebad[6]",
                "(sideEffect(), sj._337a18a17c78f6344557ebad)[6]",
                1,
            ),
            valid.replacen(", 0);", ", 1);", 1),
            valid.replace("return DJ_0_5;", "return other;"),
            valid.replace(
                "return DJ_0_5;",
                "DJ_0_5 = sj._337a18a17c78f6344557ebad[1](); return DJ_0_5;",
            ),
            wrong_forwarding,
        ];
        for source in invalid {
            let script = ScriptState::from_javascript(&source).unwrap();
            assert_eq!(script.counters, None, "{source}");
        }
    }

    fn inert_prefix_tally_source() -> &'static str {
        r#"
            function publish() {
                TV_39._5bef2c87dcf1d33705e20471 = Fq();
            }
            function Fq() {
                var Iv_0;
                var IN;
                var G0;
                var Ga;
                var It;
                IN = {};
                IN._0xf4f5 = function(GF, GW, GM, GI) {
                    return GF(GW, GM, GI);
                };
                Iv_0 = IN._0xf4f5;
                G0 = {};
                G0._0x66c6 = function(Gq, GF, GW, GM) {
                    return Gq(GF, GW, GM);
                };
                Ga = G0._0x66c6;
                It = TV_39._cbb0bec5a0fdda8544268600[1]();
                TV_39._cbb0bec5a0fdda8544268600[6](It, `_66924a746bc3fff207b2f39e`, 0);
                TV_39._cbb0bec5a0fdda8544268600[6](It, `_e758658378994a701263958a`, 0);
                TV_39._cbb0bec5a0fdda8544268600[6](It, `_13018d2fae7f451b1302f64f`, 0);
                TV_39._cbb0bec5a0fdda8544268600[6](It, `_7c571bc1e25eaa5ead63eb7b`, 0);
                TV_39._cbb0bec5a0fdda8544268600[6](It, `_2099d878c8752e083da56bec`, 0);
                TV_39._cbb0bec5a0fdda8544268600[6](It, `_4c4e297f447250c3ecb790b1`, 0);
                TV_39._cbb0bec5a0fdda8544268600[6](It, `_18d40768c09432f1e11cbb99`, 0);
                TV_39._cbb0bec5a0fdda8544268600[6](It, `_9674ee0b275d5ae2488718c7`, 0);
                return It;
            }"#
    }

    #[test]
    fn recovers_an_inert_prefixed_tally_published_by_a_caller() {
        let script = ScriptState::from_javascript(inert_prefix_tally_source()).unwrap();
        assert_eq!(
            script.counters,
            Some(Tally {
                global: "_5bef2c87dcf1d33705e20471".into(),
                counters: [
                    "_66924a746bc3fff207b2f39e",
                    "_e758658378994a701263958a",
                    "_13018d2fae7f451b1302f64f",
                    "_7c571bc1e25eaa5ead63eb7b",
                    "_2099d878c8752e083da56bec",
                    "_4c4e297f447250c3ecb790b1",
                    "_18d40768c09432f1e11cbb99",
                    "_9674ee0b275d5ae2488718c7",
                ]
                .map(str::to_owned)
                .to_vec(),
            })
        );
    }

    #[test]
    fn ignores_prefixes_that_affect_the_returned_tally() {
        let valid = inert_prefix_tally_source();
        let invalid = [
            valid.replacen("IN = {};", "IN = makeHelper();", 1),
            valid.replacen(
                "IN._0xf4f5 = function(GF, GW, GM, GI) {",
                "IN._0xf4f5 = makeHelper(); function unused(GF, GW, GM, GI) {",
                1,
            ),
            valid.replacen(
                "return GF(GW, GM, GI);",
                "sideEffect(); return GF(GW, GM, GI);",
                1,
            ),
            valid.replace(
                "It = TV_39._cbb0bec5a0fdda8544268600[1]();",
                "It = Iv_0[1]();",
            ),
            valid.replacen("TV_39._cbb0bec5a0fdda8544268600[6](It,", "Ga[6](It,", 1),
            valid.replace("return It;", "return Iv_0;"),
            valid.replacen(
                "TV_39._cbb0bec5a0fdda8544268600[6](It,",
                "It.modified = 1; TV_39._cbb0bec5a0fdda8544268600[6](It,",
                1,
            ),
            valid.replace("[1]()", "[1](1)"),
            valid.replace("return It;", "return other;"),
        ];
        for source in invalid {
            let script = ScriptState::from_javascript(&source).unwrap();
            assert_eq!(script.counters, None, "{source}");
        }
    }
}
