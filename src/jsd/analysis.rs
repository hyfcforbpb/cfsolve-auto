//! Static analysis of a JSD `main.js` build. No JavaScript is executed.

use std::collections::BTreeSet;

use anyhow::{Context, Result, ensure};
use oxc::ast::AstKind;
use oxc::ast::ast::{CallExpression, Expression, Function, FunctionBody, Statement};
use oxc::ast_visit::{Visit, walk};
use oxc::syntax::operator::{AssignmentOperator, BinaryOperator};

use crate::candidates;
use crate::js::ast::{self, ParsedScript, Script};

/// Values and collection behavior recovered from a JSD script.
#[derive(Clone, Debug, PartialEq)]
pub struct MainAnalysis {
    pub alphabet: String,
    pub variant: String,
    pub build: String,
    pub version: String,
    /// Same-origin path with `{build}`, `{version}`, and `{ray}` placeholders.
    pub oneshot_path: String,
    pub collection: CollectionConfig,
}

/// The clean-frame and request behavior the native runtime must reproduce.
#[derive(Clone, Debug, PartialEq)]
pub struct CollectionConfig {
    pub encoder: String,
    pub collector: String,
    pub roots: Vec<String>,
    pub enumerates_prototypes: bool,
    pub includes_own_property_names: bool,
    pub removes_iframe: bool,
    pub request_fields: Vec<String>,
    pub minimum_interval_seconds: u32,
    pub freshness_seconds: u32,
    pub timeout_ms: u32,
}

impl MainAnalysis {
    /// Deobfuscates and analyzes one script, failing closed on missing or conflicting behavior.
    pub fn parse(source: &str) -> Result<Self> {
        let deobfuscated = crate::deobfuscate::deobfuscate(source.to_owned())
            .context("deobfuscating JSD main.js")?;
        ensure!(
            deobfuscated.unconverged.is_none(),
            "JSD main.js deobfuscation did not converge"
        );
        let parsed = ParsedScript::parse("JSD main.js", &deobfuscated.text)?;
        analyze(parsed.script())
    }
}

fn analyze(script: Script<'_>) -> Result<MainAnalysis> {
    let variant = read_variant(script)?;
    let alphabet = candidates::exactly_one(
        alphabet_literals(script)
            .into_iter()
            .filter_map(|alphabet| {
                let prefix = alphabet.get(..64)?;
                let unique = prefix.bytes().collect::<BTreeSet<_>>();
                (unique.len() == 64 && prefix.bytes().all(|byte| byte.is_ascii_graphic()))
                    .then(|| prefix.to_owned())
            }),
        "JSD 64-character alphabet prefix",
    )?;
    let oneshot = candidates::exactly_one(
        script.nodes.iter().filter_map(|node| {
            let AstKind::CallExpression(call) = node.kind() else {
                return None;
            };
            let member = call.callee.as_member_expression()?;
            if ast::member_str(member) != Some("open")
                || ast::static_str(call.arguments.first()?.as_expression()?) != Some("POST")
            {
                return None;
            }
            oneshot_path(script, call.arguments.get(1)?.as_expression()?, &variant)
        }),
        "JSD oneshot path",
    )?;
    let build = oneshot.build.clone();
    let version = oneshot.version.clone();
    let collector = find_collector(script)?;
    let collection = read_collection(script, collector, oneshot.function)?;
    Ok(MainAnalysis {
        alphabet,
        variant,
        build,
        version,
        oneshot_path: oneshot.path,
        collection,
    })
}

fn read_variant(script: Script<'_>) -> Result<String> {
    candidates::exactly_one(
        script.nodes.iter().filter_map(|node| {
            let AstKind::AssignmentExpression(assignment) = node.kind() else {
                return None;
            };
            let member = assignment.left.as_member_expression()?;
            let Expression::ObjectExpression(options) = &assignment.right else {
                return None;
            };
            if ast::member_str(member)? != "_cf_chl_opt" {
                return None;
            }
            let key = script.nodes.iter().find_map(|node| {
                let AstKind::StaticMemberExpression(property) = node.kind() else {
                    return None;
                };
                let object = property.object.as_member_expression()?;
                (ast::member_str(object) == Some("_cf_chl_opt"))
                    .then_some(property.property.name.as_str())
            })?;
            ast::key_values(options)
                .find(|property| ast::static_key_str(&property.key, property.computed) == Some(key))
                .and_then(|property| ast::static_str(&property.value))
                .map(str::to_owned)
        }),
        "JSD variant",
    )
}

fn alphabet_literals(script: Script<'_>) -> BTreeSet<String> {
    script
        .nodes
        .iter()
        .filter_map(|node| {
            let AstKind::StaticMemberExpression(member) = node.kind() else {
                return None;
            };
            if member.property.name != "charAt" {
                return None;
            }
            let object = resolve_static_expression(script, &member.object, 0)?;
            ast::static_str(object).map(str::to_owned)
        })
        .collect()
}

fn oneshot_path<'a>(
    script: Script<'a>,
    expression: &'a Expression<'a>,
    variant: &str,
) -> Option<Oneshot<'a>> {
    let expression = resolve_static_expression(script, expression, 0)?;
    let mut segments = Vec::new();
    flatten_addition(expression, &mut segments);
    let mut path = String::new();
    let mut ray = false;
    for segment in segments {
        let segment = resolve_static_expression(script, segment, 0).unwrap_or(segment);
        if let Some(text) = ast::static_str(segment) {
            path.push_str(text);
            continue;
        }
        if is_ray(segment) {
            path.push_str("{ray}");
            ray = true;
            continue;
        }
        if is_variant(segment) {
            path.push_str(variant);
            continue;
        }
        if is_origin(segment) {
            continue;
        }
        return None;
    }
    let (prefix, rest) = path.split_once("/jsd/oneshot/")?;
    let (raw_build, rest) = rest.split_once('/')?;
    let (raw_version, suffix) = rest.split_once('/')?;
    if raw_build.is_empty()
        || raw_version.is_empty()
        || suffix != "{ray}"
        || !ray
        || !prefix.starts_with("/cdn-cgi/challenge-platform/")
    {
        return None;
    }
    let function = enclosing_function(script, expression)?;
    Some(Oneshot {
        path: format!("{prefix}/jsd/oneshot/{{build}}/{{version}}/{{ray}}"),
        build: raw_build.to_owned(),
        version: raw_version.to_owned(),
        function,
    })
}

fn resolve_static_expression<'a>(
    script: Script<'a>,
    expression: &'a Expression<'a>,
    depth: usize,
) -> Option<&'a Expression<'a>> {
    if depth > 8 {
        return None;
    }
    let Expression::Identifier(reference) = expression else {
        if let Expression::SequenceExpression(sequence) = expression {
            return sequence
                .expressions
                .last()
                .and_then(|last| resolve_static_expression(script, last, depth + 1));
        }
        return Some(expression);
    };
    let symbol = script.symbol(reference)?;
    let declaration = script.scoping.symbol_declaration(symbol);
    let init = match script.nodes.get_node(declaration).kind() {
        AstKind::VariableDeclarator(variable) => {
            if let Some(init) = &variable.init {
                init
            } else {
                let writes = script
                    .scoping
                    .get_resolved_references(symbol)
                    .filter(|reference| reference.is_write())
                    .collect::<Vec<_>>();
                let [write] = writes.as_slice() else {
                    return None;
                };
                let node = script.nodes.get_node(write.node_id());
                let AstKind::AssignmentExpression(assignment) =
                    script.nodes.parent_node(node.id()).kind()
                else {
                    return None;
                };
                &assignment.right
            }
        }
        _ => return None,
    };
    if std::ptr::eq(init, expression) {
        return None;
    }
    resolve_static_expression(script, init, depth + 1)
}

struct Oneshot<'a> {
    path: String,
    build: String,
    version: String,
    function: &'a Function<'a>,
}

fn is_variant(expression: &Expression<'_>) -> bool {
    let Some(member) = expression.as_member_expression() else {
        return false;
    };
    let Some(options) = member.object().as_member_expression() else {
        return false;
    };
    ast::member_str(options) == Some("_cf_chl_opt")
}

fn is_ray(expression: &Expression<'_>) -> bool {
    expression
        .as_member_expression()
        .is_some_and(|member| ast::member_str(member) == Some("r"))
}

fn is_origin(expression: &Expression<'_>) -> bool {
    matches!(expression, Expression::CallExpression(call)
        if call.arguments.len() == 1
            && matches!(call.arguments[0].as_expression(), Some(Expression::StaticMemberExpression(member))
                if member.property.name == "location"))
}

fn flatten_addition<'b, 'a>(expression: &'b Expression<'a>, output: &mut Vec<&'b Expression<'a>>) {
    if let Expression::BinaryExpression(binary) = expression
        && binary.operator == BinaryOperator::Addition
    {
        flatten_addition(&binary.left, output);
        flatten_addition(&binary.right, output);
    } else {
        output.push(expression);
    }
}

fn enclosing_function<'a>(
    script: Script<'a>,
    expression: &Expression<'a>,
) -> Option<&'a Function<'a>> {
    let mut node = script.nodes.get_node(expression.node_id());
    loop {
        if matches!(node.kind(), AstKind::Program(_)) {
            return None;
        }
        let parent = script.nodes.parent_node(node.id());
        if parent.id() == node.id() {
            return None;
        }
        node = parent;
        if let AstKind::Function(function) = node.kind() {
            return Some(function);
        }
    }
}

fn find_collector<'a>(script: Script<'a>) -> Result<&'a Function<'a>> {
    candidates::exactly_one(
        script.functions().filter(|function| {
            let Some(body) = &function.body else {
                return false;
            };
            let mut probe = CollectorProbe::default();
            probe.visit_function_body(body);
            probe.creates_iframe && probe.removes_iframe && probe.roots == ["", "n.", "d."]
        }),
        "JSD clean-frame collector",
    )
}

#[derive(Default)]
struct CollectorProbe {
    creates_iframe: bool,
    removes_iframe: bool,
    roots: Vec<String>,
}

impl<'a> Visit<'a> for CollectorProbe {
    fn visit_function(&mut self, _function: &Function<'a>, _flags: oxc::syntax::scope::ScopeFlags) {
    }

    fn visit_arrow_function_expression(
        &mut self,
        _function: &oxc::ast::ast::ArrowFunctionExpression<'a>,
    ) {
    }

    fn visit_call_expression(&mut self, call: &oxc::ast::ast::CallExpression<'a>) {
        if let Some(member) = call.callee.as_member_expression() {
            match ast::member_str(member) {
                Some("createElement")
                    if call
                        .arguments
                        .first()
                        .and_then(|a| a.as_expression())
                        .and_then(ast::static_str)
                        == Some("iframe") =>
                {
                    self.creates_iframe = true
                }
                Some("removeChild") => self.removes_iframe = true,
                _ => {}
            }
        }
        if call.arguments.len() >= 4
            && let Some(root) = call
                .arguments
                .get(2)
                .and_then(|argument| argument.as_expression())
                .and_then(ast::static_str)
        {
            self.roots.push(root.to_owned());
        }
        walk::walk_call_expression(self, call);
    }
}

fn read_collection(
    script: Script<'_>,
    collector: &Function<'_>,
    sender: &Function<'_>,
) -> Result<CollectionConfig> {
    let body = collector
        .body
        .as_ref()
        .context("JSD collector has no body")?;
    let mut probe = CollectorProbe::default();
    probe.visit_function_body(body);
    let roots = probe.roots;
    ensure!(
        roots == ["", "n.", "d."],
        "unsupported JSD collection roots: {roots:?}"
    );
    let encoder = find_encoder(script, sender)?;
    let sender_body = sender.body.as_ref().context("JSD sender has no body")?;
    let request_fields = request_fields(sender_body)?;
    let timeout_ms = number_assignment(sender_body, "timeout")?;
    let minimum_interval_seconds = interval_minimum(script)?;
    let freshness_seconds = freshness_limit(script)?;
    Ok(CollectionConfig {
        encoder,
        collector: function_name(script, collector)?,
        roots,
        enumerates_prototypes: has_method(script, collector, "getPrototypeOf"),
        includes_own_property_names: has_method(script, collector, "getOwnPropertyNames"),
        removes_iframe: has_direct_method(body, "removeChild"),
        request_fields,
        minimum_interval_seconds,
        freshness_seconds,
        timeout_ms,
    })
}

fn collect_calls<'a>(
    script: Script<'a>,
    function: &Function<'a>,
    output: &mut Vec<&'a CallExpression<'a>>,
) {
    struct Calls<'s, 'b, 'a> {
        script: Script<'a>,
        output: &'s mut Vec<&'b CallExpression<'a>>,
    }
    impl<'b, 'a> Visit<'a> for Calls<'_, 'b, 'a> {
        fn visit_call_expression(&mut self, call: &CallExpression<'a>) {
            self.output
                .push(self.script.lend(call, AstKind::as_call_expression));
            walk::walk_call_expression(self, call);
        }
    }
    if let Some(body) = &function.body {
        Calls { script, output }.visit_function_body(body);
    }
}

fn find_encoder(script: Script<'_>, sender: &Function<'_>) -> Result<String> {
    let mut sender_calls = Vec::new();
    collect_calls(script, sender, &mut sender_calls);
    sender_calls.extend(script.nodes.iter().filter_map(|node| {
        let AstKind::CallExpression(call) = node.kind() else {
            return None;
        };
        Some(call)
    }));
    let encoder = candidates::exactly_one(
        script.functions().filter(|function| {
            let Some(body) = &function.body else {
                return false;
            };
            let mut literals = BTreeSet::new();
            LiteralVisitor(&mut literals).visit_function_body(body);
            if !literals.contains("253") {
                return false;
            }
            let Some(id) = &function.id else {
                return false;
            };
            let called_by_sender = sender_calls.iter().any(|call| {
                if script.text(*call).contains(id.name.as_str()) {
                    return true;
                }
                let Expression::StaticMemberExpression(member) = &call.callee else {
                    return false;
                };
                let Some(Expression::ObjectExpression(object)) = resolve_static_expression(script, &member.object, 0) else {
                    return false;
                };
                ast::key_values(object).any(|property| {
                    ast::static_key_str(&property.key, property.computed) == Some(member.property.name.as_str())
                        && matches!(&property.value, Expression::Identifier(reference) if script.symbol(reference) == Some(id.symbol_id()))
                })
            });
            if !called_by_sender {
                return false;
            }
            let mut calls = Vec::new();
            collect_calls(script, function, &mut calls);
            calls.iter().any(|call| {
                called_function(script, call).is_some_and(|mask| {
                    if mask.body.is_none() {
                        return false;
                    }
                    let mut mask_calls = Vec::new();
                    collect_calls(script, mask, &mut mask_calls);
                    mask_calls.iter().any(|call| {
                        called_function(script, call).is_some_and(|seed| {
                            seed.body.as_ref().is_some_and(|body| {
                                let mut literals = BTreeSet::new();
                                LiteralVisitor(&mut literals).visit_function_body(body);
                                literals.contains("2166136261")
                            })
                        })
                    })
                })
            })
        }),
        "JSD encoder referenced by the sender",
    )?;
    function_name(script, encoder)
}

fn called_function<'a>(script: Script<'a>, call: &CallExpression<'a>) -> Option<&'a Function<'a>> {
    let Expression::Identifier(reference) = &call.callee else {
        return None;
    };
    let symbol = script.symbol(reference)?;
    let declaration = script.scoping.symbol_declaration(symbol);
    match script.nodes.get_node(declaration).kind() {
        AstKind::Function(function) => Some(function),
        AstKind::VariableDeclarator(variable) => match variable.init.as_ref()? {
            Expression::FunctionExpression(function) => Some(function),
            Expression::ArrowFunctionExpression(function) => script
                .nodes
                .get_node(function.body.node_id())
                .kind()
                .as_function(),
            _ => None,
        },
        _ => None,
    }
}

struct LiteralVisitor<'s>(&'s mut BTreeSet<String>);
impl<'a> Visit<'a> for LiteralVisitor<'_> {
    fn visit_function(&mut self, _function: &Function<'a>, _flags: oxc::syntax::scope::ScopeFlags) {
    }

    fn visit_arrow_function_expression(
        &mut self,
        _function: &oxc::ast::ast::ArrowFunctionExpression<'a>,
    ) {
    }

    fn visit_numeric_literal(&mut self, literal: &oxc::ast::ast::NumericLiteral<'a>) {
        self.0.insert(literal.value.to_string());
    }
}

fn function_name(script: Script<'_>, function: &Function<'_>) -> Result<String> {
    if let Some(id) = &function.id {
        return Ok(id.name.to_string());
    }
    script
        .named_functions()
        .into_iter()
        .find_map(|(binding, candidate)| {
            std::ptr::eq(candidate, function).then(|| script.name(binding).to_owned())
        })
        .context("JSD function has no binding name")
}

fn request_fields(body: &FunctionBody<'_>) -> Result<Vec<String>> {
    struct Objects(Vec<Vec<String>>);
    impl<'a> Visit<'a> for Objects {
        fn visit_object_expression(&mut self, object: &oxc::ast::ast::ObjectExpression<'a>) {
            let fields = ast::key_values(object)
                .filter_map(|property| ast::static_key_str(&property.key, property.computed))
                .filter(|key| ["t", "lhr", "api", "c", "payload"].contains(key))
                .map(str::to_owned)
                .collect::<Vec<_>>();
            if fields
                .iter()
                .map(String::as_str)
                .eq(["t", "lhr", "api", "c", "payload"])
            {
                self.0.push(fields);
            }
            walk::walk_object_expression(self, object);
        }
    }
    let mut objects = Objects(Vec::new());
    objects.visit_function_body(body);
    let mut discovered = candidates::exactly_one(objects.0, "JSD request object")?;
    struct Fields(Vec<String>);
    impl<'a> Visit<'a> for Fields {
        fn visit_assignment_expression(
            &mut self,
            assignment: &oxc::ast::ast::AssignmentExpression<'a>,
        ) {
            if assignment.operator == AssignmentOperator::Assign
                && let Some(member) = assignment.left.as_member_expression()
                && let Some(key) = ast::member_str(member)
                && ["t", "lhr", "api", "c", "payload", "u", "ut"].contains(&key)
            {
                self.0.push(key.to_owned());
            }
            walk::walk_assignment_expression(self, assignment);
        }
    }
    let mut fields = Fields(Vec::new());
    fields.visit_function_body(body);
    discovered.extend(fields.0);
    ensure!(
        discovered
            .iter()
            .map(String::as_str)
            .eq(["t", "lhr", "api", "c", "payload", "u", "ut"]),
        "JSD request fields are incomplete: {discovered:?}"
    );
    Ok(discovered)
}

fn number_assignment(body: &FunctionBody<'_>, property: &str) -> Result<u32> {
    let mut numbers = Vec::new();
    for statement in &body.statements {
        if let Statement::ExpressionStatement(statement) = statement
            && let Expression::AssignmentExpression(assignment) = &statement.expression
            && let Some(member) = assignment.left.as_member_expression()
            && ast::member_str(member) == Some(property)
            && let Some(number) = ast::number(&assignment.right)
        {
            numbers.push(number as u32);
        }
    }
    candidates::exactly_one(numbers, "JSD XHR timeout")
}

fn interval_minimum(script: Script<'_>) -> Result<u32> {
    candidates::exactly_one(
        script.functions().filter_map(|function| {
            let body = function.body.as_ref()?;
            let text = script.text(body.as_ref());
            if !text.contains("typeof") || !text.contains("number") {
                return None;
            }
            let mut numbers = Vec::new();
            struct Numbers<'s>(&'s mut Vec<u32>);
            impl<'a> Visit<'a> for Numbers<'_> {
                fn visit_binary_expression(
                    &mut self,
                    binary: &oxc::ast::ast::BinaryExpression<'a>,
                ) {
                    if matches!(
                        binary.operator,
                        BinaryOperator::GreaterThan | BinaryOperator::GreaterEqualThan
                    ) && matches!(&binary.left, Expression::Identifier(_))
                        && let Some(number) = ast::number(&binary.right)
                        && number >= 1.0
                        && number.fract() == 0.0
                    {
                        self.0.push(number as u32);
                    }
                    walk::walk_binary_expression(self, binary);
                }
            }
            Numbers(&mut numbers).visit_function_body(body);
            (numbers.len() == 1).then(|| numbers[0])
        }),
        "JSD interval minimum",
    )
}

fn freshness_limit(script: Script<'_>) -> Result<u32> {
    candidates::exactly_one(
        script.nodes.iter().filter_map(|node| {
            let AstKind::BinaryExpression(binary) = node.kind() else {
                return None;
            };
            if binary.operator != BinaryOperator::GreaterThan {
                return None;
            }
            let Expression::BinaryExpression(elapsed) = &binary.left else {
                return None;
            };
            if elapsed.operator != BinaryOperator::Subtraction {
                return None;
            }
            let number = ast::number(&binary.right)?;
            (number >= 1.0 && number.fract() == 0.0).then_some(number as u32)
        }),
        "JSD freshness limit",
    )
}

fn has_method(script: Script<'_>, collector: &Function<'_>, method: &str) -> bool {
    fn visit(script: Script<'_>, function: &Function<'_>, method: &str, depth: usize) -> bool {
        if depth > 8 {
            return false;
        }
        if function
            .body
            .as_ref()
            .is_some_and(|body| has_direct_method(body, method))
        {
            return true;
        }
        if let Some(body) = &function.body {
            for statement in &body.statements {
                if let Statement::FunctionDeclaration(local) = statement
                    && visit(script, local, method, depth + 1)
                {
                    return true;
                }
            }
        }
        let mut calls = Vec::new();
        collect_calls(script, function, &mut calls);
        calls.iter().any(|call| {
            called_function(script, call)
                .or_else(|| assigned_property_function(script, call))
                .is_some_and(|function| visit(script, function, method, depth + 1))
        })
    }
    visit(script, collector, method, 0)
}

fn assigned_property_function<'a>(
    script: Script<'a>,
    call: &CallExpression<'a>,
) -> Option<&'a Function<'a>> {
    let property = match &call.callee {
        Expression::Identifier(reference) => reference.name.as_str(),
        Expression::StaticMemberExpression(member) => member.property.name.as_str(),
        Expression::ComputedMemberExpression(member) => ast::static_str(&member.expression)?,
        _ => return None,
    };
    script.nodes.iter().find_map(|node| {
        let AstKind::AssignmentExpression(assignment) = node.kind() else {
            return None;
        };
        let member = assignment.left.as_member_expression()?;
        if ast::member_str(member)? != property {
            return None;
        }
        let Expression::FunctionExpression(function) = &assignment.right else {
            return None;
        };
        Some(function.as_ref())
    })
}

fn has_direct_method(body: &FunctionBody<'_>, method: &str) -> bool {
    struct Probe<'s> {
        method: &'s str,
        found: bool,
    }
    impl<'a> Visit<'a> for Probe<'_> {
        fn visit_call_expression(&mut self, call: &oxc::ast::ast::CallExpression<'a>) {
            if call.callee.as_member_expression().and_then(ast::member_str) == Some(self.method) {
                self.found = true;
            }
            walk::walk_call_expression(self, call);
        }
    }
    let mut probe = Probe {
        method,
        found: false,
    };
    probe.visit_function_body(body);
    probe.found
}

#[cfg(test)]
mod tests {
    use super::*;

    const MAIN: &str = include_str!("../../tests/fixtures/jsd/main.js");
    const ALPHABET: &str = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz+/";
    const BUILD: &str = "fixture-build";
    const VERSION: &str = "fixture-version";

    #[test]
    fn extracts_the_synthetic_main_without_hardcoding_its_build() {
        let analysis = MainAnalysis::parse(MAIN).unwrap();
        assert_eq!(analysis.alphabet, ALPHABET);
        assert_eq!(analysis.variant, "b");
        assert_eq!(analysis.build, BUILD);
        assert_eq!(analysis.version, VERSION);
        assert_eq!(
            analysis.oneshot_path,
            "/cdn-cgi/challenge-platform/h/b/jsd/oneshot/{build}/{version}/{ray}"
        );
        assert_eq!(analysis.collection.encoder, "encodePayload");
        assert_eq!(analysis.collection.collector, "collectProfile");
        assert_eq!(analysis.collection.roots, ["", "n.", "d."]);
        assert!(analysis.collection.enumerates_prototypes);
        assert!(analysis.collection.includes_own_property_names);
        assert!(analysis.collection.removes_iframe);
        assert_eq!(
            analysis.collection.request_fields,
            ["t", "lhr", "api", "c", "payload", "u", "ut"]
        );
        assert_eq!(analysis.collection.minimum_interval_seconds, 30);
        assert_eq!(analysis.collection.freshness_seconds, 3600);
        assert_eq!(analysis.collection.timeout_ms, 5000);
    }

    #[test]
    fn reads_changed_constants_and_names_from_a_synthetic_build() {
        let replacement = "ZYXWVUTSRQPONMLKJIHGFEDCBAzyxwvutsrqponmlkjihgfedcba9876543210$*";
        let source = MAIN
            .replace(ALPHABET, replacement)
            .replace(BUILD, "different-build")
            .replace(VERSION, "different-version")
            .replace("collectProfile", "renamedCollector")
            .replace("encodePayload", "renamedEncoder");
        let analysis = MainAnalysis::parse(&source).unwrap();
        assert_eq!(analysis.alphabet, replacement);
        assert_eq!(analysis.build, "different-build");
        assert_eq!(analysis.version, "different-version");
        assert_eq!(analysis.collection.collector, "renamedCollector");
        assert_eq!(analysis.collection.encoder, "renamedEncoder");
    }

    #[test]
    fn rejects_scripts_without_a_unique_oneshot_request() {
        let error = MainAnalysis::parse("const alphabet = 'not a JSD script';").unwrap_err();
        assert!(format!("{error:#}").contains("JSD"));
    }

    #[test]
    fn rejects_top_level_oneshot_open_within_a_bounded_time() {
        let source = r#"
            window._cf_chl_opt = { cv: "b" };
            const alphabet = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz+/";
            alphabet.charAt(0);
            xhr.open(
                "POST",
                "/cdn-cgi/challenge-platform/h/"
                    + window._cf_chl_opt.cv
                    + "/jsd/oneshot/build/version/"
                    + window._cf_chl_opt.r
            );
        "#;
        let (sender, receiver) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let result = MainAnalysis::parse(source)
                .map(|_| ())
                .map_err(|error| format!("{error:#}"));
            let _ = sender.send(result);
        });

        let error = receiver
            .recv_timeout(std::time::Duration::from_secs(2))
            .expect("top-level open(POST) analysis did not terminate")
            .expect_err("top-level open(POST) must not produce a sender");
        assert!(
            error.contains("JSD oneshot path"),
            "analysis failed before reaching the oneshot path: {error}"
        );
    }
}
