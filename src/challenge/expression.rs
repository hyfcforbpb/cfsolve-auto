//! AST helpers for challenge-script expressions: `_cf_chl_opt` reads and writes, padded build
//! hashes, objects built in a block, and expressions used to construct options and payloads.

use anyhow::{Context, Result, bail, ensure};
use oxc::ast::ast::{
    ArrayExpressionElement, AssignmentExpression, AssignmentTarget, BinaryExpression, Expression,
    FunctionBody, MemberExpression, Statement,
};
use oxc::ast::AstKind;
use oxc::semantic::SymbolId;
use oxc::syntax::operator::{BinaryOperator, LogicalOperator, UnaryOperator};

use crate::js::ast::{self, Binding, Script};
use crate::js::{self, JsValue, Options, Window};
use crate::vm;

/// Resolves a string through immutable local bindings and their `name || (name = "literal")`
/// caches. Globals, dynamic values, and bindings with another write have no static string.
fn static_alias_str<'a>(script: Script<'a>, expression: &Expression<'a>) -> Option<&'a str> {
    fn cached_value<'a>(
        script: Script<'a>,
        reference: &oxc::ast::ast::IdentifierReference<'a>,
        depth: usize,
    ) -> Option<&'a str> {
        let symbol = script.symbol(reference)?;
        let declaration = script.scoping.symbol_declaration(symbol);
        let AstKind::VariableDeclarator(declarator) = script.nodes.kind(declaration) else {
            return None;
        };
        if declarator.init.is_some() {
            return None;
        }
        let mut found = None;
        for write in script
            .scoping
            .get_resolved_references(symbol)
            .filter(|reference| reference.is_write())
        {
            let node = script.nodes.get_node(write.node_id());
            let AstKind::AssignmentExpression(assignment) =
                script.nodes.parent_node(node.id()).kind()
            else {
                return None;
            };
            if assignment.operator != oxc::syntax::operator::AssignmentOperator::Assign
                || !matches!(
                    &assignment.left,
                    AssignmentTarget::AssignmentTargetIdentifier(name)
                        if script.symbol(name) == Some(symbol)
                )
            {
                return None;
            }
            let value = resolve(script, &assignment.right, depth - 1)?;
            if found.is_some_and(|found| found != value) {
                return None;
            }
            found = Some(value);
        }
        found
    }

    fn resolve<'a>(
        script: Script<'a>,
        expression: &Expression<'a>,
        depth: usize,
    ) -> Option<&'a str> {
        if depth == 0 {
            return None;
        }
        match expression.without_parentheses() {
            Expression::Identifier(reference) => {
                let value = vm::immutable_value(script, script.symbol(reference)?)?;
                if std::ptr::eq(
                    value.without_parentheses(),
                    expression.without_parentheses(),
                ) {
                    return None;
                }
                resolve(script, value, depth - 1)
            }
            Expression::LogicalExpression(logical) if logical.operator == LogicalOperator::Or => {
                let Expression::Identifier(left) = logical.left.without_parentheses() else {
                    return None;
                };
                let symbol = script.symbol(left)?;
                let value = vm::immutable_value(script, symbol);
                if let Expression::AssignmentExpression(assignment) =
                    logical.right.without_parentheses()
                {
                    if assignment.operator != oxc::syntax::operator::AssignmentOperator::Assign
                        || !matches!(
                            &assignment.left,
                            AssignmentTarget::AssignmentTargetIdentifier(right)
                                if script.symbol(right) == Some(symbol)
                        )
                    {
                        return None;
                    }
                } else if value.is_none_or(|value| {
                    !std::ptr::eq(value.without_parentheses(), expression.without_parentheses())
                }) && cached_value(script, left, depth) != resolve(script, &logical.right, depth - 1)
                {
                    return None;
                }
                let right = logical.right.without_parentheses();
                let right = match right {
                    Expression::AssignmentExpression(assignment) => &assignment.right,
                    expression => expression,
                };
                resolve(script, right, depth - 1)
            }
            expression => ast::static_str(expression),
        }
    }
    resolve(script, expression, 16)
}

/// Evaluates a single-return accessor with its argument substituted for its parameter. This
/// recognizes static accessor composition without executing arbitrary functions.
fn inline_accessor<'a>(
    script: Script<'a>,
    call: &'a oxc::ast::ast::CallExpression<'a>,
    options: &Options,
    globals: &Window,
    depth: usize,
) -> Option<Option<JsValue>> {
    fn accessor<'a>(
        script: Script<'a>,
        call: &'a oxc::ast::ast::CallExpression<'a>,
    ) -> Option<(SymbolId, &'a Expression<'a>, &'a Expression<'a>)> {
        let callee = ast::direct_callee(call)?;
        let [argument] = call.arguments.as_slice() else {
            return None;
        };
        let Expression::FunctionExpression(function) =
            vm::immutable_value(script, script.symbol(callee)?)?.without_parentheses()
        else {
            return None;
        };
        if function.r#async
            || function.generator
            || function.params.rest.is_some()
            || function.params.items.len() != 1
        {
            return None;
        }
        let parameter = &function.params.items[0];
        if parameter.initializer.is_some() {
            return None;
        }
        let oxc::ast::ast::BindingPattern::BindingIdentifier(parameter) = &parameter.pattern else {
            return None;
        };
        let body = function.body.as_ref()?;
        let [Statement::ReturnStatement(returned)] = body.statements.as_slice() else {
            return None;
        };
        if !body.directives.is_empty() {
            return None;
        }
        Some((
            parameter.symbol_id(),
            returned.argument.as_ref()?,
            argument.as_expression()?,
        ))
    }
    fn substitute<'a>(
        script: Script<'a>,
        expression: &Expression<'a>,
        parameter: SymbolId,
        argument: &Expression<'a>,
        options: &Options,
        globals: &Window,
        depth: usize,
    ) -> Option<Option<JsValue>> {
        if depth == 0 {
            return None;
        }
        if is_options(script, expression) {
            return Some(Some(JsValue::from(options.clone())));
        }
        match expression.without_parentheses() {
            Expression::Identifier(reference) if script.symbol(reference) == Some(parameter) => {
                evaluate_at_depth(script, argument, options, globals, depth - 1).ok()
            }
            Expression::StaticMemberExpression(member) => {
                let object = substitute(script, &member.object, parameter, argument, options, globals, depth - 1)??;
                match object {
                    JsValue::Object(object) => Some(object.get(member.property.name.as_str()).cloned()),
                    _ => None,
                }
            }
            Expression::ComputedMemberExpression(member) => {
                let object = substitute(script, &member.object, parameter, argument, options, globals, depth - 1)??;
                let key = static_alias_str(script, &member.expression)?;
                match object {
                    JsValue::Object(object) => Some(object.get(key).cloned()),
                    _ => None,
                }
            }
            Expression::ParenthesizedExpression(parenthesized) => substitute(
                script,
                &parenthesized.expression,
                parameter,
                argument,
                options,
                globals,
                depth - 1,
            ),
            Expression::CallExpression(call) => {
                let (parameter, returned, argument) = accessor(script, call)?;
                substitute(script, returned, parameter, argument, options, globals, depth - 1)
            }
            _ => None,
        }
    }
    let (parameter, returned, argument) = accessor(script, call)?;
    substitute(script, returned, parameter, argument, options, globals, depth)
}

/// Resolves a direct property name or a computed property whose key is a proven static alias.
#[must_use]
pub(crate) fn member_str<'a>(script: Script<'a>, member: &MemberExpression<'a>) -> Option<&'a str> {
    match member {
        MemberExpression::ComputedMemberExpression(member) => {
            static_alias_str(script, &member.expression)
        }
        _ => ast::member_str(member),
    }
}

/// Reads the build hash from `"0…0" + <number>.toString(16)`. The zero literal sets the
/// hexadecimal width. Requires an integer literal that fits without truncation; accepts any
/// numeric base and ignores surrounding parentheses.
#[must_use]
pub(crate) fn padded_build(sum: &BinaryExpression<'_>) -> Option<String> {
    let zeros = ast::static_str(&sum.left)?;
    let Expression::CallExpression(call) = sum.right.without_parentheses() else {
        return None;
    };
    let member = call.callee.without_parentheses().as_member_expression()?;
    let (Expression::NumericLiteral(number), [radix]) =
        (member.object().without_parentheses(), &call.arguments[..])
    else {
        return None;
    };
    let padded = sum.operator == BinaryOperator::Addition
        && !zeros.is_empty()
        && zeros.bytes().all(|byte| byte == b'0');
    let hexadecimal = ast::member_str(member) == Some("toString")
        && radix.as_expression().and_then(ast::index_literal) == Some(16);
    let (number, width) = (number.value, zeros.len());
    // For padding wider than sixteen hex digits, the `u64` range limits the value.
    let limit = 16f64.powi(i32::try_from(width).ok()?).min(2f64.powi(64));
    (padded && hexadecimal && number.fract() == 0.0 && (0.0..limit).contains(&number))
        .then(|| format!("{:0width$x}", number as u64))
}

/// Resolves a static expression in `script` using known options (see [`evaluate`]). Unknown
/// options have no static value.
#[must_use]
pub(crate) fn static_value(
    script: Script<'_>,
    expression: &Expression<'_>,
    options: &Options,
) -> Option<JsValue> {
    evaluate(script, expression, options, &Window::new()).ok()?
}

/// The `_cf_chl_opt` property read by `<global>._cf_chl_opt.<name>`.
#[must_use]
pub(crate) fn option_key<'a>(script: Script<'a>, expression: &Expression<'a>) -> Option<&'a str> {
    options_member(script, expression.as_member_expression()?)
}

pub(crate) fn direct_option_key<'a>(expression: &Expression<'a>) -> Option<&'a str> {
    let member = expression.as_member_expression()?;
    ast::member_str(member).filter(|_| {
        member
            .object()
            .as_member_expression()
            .is_some_and(|member| ast::member_str(member) == Some("_cf_chl_opt"))
    })
}

/// The option assigned by `_cf_chl_opt.<name> = ...`.
#[must_use]
pub(crate) fn option_assignment<'a>(
    script: Script<'a>,
    target: &AssignmentTarget<'a>,
) -> Option<&'a str> {
    options_member(script, target.as_member_expression()?)
}

/// The option `member` names, if it is a property of `_cf_chl_opt`.
fn options_member<'a>(script: Script<'a>, member: &MemberExpression<'a>) -> Option<&'a str> {
    member_str(script, member).filter(|_| is_options(script, member.object()))
}

/// Returns the assignment contained in an expression statement.
pub(crate) fn assignment<'b, 'a>(
    statement: &'b Statement<'a>,
) -> Option<&'b AssignmentExpression<'a>> {
    match statement {
        Statement::ExpressionStatement(statement) => match &statement.expression {
            Expression::AssignmentExpression(assignment) => Some(assignment),
            _ => None,
        },
        _ => None,
    }
}

/// Finds standalone assignment statements in `body`.
pub(crate) fn assignments<'b, 'a>(
    body: &'b FunctionBody<'a>,
) -> impl Iterator<Item = &'b AssignmentExpression<'a>> {
    body.statements.iter().filter_map(assignment)
}

/// An object held by a local variable in a block.
pub(crate) struct BuiltObject<'b, 'a> {
    pub local: Binding<'a>,
    pub fields: Vec<ObjectField<'b, 'a>>,
}

/// One field of an object, as `key: value` or `<local>.<key> = <value>`.
pub(crate) struct ObjectField<'b, 'a> {
    pub key: &'a str,
    pub value: &'b Expression<'a>,
}

/// Records an object assigned to a local, or a property write to one, in `built`. Returns
/// whether it matched. The deobfuscator may emit a literal, or an empty object followed by
/// property writes.
pub(crate) fn track<'b, 'a>(
    script: Script<'a>,
    built: &mut Vec<BuiltObject<'b, 'a>>,
    assignment: &'b AssignmentExpression<'a>,
) -> bool {
    let value = &assignment.right;
    if let AssignmentTarget::AssignmentTargetIdentifier(local) = &assignment.left {
        let Some(fields) = object_fields(value) else {
            return false;
        };
        built.push(BuiltObject {
            local: script.binding(local),
            fields,
        });
        return true;
    }
    let Some(member) = assignment.left.as_member_expression() else {
        return false;
    };
    let Expression::Identifier(object) = member.object() else {
        return false;
    };
    let object = script.binding(object);
    let target = built.iter_mut().rfind(|target| target.local == object);
    let (Some(key), Some(target)) = (ast::member_str(member), target) else {
        return false;
    };
    match target.fields.iter_mut().find(|field| field.key == key) {
        Some(field) => field.value = value,
        None => target.fields.push(ObjectField { key, value }),
    }
    true
}

/// The fields of an object literal whose keys are all names.
pub(crate) fn object_fields<'b, 'a>(
    expression: &'b Expression<'a>,
) -> Option<Vec<ObjectField<'b, 'a>>> {
    let Expression::ObjectExpression(object) = expression else {
        return None;
    };
    let fields = object.properties.iter().map(|property| {
        let property = ast::key_value(property)?;
        Some(ObjectField {
            key: ast::key_str(&property.key, property.computed)?,
            value: &property.value,
        })
    });
    fields.collect()
}

/// Evaluates expressions in `script` used to build options and payloads. Supports literals,
/// `undefined`, arrays, objects, `!`, `||`, `+`, `-`, `===`, `!==`, and `JSON.stringify`. Reads
/// options from `<global>._cf_chl_opt.<key>` and globals from `<global>.<key>`, including getters
/// called without arguments.
///
/// Objects keep static properties and omit callbacks, matching `JSON.stringify`. `None`
/// represents `undefined`. Unsupported expressions return errors.
pub(crate) fn evaluate(
    script: Script<'_>,
    expression: &Expression<'_>,
    options: &Options,
    globals: &Window,
) -> Result<Option<JsValue>> {
    evaluate_at_depth(script, expression, options, globals, 32)
}

fn evaluate_at_depth(
    script: Script<'_>,
    expression: &Expression<'_>,
    options: &Options,
    globals: &Window,
    depth: usize,
) -> Result<Option<JsValue>> {
    ensure!(depth > 0, "static expression nesting is too deep");
    let evaluate = |expression: &Expression<'_>| {
        evaluate_at_depth(script, expression, options, globals, depth - 1)
    };
    Ok(match expression {
        Expression::ParenthesizedExpression(paren) => evaluate(&paren.expression)?,
        Expression::StringLiteral(_) | Expression::TemplateLiteral(_) => Some(JsValue::from(
            ast::static_str(expression).context("unsupported template or string literal")?,
        )),
        Expression::NumericLiteral(number) => Some(JsValue::Number(number.value)),
        Expression::BooleanLiteral(value) => Some(JsValue::Bool(value.value)),
        Expression::NullLiteral(_) => Some(JsValue::Null),
        Expression::Identifier(_) if script.is_global(expression, "undefined") => None,
        Expression::Identifier(reference) => evaluate(
            vm::immutable_value(
                script,
                script.symbol(reference).context("unsupported expression")?,
            )
            .context("dynamic identifier")?,
        )?,
        // `JSON.stringify` writes an undefined element as `null`.
        Expression::ArrayExpression(array) => {
            let mut elements = Vec::with_capacity(array.elements.len());
            for element in &array.elements {
                let element = match element {
                    ArrayExpressionElement::Elision(_) => bail!("unsupported array hole"),
                    ArrayExpressionElement::SpreadElement(_) => bail!("unsupported spread element"),
                    element => element.to_expression(),
                };
                elements.push(evaluate(element)?.unwrap_or(JsValue::Null));
            }
            Some(JsValue::Array(elements))
        }
        Expression::ObjectExpression(object) => Some(JsValue::Object(
            ast::key_values(object)
                .filter_map(|property| {
                    let value = evaluate(&property.value).ok()??;
                    Some((
                        ast::key_str(&property.key, property.computed)?.to_owned(),
                        value,
                    ))
                })
                .collect(),
        )),
        // `!x` is always a boolean; an unset option is `undefined`, so falsy.
        Expression::UnaryExpression(unary) if unary.operator == UnaryOperator::LogicalNot => Some(
            JsValue::Bool(!evaluate(&unary.argument)?.as_ref().is_some_and(js::truthy)),
        ),
        Expression::LogicalExpression(logical) => {
            if logical.operator == LogicalOperator::Or
                && let Some(value) = static_alias_str(script, expression)
            {
                return Ok(Some(JsValue::String(value.to_owned())));
            }
            let left = evaluate(&logical.left)?;
            match logical.operator {
                // The right-hand side runs only when the left is falsy.
                LogicalOperator::Or if left.as_ref().is_some_and(js::truthy) => left,
                LogicalOperator::Or => evaluate(&logical.right)?,
                operator => bail!("unsupported operator {}", operator.as_str()),
            }
        }
        Expression::BinaryExpression(binary) => {
            let left = evaluate(&binary.left)?;
            match binary.operator {
                BinaryOperator::Subtraction => Some(JsValue::Number(
                    js::number(left.as_ref()) - js::number(evaluate(&binary.right)?.as_ref()),
                )),
                BinaryOperator::Addition => {
                    let right = evaluate(&binary.right)?;
                    // Strings, arrays, and objects trigger string concatenation; other values
                    // use numeric addition.
                    let textual = |value: Option<&JsValue>| {
                        matches!(
                            value,
                            Some(JsValue::String(_) | JsValue::Array(_) | JsValue::Object(_))
                        )
                    };
                    let (left, right) = (left.as_ref(), right.as_ref());
                    Some(if textual(left) || textual(right) {
                        JsValue::String(format!("{}{}", js::string(left), js::string(right)))
                    } else {
                        JsValue::Number(js::number(left) + js::number(right))
                    })
                }
                BinaryOperator::StrictEquality | BinaryOperator::StrictInequality => {
                    let [left, right] = [left, evaluate(&binary.right)?]
                        .map(|value| value.unwrap_or(JsValue::Undefined));
                    // `JsValue` equality implements `===` for primitive values. Copies of
                    // objects have no identity to compare.
                    let object =
                        |value: &JsValue| matches!(value, JsValue::Array(_) | JsValue::Object(_));
                    ensure!(
                        !object(&left) || !object(&right),
                        "unsupported identity comparison of an object"
                    );
                    Some(JsValue::Bool(
                        (left == right) == (binary.operator == BinaryOperator::StrictEquality),
                    ))
                }
                operator => bail!("unsupported operator {}", operator.as_str()),
            }
        }
        Expression::StaticMemberExpression(_)
        | Expression::ComputedMemberExpression(_)
        | Expression::PrivateFieldExpression(_) => {
            let member = expression.to_member_expression();
            let key = member_str(script, member).context("unsupported computed property")?;
            if is_options(script, expression) {
                return Ok(Some(JsValue::from(options.clone())));
            }
            match member.object() {
                object if is_options(script, object) => options.get(key).cloned(),
                Expression::Identifier(_) => globals.get(key).cloned(),
                object => match evaluate(object)? {
                    Some(JsValue::Object(object)) => object.get(key).cloned(),
                    None | Some(JsValue::Undefined) => bail!("reads {key} of undefined"),
                    Some(other) => bail!("unsupported read of {key} from {other}"),
                },
            }
        }
        Expression::CallExpression(call) => {
            if let Some(value) = inline_accessor(script, call, options, globals, depth - 1) {
                return Ok(value);
            }
            let member = call
                .callee
                .as_member_expression()
                .context("unsupported call")?;
            if script.is_method_of(member, "JSON", "stringify") {
                let [argument] = &call.arguments[..] else {
                    bail!("unsupported JSON.stringify arguments");
                };
                let argument = argument
                    .as_expression()
                    .context("unsupported spread argument")?;
                // `JSON.stringify(undefined)` is itself `undefined`.
                evaluate(argument)?
                    .and_then(|value| value.stringify())
                    .map(JsValue::String)
            } else if matches!(member.object(), Expression::Identifier(_))
                && call.arguments.is_empty()
            {
                // Use the getter's collected value instead of running the call.
                globals
                    .get(ast::member_str(member).context("unsupported computed getter")?)
                    .cloned()
            } else {
                bail!("unsupported call")
            }
        }
        _ => bail!("unsupported expression"),
    })
}

/// Whether an expression is the `_cf_chl_opt` object itself, rather than one of its properties.
#[must_use]
pub(crate) fn is_options(script: Script<'_>, expression: &Expression<'_>) -> bool {
    expression
        .without_parentheses()
        .as_member_expression()
        .is_some_and(|member| member_str(script, member) == Some("_cf_chl_opt"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn evaluates_immutable_single_return_accessors() {
        let parsed = ast::ParsedScript::parse(
            "accessor",
            "var optionsName; optionsName = optionsName || '_cf_chl_opt'; var readOptions = function(global) { return global[optionsName]; }; var readToken = function(options) { return options.token; }; (0, readToken)((0, readOptions)(window));",
        )
        .unwrap();
        let script = parsed.script();
        let Statement::ExpressionStatement(statement) = script.program.body.last().unwrap() else {
            panic!("not a call");
        };
        let options = Options::from_iter([("token".to_owned(), JsValue::from("session-token"))]);
        assert_eq!(
            evaluate(script, &statement.expression, &options, &Window::new()).unwrap(),
            Some(JsValue::from("session-token"))
        );
        let source = "var readOptions = function(global) { return global._cf_chl_opt; }; readOptions(window);";
        let parsed = ast::ParsedScript::parse("accessor", source).unwrap();
        let script = parsed.script();
        let Statement::ExpressionStatement(statement) = script.program.body.last().unwrap() else {
            panic!("not a call");
        };
        assert_eq!(
            evaluate(script, &statement.expression, &options, &Window::new()).unwrap(),
            Some(JsValue::from(options.clone()))
        );
        let source = "window._cf_chl_opt;";
        let parsed = ast::ParsedScript::parse("accessor", source).unwrap();
        let script = parsed.script();
        let Statement::ExpressionStatement(statement) = script.program.body.last().unwrap() else {
            panic!("not a call");
        };
        assert_eq!(
            evaluate(script, &statement.expression, &options, &Window::new()).unwrap(),
            Some(JsValue::from(options.clone()))
        );
        let source = "window._cf_chl_opt.token;";
        let parsed = ast::ParsedScript::parse("accessor", source).unwrap();
        let script = parsed.script();
        let Statement::ExpressionStatement(statement) = script.program.body.last().unwrap() else {
            panic!("not a call");
        };
        assert_eq!(
            evaluate(script, &statement.expression, &options, &Window::new()).unwrap(),
            Some(JsValue::from("session-token"))
        );
        let source = "var readToken = function(options) { return options.token; }; readToken(window._cf_chl_opt);";
        let parsed = ast::ParsedScript::parse("accessor", source).unwrap();
        let script = parsed.script();
        let Statement::ExpressionStatement(statement) = script.program.body.last().unwrap() else {
            panic!("not a call");
        };
        assert_eq!(
            evaluate(script, &statement.expression, &options, &Window::new()).unwrap(),
            Some(JsValue::from("session-token"))
        );
    }

    #[test]
    fn computed_member_rejects_unrelated_assignment_alias() {
        let parsed = ast::ParsedScript::parse(
            "alias",
            "var optionsName = '_cf_chl_opt'; var other; window[optionsName][other = 'token'];",
        )
        .unwrap();
        let script = parsed.script();
        let Statement::ExpressionStatement(statement) = script.program.body.last().unwrap() else {
            panic!("not a member");
        };
        let member = statement.expression.as_member_expression().unwrap();
        assert_eq!(member_str(script, member), None);
    }
}
