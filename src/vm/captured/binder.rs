//! Binds one captured runtime and its reviewed AST spans without static VM recovery.

use std::cell::RefCell;
use std::rc::Rc;

use anyhow::{bail, ensure, Context, Result};
use oxc::ast::ast::{
    ArrayExpression, ArrayExpressionElement, BindingPattern, Class, Expression, Function,
    FunctionBody, MemberExpression, Statement,
};
use oxc::ast::AstKind;
use oxc::semantic::SymbolId;
use oxc::span::{GetSpan, Span};
use oxc::syntax::operator::UnaryOperator;
use oxc::syntax::scope::ScopeId;
use serde_json::{json, Value as Json};
use sha2::{Digest, Sha256};

use super::{CapturedDefinition, CapturedLayout, CapturedSession};
use crate::js;
use crate::js::ast::{Binding, Script};
use crate::script::Source;
use crate::vm::dispatch::{Decoder, Dispatch};
use crate::vm::extract::{Accessors, Argument, DispatchLoop, RegisterIndex, RunFunction};
use crate::vm::machine::Definition;
use crate::vm::output::{CapturedEntry, Position};
use crate::vm::registers::{Members, Stored};
use crate::vm::session::{Handler, HandlerFunction};
use crate::vm::value::{Callable, Value};
use crate::vm::HashMap;

impl<'ast> CapturedDefinition<'ast> {
    /// Constructs a source-bound captured definition from the V2 runtime, mapped roles, and full
    /// decoded function spans. `raw_source` is used only to resolve V8 function locations.
    pub fn from_json(
        source: &'ast Source,
        raw_source: &str,
        capture: &Json,
        mapped: &Json,
        functions: &Json,
    ) -> Result<Self> {
        ensure!(
            capture["schema"] == "captured-session-v2" && capture["captured"] == true,
            "capture is not a captured-session-v2 runtime"
        );
        ensure!(
            capture["entry_phase"] == "wB_entry_before_decode"
                && capture["dispatch_phase"] == "after_opcode_before_handler",
            "capture does not contain atomic pre-decode state and post-decode opcode evidence"
        );
        ensure!(
            mapped["schema"] == "captured-ast-spans-v2",
            "capture AST map is not captured-ast-spans-v2"
        );
        ensure!(
            functions["schema"] == "decoded-function-spans-v1",
            "function spans are not decoded-function-spans-v1"
        );
        let script = source.script();
        let source_hash = Sha256::digest(script.source.as_bytes());
        ensure!(
            mapped["decoded_sha256"].as_str() == Some(hex(source_hash.as_slice()).as_str())
                && functions["source_sha256"].as_str()
                    == Some(hex(source_hash.as_slice()).as_str()),
            "captured AST maps belong to a different decoded source"
        );
        if let Some(script_id) = capture["scriptId"].as_str() {
            ensure!(
                mapped["script_id"]
                    .as_str()
                    .is_none_or(|mapped| mapped == script_id),
                "capture and AST map use different script identities"
            );
        }
        let ast = AstBinder::new(script, raw_source, functions)?;
        let caller = ast.role_function(mapped, "caller")?;
        let dispatch_function = ast.role_function(mapped, "dispatch")?;
        let machine_class = ast.role_class(mapped, "machine_class")?;
        let register_class = ast.role_class(mapped, "register_class")?;
        let write = ast.role_function(mapped, "cells_write")?;
        let _pc_get = ast.role_function(mapped, "pc_get")?;
        let _key_get = ast.role_function(mapped, "key_get")?;
        let body = enclosing_body(script, caller)?;
        for (what, span) in [
            ("dispatch", dispatch_function.span),
            ("machine class", machine_class.span),
            ("register class", register_class.span),
        ] {
            ensure!(
                body.span.contains_inclusive(span),
                "captured {what} is not declared in the caller's function body"
            );
        }
        let arguments = vec![
            Argument::Machine,
            Argument::Registers,
            Argument::Other,
            Argument::Program,
        ];
        let table = required_string(&capture["dispatch"], "table")?;
        let (dispatch, handler_arguments) =
            ast.array_dispatch(dispatch_function, &capture["dispatch"], table, &arguments)?;
        let entry = captured_entry(capture)?;
        let layout = captured_layout(capture)?;
        let members = Members::realm();
        let accessors = if mapped["roles"]["register_read"].is_object() {
            Some(Accessors {
                read: ast.role_function(mapped, "register_read")?,
                write,
                members,
            })
        } else {
            None
        };
        let session =
            ast.captured_session(capture, mapped, layout, accessors, write, handler_arguments)?;
        let functions = declared_functions(script, body);
        let program = &capture["machine"]["program"];
        let program_hash = digest(program, "machine.program")?;
        let run = RunFunction {
            members,
            registers: "i".into(),
            cells: "o".into(),
            program: RegisterIndex::Field("da".into()),
            accessors,
            dispatch: DispatchLoop {
                function: dispatch_function,
                arguments: arguments.clone(),
                members,
            },
        };
        let definition = Definition {
            script,
            body,
            class: machine_class,
            prelude: Vec::new(),
            functions,
            run,
            entry: entry.position,
            arguments: Vec::new(),
            dispatch,
        };
        Ok(Self::from_parts(
            definition,
            source_hash.into(),
            program_hash,
            entry,
            session,
            None,
        ))
    }

    /// The atomically captured pre-dispatch entry.
    #[must_use]
    pub fn entry(&self) -> CapturedEntry {
        self.entry
    }

    /// The normalized native layout derived from the captured raw indices.
    #[must_use]
    pub fn layout(&self) -> &CapturedLayout {
        &self.session.layout
    }
}

#[derive(Clone, Debug)]
struct SpanSpec {
    kind: String,
    start: usize,
    end: usize,
}

struct Utf16Map {
    offsets: Vec<u32>,
    splits: Vec<bool>,
}

impl Utf16Map {
    fn new(source: &str) -> Self {
        let mut offsets = vec![0];
        let mut splits = vec![false];
        for (index, character) in source.char_indices() {
            let end = (index + character.len_utf8()) as u32;
            if character.len_utf16() == 2 {
                offsets.push(end);
                splits.push(true);
            }
            offsets.push(end);
            splits.push(false);
        }
        Self { offsets, splits }
    }

    fn byte(&self, units: usize) -> Result<u32> {
        let byte = *self
            .offsets
            .get(units)
            .with_context(|| format!("UTF-16 offset {units} is outside the source"))?;
        ensure!(
            !self.splits[units],
            "UTF-16 offset {units} splits a surrogate pair"
        );
        Ok(byte)
    }

    fn units(&self, byte: usize) -> Result<usize> {
        ensure!(byte <= u32::MAX as usize, "source byte offset is too large");
        let at = self
            .offsets
            .partition_point(|offset| *offset <= byte as u32)
            .saturating_sub(1);
        ensure!(
            self.offsets.get(at) == Some(&(byte as u32)),
            "byte offset {byte} is not a UTF-16 code-point boundary"
        );
        Ok(at)
    }
}

#[derive(Clone, Copy, Debug)]
struct Replacement {
    raw_start: usize,
    raw_end: usize,
    decoded_start: usize,
    decoded_end: usize,
}

struct RawDecodedMap {
    replacements: Vec<Replacement>,
}

impl RawDecodedMap {
    fn new(raw: &str, decoded: &str) -> Result<Self> {
        let raw_map = Utf16Map::new(raw);
        let decoded_map = Utf16Map::new(decoded);
        let mut replacements = Vec::new();
        let mut search = 0;
        let mut raw_start = 0;
        let mut decoded_start = 0;
        while let Some(found) = raw[search..].find("a0(`") {
            let start = search + found;
            search = start + 4;
            if start > 0
                && (raw.as_bytes()[start - 1].is_ascii_alphanumeric()
                    || matches!(raw.as_bytes()[start - 1], b'_' | b'$'))
            {
                continue;
            }
            let Some(relative_end) = raw[search..].find("`)") else {
                break;
            };
            let end = search + relative_end + 2;
            if !raw[search..end - 2]
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'+' | b'/' | b'='))
            {
                search = end;
                continue;
            }
            let segment = &raw[raw_start..start];
            let decoded_segment_end = decoded_start + segment.len();
            ensure!(
                decoded.get(decoded_start..decoded_segment_end) == Some(segment),
                "raw and decoded sources differ outside a0 string replacements"
            );
            let literal_start = decoded_segment_end;
            let literal_end = json_string_end(decoded, literal_start)
                .context("decoded a0 replacement is not a JSON string")?;
            serde_json::from_str::<String>(&decoded[literal_start..literal_end])
                .context("decoded a0 replacement is invalid JSON")?;
            replacements.push(Replacement {
                raw_start: raw_map.units(start)?,
                raw_end: raw_map.units(end)?,
                decoded_start: decoded_map.units(literal_start)?,
                decoded_end: decoded_map.units(literal_end)?,
            });
            raw_start = end;
            decoded_start = literal_end;
            search = end;
        }
        ensure!(
            decoded.get(decoded_start..) == raw.get(raw_start..),
            "raw and decoded sources have different suffixes"
        );
        Ok(Self { replacements })
    }

    fn decoded_offset(&self, location: &Json, raw_source: &str) -> Result<usize> {
        let line = required_u64(location, "lineNumber")? as usize;
        let column = required_u64(location, "columnNumber")? as usize;
        let raw_units = location_offset(raw_source, line, column)?;
        let mut delta = 0_i64;
        for replacement in &self.replacements {
            ensure!(
                raw_units < replacement.raw_start || raw_units >= replacement.raw_end,
                "function location points inside a replaced string literal"
            );
            if raw_units < replacement.raw_start {
                break;
            }
            delta = replacement.decoded_end as i64 - replacement.raw_end as i64;
            let _ = replacement.decoded_start;
        }
        let decoded = raw_units as i64 + delta;
        ensure!(decoded >= 0, "raw/decoded span mapping underflowed");
        Ok(decoded as usize)
    }
}

fn json_string_end(source: &str, start: usize) -> Option<usize> {
    let bytes = source.as_bytes();
    if bytes.get(start) != Some(&b'"') {
        return None;
    }
    let mut escaped = false;
    for (offset, byte) in bytes[start + 1..].iter().copied().enumerate() {
        if escaped {
            escaped = false;
        } else if byte == b'\\' {
            escaped = true;
        } else if byte == b'"' {
            return Some(start + 1 + offset + 1);
        }
    }
    None
}

fn location_offset(source: &str, line: usize, column: usize) -> Result<usize> {
    let mut line_start = 0;
    for _ in 0..line {
        line_start = source[line_start..]
            .find('\n')
            .map(|ending| line_start + ending + 1)
            .context("function location line is outside the source")?;
    }
    let line_end = source[line_start..]
        .find(['\r', '\n'])
        .map(|ending| line_start + ending)
        .unwrap_or(source.len());
    let prefix_units = source[..line_start].encode_utf16().count();
    let mut units = 0;
    for character in source[line_start..line_end].chars() {
        if units == column {
            return Ok(prefix_units + column);
        }
        units += character.len_utf16();
        if units > column {
            bail!("function location splits a surrogate pair");
        }
    }
    ensure!(
        units == column,
        "function location column is outside its line"
    );
    Ok(prefix_units + column)
}

struct AstBinder<'ast> {
    script: Script<'ast>,
    decoded: Utf16Map,
    raw_source: String,
    raw_decoded: RawDecodedMap,
    by_parameter: HashMap<usize, SpanSpec>,
}

impl<'ast> AstBinder<'ast> {
    fn new(script: Script<'ast>, raw_source: &str, functions: &Json) -> Result<Self> {
        let mut by_parameter = HashMap::default();
        for function in required_array(functions, "functions")? {
            let kind = required_string(function, "kind")?;
            if kind.starts_with("Class") {
                continue;
            }
            let parameter = required_u64(function, "param_start")? as usize;
            let span = SpanSpec {
                kind: kind.into(),
                start: required_u64(function, "start")? as usize,
                end: required_u64(function, "end")? as usize,
            };
            ensure!(
                by_parameter.insert(parameter, span).is_none(),
                "two captured functions share decoded parameter offset {parameter}"
            );
        }
        Ok(Self {
            script,
            decoded: Utf16Map::new(script.source),
            raw_source: raw_source.into(),
            raw_decoded: RawDecodedMap::new(raw_source, script.source)?,
            by_parameter,
        })
    }

    fn span(&self, value: &Json) -> Result<SpanSpec> {
        Ok(SpanSpec {
            kind: required_string(value, "kind")?.into(),
            start: required_u64(value, "start_utf16")? as usize,
            end: required_u64(value, "end_utf16")? as usize,
        })
    }

    fn byte_span(&self, span: &SpanSpec) -> Result<Span> {
        Ok(Span::new(
            self.decoded.byte(span.start)?,
            self.decoded.byte(span.end)?,
        ))
    }

    fn role_function(&self, mapped: &Json, role: &str) -> Result<&'ast Function<'ast>> {
        let value = &mapped["roles"][role];
        ensure!(!value.is_null(), "captured AST map has no {role} role");
        self.function(&self.span(value)?)
            .with_context(|| format!("binding captured role {role}"))
    }

    fn role_class(&self, mapped: &Json, role: &str) -> Result<&'ast Class<'ast>> {
        let value = &mapped["roles"][role];
        ensure!(!value.is_null(), "captured AST map has no {role} role");
        let span = self.byte_span(&self.span(value)?)?;
        self.script
            .nodes
            .iter()
            .filter_map(|node| AstKind::as_class(node.kind()))
            .find(|class| class.span == span)
            .with_context(|| format!("captured role {role} has no exact class AST span"))
    }

    fn function(&self, spec: &SpanSpec) -> Result<&'ast Function<'ast>> {
        let span = self.byte_span(spec)?;
        let function = self
            .script
            .nodes
            .iter()
            .filter_map(|node| AstKind::as_function(node.kind()))
            .find(|function| function.span == span)
            .context("captured function has no exact Oxc AST span")?;
        ensure!(
            (function.is_declaration() && spec.kind == "FunctionDeclaration")
                || (function.is_expression() && spec.kind == "FunctionExpression"),
            "captured function kind {} disagrees with its AST",
            spec.kind
        );
        Ok(function)
    }

    fn handler(&self, spec: &SpanSpec) -> Result<HandlerFunction<'ast>> {
        if spec.kind == "ArrowFunctionExpression" {
            let span = self.byte_span(spec)?;
            return self
                .script
                .nodes
                .iter()
                .find_map(|node| match node.kind() {
                    AstKind::ArrowFunctionExpression(arrow) if arrow.span == span => {
                        Some(HandlerFunction::Arrow(arrow))
                    }
                    _ => None,
                })
                .context("captured arrow has no exact Oxc AST span");
        }
        self.function(spec).map(HandlerFunction::Function)
    }

    fn handler_at_location(&self, location: &Json) -> Result<HandlerFunction<'ast>> {
        let decoded = self
            .raw_decoded
            .decoded_offset(location, &self.raw_source)?;
        let spec = self
            .by_parameter
            .get(&decoded)
            .with_context(|| format!("no captured function starts at decoded offset {decoded}"))?;
        self.handler(spec)
    }

    fn scope(&self, closure: &Json) -> Result<ScopeId> {
        ensure!(
            closure["startLocation"].is_object() && closure["endLocation"].is_object(),
            "captured closure has no start/end location"
        );
        let start = self
            .raw_decoded
            .decoded_offset(&closure["startLocation"], &self.raw_source)?;
        let end = self
            .raw_decoded
            .decoded_offset(&closure["endLocation"], &self.raw_source)?;
        let span = Span::new(self.decoded.byte(start)?, self.decoded.byte(end)?);
        for node in self.script.nodes.iter() {
            match node.kind() {
                AstKind::Function(function) if function.span == span => {
                    return Ok(function.scope_id());
                }
                AstKind::ArrowFunctionExpression(arrow) if arrow.span == span => {
                    return Ok(arrow.scope_id());
                }
                AstKind::BlockStatement(block) if block.span == span => {
                    return Ok(block.scope_id());
                }
                AstKind::Function(function)
                    if function.body.as_ref().is_some_and(|body| body.span == span) =>
                {
                    return Ok(function.scope_id());
                }
                AstKind::ArrowFunctionExpression(arrow) if arrow.body.span() == span => {
                    return Ok(arrow.scope_id());
                }
                _ => {}
            }
        }
        bail!("captured closure locations do not identify an Oxc lexical scope")
    }

    fn array_dispatch(
        &self,
        function: &'ast Function<'ast>,
        dispatch: &Json,
        table: &str,
        arguments: &[Argument],
    ) -> Result<(Dispatch<'ast>, Vec<Value<'ast>>)> {
        let body = function
            .body
            .as_deref()
            .context("captured dispatch has no body")?;
        let parameter = |index: usize| {
            function
                .params
                .items
                .get(index)
                .and_then(|parameter| match &parameter.pattern {
                    BindingPattern::BindingIdentifier(identifier) => Some(identifier.symbol_id()),
                    _ => None,
                })
                .with_context(|| {
                    format!("captured dispatch parameter {index} is not an identifier")
                })
        };
        let machine = parameter(0)?;
        let registers = parameter(1)?;
        let call_span = Span::new(
            self.decoded
                .byte(required_u64(dispatch, "start")? as usize)?,
            self.decoded.byte(required_u64(dispatch, "end")? as usize)?,
        );
        let mut calls = self
            .script
            .nodes
            .iter()
            .filter_map(|node| match node.kind() {
                AstKind::CallExpression(call) if call.span == call_span => Some(call),
                _ => None,
            });
        let call = calls
            .next()
            .context("captured dispatch span has no exact call expression")?;
        ensure!(
            calls.next().is_none(),
            "captured dispatch span is ambiguous"
        );
        let Expression::SequenceExpression(sequence) = call.callee.without_parentheses() else {
            bail!("captured dispatch callee is not a detached sequence")
        };
        let Some(member) = sequence
            .expressions
            .last()
            .and_then(Expression::as_member_expression)
        else {
            bail!("captured dispatch sequence has no table member")
        };
        let MemberExpression::ComputedMemberExpression(computed) = member else {
            bail!("captured dispatch table is not computed")
        };
        let Expression::Identifier(table_reference) = computed.object.without_parentheses() else {
            bail!("captured dispatch table is not an identifier")
        };
        ensure!(
            table_reference.name == table,
            "captured dispatch uses the wrong table"
        );
        let opcode = &computed.expression;
        let handler_arguments = call
            .arguments
            .iter()
            .map(|argument| self.handler_argument(argument, machine, registers))
            .collect::<Result<Vec<_>>>()?;
        let mut selected = None;
        for statement in &body.statements {
            match statement {
                Statement::ForStatement(looping)
                    if looping.body.span().contains_inclusive(call_span) =>
                {
                    selected = Some((&looping.body, looping.init.as_ref()));
                    break;
                }
                Statement::WhileStatement(looping)
                    if looping.body.span().contains_inclusive(call_span) =>
                {
                    selected = Some((&looping.body, None));
                    break;
                }
                _ => {}
            }
        }
        let (loop_body, initializer) = selected.context("captured table call is not in a loop")?;
        let statements = block_statements(loop_body);
        let at = statements
            .iter()
            .position(|statement| statement.span().contains_inclusive(call_span))
            .context("captured table call is not a loop statement")?;
        let decoding = &statements[..at];
        let declarations = body
            .statements
            .iter()
            .chain(decoding)
            .filter_map(|statement| match statement {
                Statement::VariableDeclaration(declaration) if !declaration.kind.is_using() => {
                    Some(&**declaration)
                }
                _ => None,
            })
            .collect();
        Ok((
            Dispatch {
                decoder: Decoder {
                    function,
                    declarations,
                    initializer,
                    decoding,
                    opcode,
                },
                arguments: arguments.to_vec(),
            },
            handler_arguments,
        ))
    }

    fn handler_argument(
        &self,
        argument: &'ast oxc::ast::ast::Argument<'ast>,
        machine: SymbolId,
        registers: SymbolId,
    ) -> Result<Value<'ast>> {
        let expression = argument
            .as_expression()
            .context("captured handler argument is spread")?
            .without_parentheses();
        match expression {
            Expression::Identifier(identifier)
                if self.script.symbol(identifier) == Some(machine) =>
            {
                Ok(Value::Machine)
            }
            Expression::Identifier(identifier)
                if self.script.symbol(identifier) == Some(registers) =>
            {
                Ok(Value::Registers)
            }
            Expression::ArrayExpression(array) => self.array_argument(array),
            _ => self.literal_argument(expression),
        }
    }

    fn array_argument(&self, array: &'ast ArrayExpression<'ast>) -> Result<Value<'ast>> {
        let mut elements = Vec::with_capacity(array.elements.len());
        for element in &array.elements {
            match element {
                ArrayExpressionElement::Elision(_) => elements.push(Value::Undefined),
                ArrayExpressionElement::SpreadElement(_) => {
                    bail!("captured handler array contains spread")
                }
                _ => elements.push(
                    self.literal_argument(
                        element
                            .as_expression()
                            .context("captured handler array element is not an expression")?,
                    )?,
                ),
            }
        }
        Ok(Value::array(elements))
    }

    fn literal_argument(&self, expression: &'ast Expression<'ast>) -> Result<Value<'ast>> {
        match expression.without_parentheses() {
            Expression::NullLiteral(_) => Ok(Value::Null),
            Expression::BooleanLiteral(value) => Ok(Value::Bool(value.value)),
            Expression::NumericLiteral(value) => Ok(Value::Number(value.value)),
            Expression::StringLiteral(_) => crate::js::ast::static_string(expression)
                .map(|text| Value::String(text.encode_utf16().collect::<Vec<u16>>().into()))
                .context("captured handler string is not static"),
            Expression::Identifier(identifier)
                if identifier.name == "undefined" && self.script.symbol(identifier).is_none() =>
            {
                Ok(Value::Undefined)
            }
            Expression::UnaryExpression(unary)
                if unary.operator == UnaryOperator::Void && unary.argument.is_number_0() =>
            {
                Ok(Value::Undefined)
            }
            Expression::UnaryExpression(unary)
                if unary.operator == UnaryOperator::UnaryNegation =>
            {
                let Expression::NumericLiteral(value) = unary.argument.without_parentheses() else {
                    bail!("captured handler negation is not numeric")
                };
                Ok(Value::Number(-value.value))
            }
            Expression::ArrayExpression(array) => self.array_argument(array),
            _ => bail!("captured handler argument is not a proven literal"),
        }
    }

    fn captured_session(
        &self,
        capture: &Json,
        mapped: &Json,
        layout: CapturedLayout,
        accessors: Option<Accessors<'ast>>,
        writer: &'ast Function<'ast>,
        handler_arguments: Vec<Value<'ast>>,
    ) -> Result<CapturedSession<'ast>> {
        let program_argument = validate_arguments(capture)?;
        let mask = raw_index(capture, "machine", "j")?;
        let mut converter = ValueConverter {
            ast: self,
            objects: HashMap::default(),
            symbols: HashMap::default(),
        };
        let mut state = HashMap::default();
        state.insert("i".into(), Value::Registers);
        state.insert("j".into(), Value::Number(0.0));
        state.insert("la".into(), Value::Number(f64::from(layout.pc)));
        state.insert("ka".into(), Value::Number(f64::from(layout.key)));
        state.insert("da".into(), Value::Number(f64::from(layout.program)));
        state.insert("o".into(), Value::Number(f64::from(layout.cells)));
        let special = layout
            .special
            .context("realm capture has no special register")?;
        let mut register_fields = HashMap::default();
        let mut special_value = None;
        for field in required_array(&capture["machine"]["registers"], "fields")? {
            if field["key"]["kind"] != "name" {
                continue;
            }
            let name = required_string(&field["key"], "name")?;
            match name {
                "G" | "I" | "N" => {
                    let raw = raw_index(capture, "registers", name)?;
                    ensure!(
                        captured_number(&field["value"])? == f64::from(raw),
                        "rawIndices and register-file i.{name} disagree"
                    );
                    register_fields.insert(name.into(), Value::Number(f64::from(raw ^ mask)));
                }
                "C" => {
                    special_value = match converter.value(&field["value"]) {
                        Ok(value) => Some(value),
                        Err(_) if field["value"]["kind"] == "unavailable" => None,
                        Err(error) => return Err(error).context("captured register-file i.C"),
                    };
                }
                _ => {}
            }
        }
        ensure!(
            register_fields.get("N").and_then(Value::number) == Some(f64::from(special)),
            "captured register-file special index is missing"
        );
        let mut fields = HashMap::default();
        let mut program_key = None;
        let mut symbol_fields = Vec::new();
        for field in required_array(&capture["machine"], "fields")? {
            let key = &field["key"];
            let value = &field["value"];
            match key["kind"].as_str() {
                Some("name") => {
                    let name = required_string(key, "name")?;
                    if matches!(name, "i" | "j" | "la" | "ka" | "da" | "o") {
                        continue;
                    }
                    if value["kind"] == "unavailable" || value["kind"] == "typed_array" {
                        continue;
                    }
                    match converter.value(value) {
                        Ok(value) => {
                            fields.insert(name.into(), value);
                        }
                        Err(_)
                            if matches!(
                                value["kind"].as_str(),
                                Some("object_reference" | "unavailable")
                            ) => {}
                        Err(error) => {
                            return Err(error).with_context(|| format!("captured this.{name}"))
                        }
                    }
                }
                Some("symbol") => {
                    let symbol = converter.symbol(required_string(key, "identity")?);
                    if value["kind"] == "typed_array" {
                        ensure!(
                            value["className"] == "Uint8Array",
                            "captured program symbol is not a Uint8Array"
                        );
                        let argument_program = &capture["arguments"]["values"][program_argument];
                        ensure!(
                            value["objectId"] == argument_program["objectId"],
                            "captured program symbol and fourth dispatch argument differ"
                        );
                        ensure!(
                            program_key.is_none(),
                            "capture has multiple program symbols"
                        );
                        program_key = Some(symbol);
                    } else if value["kind"] != "unavailable" {
                        symbol_fields.push((symbol, converter.value(value)?));
                    }
                }
                _ => bail!("captured machine field has an unsupported key"),
            }
        }
        let program_key = program_key.context("capture has no program symbol")?;
        let decoded = &capture["machine"]["registers"]["decoded"];
        let state_registers = [layout.pc, layout.key, layout.program, layout.cells];
        validate_slot_256(capture)?;
        validate_decoded_entry(capture)?;
        let mut tags = HashMap::default();
        for entry in required_array(&capture["machine"]["registers"]["rawTags"], "values")? {
            let raw = required_u64(entry, "rawIndex")?;
            if raw > u8::MAX as u64 {
                continue;
            }
            let tag = required_f64(entry, "value")?;
            ensure!(tag.is_finite(), "raw tag at slot {raw} is not finite");
            tags.insert((raw as u8) ^ mask, Value::Number(tag));
        }
        let record_decoder = if mapped["roles"]["record_decoder"].is_object() {
            Some(self.role_function(mapped, "record_decoder")?)
        } else {
            None
        };
        let mut registers = Vec::new();
        ensure!(
            accessors.is_none() == (capture["machine"]["registers"]["no_generic_reader"] == true),
            "captured AST reader roles and no_generic_reader flag disagree"
        );
        ensure!(
            decoded["evaluationSucceeded"] == true,
            "captured register observations did not complete"
        );
        if accessors.is_none() {
            ensure!(
                capture["machine"]["registers"]["no_generic_reader"] == true
                    && capture["machine"]["registers"]["storage"]
                        == json!({"semantics":"Stored","genericReader":false,"getterSlots":{"pc":"G","key":"I"}})
                    && decoded["reader"].is_null()
                    && decoded["mode"] == "pc_key_getters_plus_raw_H_D"
                    && !decoded["pcGetter"].is_null()
                    && !decoded["keyGetter"].is_null(),
                "captured no-reader storage/getter contract is incomplete"
            );
        }
        if accessors.is_some() {
            for entry in required_array(decoded, "values")? {
                let raw = required_u64(entry, "rawIndex")?;
                if raw > u8::MAX as u64 {
                    continue;
                }
                let native = (raw as u8) ^ mask;
                if state_registers.contains(&native) {
                    continue;
                }
                let value = match converter.value(&entry["value"]) {
                    Ok(value) => value,
                    Err(_) if entry["value"]["kind"] == "unavailable" => continue,
                    Err(error) => {
                        return Err(error)
                            .with_context(|| format!("decoded register at raw slot {raw}"));
                    }
                };
                registers.push((native, value));
            }
        } else {
            let entries = required_array(decoded, "values")?;
            ensure!(
                entries.len() == 257,
                "no-reader capture does not contain all 257 raw slots"
            );
            let mut observed = std::collections::BTreeSet::new();
            for item in entries {
                let raw = required_u64(item, "rawIndex")?;
                ensure!(
                    raw <= 256 && observed.insert(raw),
                    "no-reader raw slots are not unique"
                );
                if raw > u8::MAX as u64 {
                    continue;
                }
                let native = (raw as u8) ^ mask;
                if state_registers.contains(&native) {
                    continue;
                }
                ensure!(
                    item["source"] == "raw_H_D",
                    "no-reader non-entry slot {raw} is not raw H/D evidence"
                );
                let value = match converter.value(&item["value"]) {
                    Ok(value) => value,
                    Err(_) if item["value"]["kind"] == "unavailable" => continue,
                    Err(error) => {
                        return Err(error).with_context(|| format!("raw H slot {raw}"));
                    }
                };
                let tag = required_f64(item, "tag")?;
                let raw_tag = tags
                    .get(&native)
                    .and_then(Value::number)
                    .with_context(|| format!("raw D slot {raw} is missing"))?;
                ensure!(
                    tag == raw_tag,
                    "raw D and decoded entry tag disagree at slot {raw}"
                );
                let value = match Stored::of(tag) {
                    Stored::Integer(upper) => {
                        let raw = value.number().with_context(|| {
                            format!("integer-tagged H slot {raw} is not numeric")
                        })?;
                        Value::Number(f64::from(js::int32(raw) ^ upper))
                    }
                    Stored::Boolean(upper) => {
                        let raw = value.number().with_context(|| {
                            format!("boolean-tagged H slot {raw} is not numeric")
                        })?;
                        Value::Bool((js::int32(raw) ^ upper) != 0)
                    }
                    Stored::Record => {
                        let Some(_) = record_decoder else {
                            continue;
                        };
                        ensure!(
                            matches!(value, Value::Array(_)),
                            "raw slot {raw} has tag -4 but is not a record array"
                        );
                        value
                    }
                    Stored::Plain => value,
                };
                registers.push((native, value));
            }
        }
        registers.sort_unstable_by_key(|(register, _)| *register);
        for pair in registers.windows(2) {
            ensure!(
                pair[0].0 != pair[1].0,
                "two raw values remap to register {}",
                pair[0].0
            );
        }
        for (register, _) in &registers {
            ensure!(
                tags.contains_key(register),
                "captured register {register} has no raw tag"
            );
        }
        let cells_value = &capture["machine"]["registers"]["cells"]["value"];
        ensure!(
            capture["machine"]["registers"]["cells"]["rawIndex"]
                == raw_index(capture, "machine", "o")?,
            "captured cells do not come from raw this.o"
        );
        let cells = match converter.value(cells_value)? {
            Value::Array(elements) => elements
                .borrow()
                .iter()
                .enumerate()
                .map(|(index, value)| (index as u32, value.clone()))
                .collect(),
            _ => bail!("captured cells are not an array"),
        };
        let mut handlers = HashMap::default();
        let mapped_handlers = required_array(mapped, "handlers")?;
        let captured_handlers = required_array(&capture["table"], "functions")?;
        ensure!(
            capture["table"]["length"] == 256
                && mapped_handlers.len() == 256
                && captured_handlers.len() == 256,
            "captured handler table must contain exactly 256 functions"
        );
        for slot in 0..256_u16 {
            let mapped = mapped_handlers
                .iter()
                .find(|handler| handler["slot"] == slot)
                .with_context(|| format!("mapped handler slot {slot} is missing"))?;
            let captured = captured_handlers
                .iter()
                .find(|handler| handler["slot"] == slot)
                .with_context(|| format!("captured handler slot {slot} is missing"))?;
            ensure!(
                captured["functionLocation"] == mapped["raw_location"],
                "handler slot {slot} has different runtime and AST locations"
            );
            let function = self.handler(&self.span(mapped)?)?;
            handlers.insert(
                slot as u8,
                Handler {
                    function,
                    arguments: handler_arguments.clone(),
                },
            );
        }
        let mut bindings = HashMap::default();
        let mut unavailable = HashMap::default();
        for closure in required_array(capture, "closures")? {
            let scope = self.scope(closure)?;
            for field in required_array(closure, "fields")? {
                if field["key"]["kind"] != "name" {
                    continue;
                }
                let name = required_string(&field["key"], "name")?;
                let symbol = self
                    .script
                    .scoping
                    .get_binding(scope, name.into())
                    .with_context(|| {
                        format!(
                            "captured closure binding {name} has no declaration in its AST scope"
                        )
                    })?;
                let binding = Binding::Symbol(symbol);
                let value = &field["value"];
                if value["kind"] == "unavailable" {
                    let reason = value["reason"]
                        .as_str()
                        .unwrap_or("unsupported captured value");
                    ensure!(
                        unavailable.insert(binding, reason.into()).is_none(),
                        "captured binding {name} is unavailable in multiple scopes"
                    );
                    continue;
                }
                let value = converter
                    .value(value)
                    .with_context(|| format!("captured closure binding {name}"))?;
                ensure!(
                    bindings.insert(binding, value).is_none(),
                    "captured binding {name} has multiple scope values"
                );
            }
        }
        let explicit_special = &capture["machine"]["registers"]["special_value"];
        if !explicit_special.is_null() {
            special_value = Some(converter.value(explicit_special)?);
        }
        if special_value.is_none() {
            ensure!(
                required_array(capture, "missing")?
                    .iter()
                    .any(|missing| missing == "special_value:i.C"),
                "captured register file has no i.C and does not record it missing"
            );
        }
        ensure!(
            capture["machine"]["registers"]["register_fields"]
                == json!({"pc":"G","key":"I","special":"N"}),
            "captured register-file field roles are not pc=G, key=I, special=N"
        );
        Ok(CapturedSession {
            members: Members::realm(),
            handlers,
            accessors,
            writer: Some(writer),
            layout,
            registers,
            tags,
            cells,
            state,
            register_fields,
            special_value,
            bindings,
            unavailable,
            fields,
            constructed_fields: HashMap::default(),
            record_decoder,
            program_key: Some(program_key),
            symbol_fields,
        })
    }
}

struct ValueConverter<'binder, 'ast> {
    ast: &'binder AstBinder<'ast>,
    objects: HashMap<String, Value<'ast>>,
    symbols: HashMap<String, Rc<()>>,
}

impl<'ast> ValueConverter<'_, 'ast> {
    fn symbol(&mut self, identity: &str) -> Rc<()> {
        self.symbols
            .entry(identity.into())
            .or_insert_with(|| Rc::new(()))
            .clone()
    }

    fn value(&mut self, value: &Json) -> Result<Value<'ast>> {
        let kind = required_string(value, "kind")?;
        match kind {
            "undefined" | "hole" => Ok(Value::Undefined),
            "null" => Ok(Value::Null),
            "boolean" => Ok(Value::Bool(
                value["value"]
                    .as_bool()
                    .context("captured boolean has no value")?,
            )),
            "number" => Ok(Value::Number(captured_number(value)?)),
            "string" => Ok(Value::string(
                value["value"]
                    .as_str()
                    .context("captured string has no value")?,
            )),
            "symbol" => Ok(Value::Symbol(
                self.symbol(required_string(value, "identity")?),
            )),
            "reference" | "object_reference" => self
                .objects
                .get(required_string(value, "identity")?)
                .cloned()
                .context("captured object reference has no captured value"),
            "typed_array" => bail!("captured typed array contents are unavailable"),
            "function" => {
                if value["native"] == true {
                    let name = required_string(value, "name")?;
                    return Ok(Value::function(Callable::Standard(name.into())));
                }
                ensure!(
                    value["functionLocation"].is_object(),
                    "captured script function has no location"
                );
                Ok(
                    match self.ast.handler_at_location(&value["functionLocation"])? {
                        HandlerFunction::Function(function) => {
                            let name = function.id.as_ref().map(|id| id.name.as_str());
                            Value::function(Callable::Script {
                                name,
                                function,
                                scope: None,
                            })
                        }
                        HandlerFunction::Arrow(arrow) => Value::function(Callable::Arrow {
                            arrow,
                            this: Value::Undefined,
                            scope: None,
                        }),
                    },
                )
            }
            "array" => {
                let identity = required_string(value, "identity")?.to_owned();
                if let Some(existing) = self.objects.get(&identity) {
                    return Ok(existing.clone());
                }
                let elements = Rc::new(RefCell::new(Vec::new()));
                self.objects
                    .insert(identity.clone(), Value::Array(elements.clone()));
                let result = (|| {
                    let mut converted = Vec::new();
                    for (index, item) in required_array(value, "items")?.iter().enumerate() {
                        ensure!(
                            required_u64(item, "rawIndex")? == index as u64,
                            "captured array items are not contiguous"
                        );
                        converted.push(self.value(&item["value"])?);
                    }
                    ensure!(
                        required_u64(value, "length")? as usize == converted.len(),
                        "captured array length disagrees with its items"
                    );
                    *elements.borrow_mut() = converted;
                    Ok(Value::Array(elements.clone()))
                })();
                if result.is_err() {
                    self.objects.remove(&identity);
                }
                result
            }
            "object" => {
                let identity = required_string(value, "identity")?.to_owned();
                if let Some(existing) = self.objects.get(&identity) {
                    return Ok(existing.clone());
                }
                let properties = Rc::new(RefCell::new(Vec::new()));
                self.objects
                    .insert(identity.clone(), Value::Object(properties.clone()));
                let result = (|| {
                    let mut converted = Vec::new();
                    for field in required_array(value, "fields")? {
                        let key = &field["key"];
                        let name = match key["kind"].as_str() {
                            Some("name") => required_string(key, "name")?.into(),
                            Some("string") => required_string(key, "value")?.into(),
                            Some("index") => required_u64(key, "rawIndex")?.to_string(),
                            _ => bail!("captured object has an unavailable property key"),
                        };
                        converted.push((name, self.value(&field["value"])?));
                    }
                    *properties.borrow_mut() = converted;
                    Ok(Value::Object(properties.clone()))
                })();
                if result.is_err() {
                    self.objects.remove(&identity);
                }
                result
            }
            "unavailable" | "accessor" => bail!(
                "captured value is unavailable: {}",
                value["reason"].as_str().unwrap_or(kind)
            ),
            _ => bail!("unsupported captured value kind {kind}"),
        }
    }
}

fn enclosing_body<'ast>(
    script: Script<'ast>,
    caller: &'ast Function<'ast>,
) -> Result<&'ast FunctionBody<'ast>> {
    match script.nodes.parent_kind(caller.node_id.get()) {
        AstKind::FunctionBody(body) => Ok(body),
        _ => bail!("captured caller is not declared directly in a function body"),
    }
}

fn declared_functions<'ast>(
    script: Script<'ast>,
    body: &'ast FunctionBody<'ast>,
) -> HashMap<SymbolId, &'ast Function<'ast>> {
    script
        .functions()
        .filter(|function| body.span.contains_inclusive(function.span))
        .filter_map(|function| Some((function.id.as_ref()?.symbol_id(), function)))
        .collect()
}

fn block_statements<'a>(statement: &'a Statement<'a>) -> &'a [Statement<'a>] {
    match statement {
        Statement::BlockStatement(block) => &block.body,
        statement => std::slice::from_ref(statement),
    }
}

fn captured_entry(capture: &Json) -> Result<CapturedEntry> {
    let entry = &capture["entry"];
    Ok(CapturedEntry {
        position: Position::new(
            required_u64(entry, "pc")?
                .try_into()
                .context("captured pc exceeds u32")?,
            byte(required_u64(entry, "inputKey")?, "captured input key")?,
        ),
        opcode: byte(required_u64(entry, "opcode")?, "captured opcode")?,
    })
}

fn captured_layout(capture: &Json) -> Result<CapturedLayout> {
    let mask = raw_index(capture, "machine", "j")?;
    let native = |role| raw_index(capture, "machine", role).map(|raw| raw ^ mask);
    let layout = CapturedLayout {
        pc_field: "la".into(),
        key_field: "ka".into(),
        pc: native("la")?,
        key: native("ka")?,
        program: native("da")?,
        cells: native("o")?,
        special_field: Some("N".into()),
        special: Some(raw_index(capture, "registers", "N")? ^ mask),
        mask_field: Some("j".into()),
    };
    ensure!(
        raw_index(capture, "registers", "G")? == raw_index(capture, "machine", "la")?
            && raw_index(capture, "registers", "I")? == raw_index(capture, "machine", "ka")?,
        "machine and register-file raw pc/key indices disagree"
    );
    let fields = required_array(&capture["machine"], "fields")?;
    for (field, raw) in [
        ("j", mask),
        ("la", raw_index(capture, "machine", "la")?),
        ("ka", raw_index(capture, "machine", "ka")?),
        ("da", raw_index(capture, "machine", "da")?),
        ("o", raw_index(capture, "machine", "o")?),
    ] {
        let matching: Vec<_> = fields
            .iter()
            .filter(|candidate| {
                candidate["key"]["kind"] == "name" && candidate["key"]["name"] == field
            })
            .collect();
        ensure!(
            matching.len() == 1,
            "captured machine field this.{field} is not unique"
        );
        ensure!(
            captured_number(&matching[0]["value"])? == f64::from(raw),
            "rawIndices and this.{field} disagree"
        );
    }
    Ok(layout)
}

fn raw_index(capture: &Json, group: &str, role: &str) -> Result<u8> {
    let value = &capture["machine"]["registers"]["rawIndices"][group][role];
    ensure!(
        value["field"] == role,
        "raw index {group}.{role} has a different field name"
    );
    byte(required_u64(value, "value")?, "raw register index")
}

fn validate_arguments(capture: &Json) -> Result<usize> {
    let arguments = required_array(&capture["arguments"], "values")?;
    ensure!(
        capture["arguments"]["length"].as_u64() == Some(arguments.len() as u64)
            && (4..=8).contains(&arguments.len()),
        "captured dispatch argument count is inconsistent or unsupported"
    );
    for (index, argument) in arguments.iter().enumerate() {
        ensure!(
            argument["slot"] == index,
            "captured dispatch argument slots are not contiguous"
        );
    }
    for (slot, class) in [(0, "wu"), (1, "wF")] {
        ensure!(
            arguments[slot]["slot"] == slot && arguments[slot]["className"] == class,
            "captured dispatch argument {slot} is not {class}"
        );
    }
    ensure!(
        arguments[2]["subtype"] == "array" && arguments[2]["length"] == 1,
        "captured dispatch guard is not Array(length=1)"
    );
    let programs: Vec<usize> = arguments
        .iter()
        .enumerate()
        .filter(|(_, argument)| {
            argument["subtype"] == "typedarray"
                && argument["className"] == "Uint8Array"
                && argument["length"] == capture["machine"]["program"]["length"]
        })
        .map(|(index, _)| index)
        .collect();
    ensure!(
        programs.len() == 1,
        "captured dispatch does not have one Uint8Array program argument"
    );
    Ok(programs[0])
}

fn validate_slot_256(capture: &Json) -> Result<()> {
    let registers = &capture["machine"]["registers"];
    let slot = &registers["slot256"];
    ensure!(
        slot["rawIndex"] == 256,
        "captured slot 256 has the wrong raw index"
    );
    let decoded: Vec<_> = required_array(&registers["decoded"], "values")?
        .iter()
        .filter(|entry| entry["rawIndex"] == 256)
        .collect();
    let tags: Vec<_> = required_array(&registers["rawTags"], "values")?
        .iter()
        .filter(|entry| entry["rawIndex"] == 256)
        .collect();
    ensure!(
        decoded.len() == 1 && tags.len() == 1,
        "captured slot 256 is not unique in decoded values and raw tags"
    );
    ensure!(
        slot["decoded"] == *decoded[0] && slot["tag"] == *tags[0],
        "captured slot 256 disagrees with decoded values or raw tags"
    );
    if let Some(items) = registers["values"]["items"].as_array() {
        ensure!(
            items.get(256).is_some_and(|raw| slot["raw"] == *raw),
            "captured slot 256 disagrees with raw H values"
        );
    }
    Ok(())
}

fn validate_decoded_entry(capture: &Json) -> Result<()> {
    let registers = &capture["machine"]["registers"];
    for (role, entry_field) in [("G", "pc"), ("I", "inputKey")] {
        let raw = raw_index(capture, "registers", role)?;
        let matching: Vec<_> = required_array(&registers["decoded"], "values")?
            .iter()
            .filter(|entry| entry["rawIndex"] == raw)
            .collect();
        ensure!(
            matching.len() == 1,
            "captured pre-entry {role} has no unique decoded value"
        );
        ensure!(
            captured_number(&matching[0]["value"])?
                == capture["entry"][entry_field]
                    .as_f64()
                    .context("captured entry position is not numeric")?,
            "captured pre-entry {role} disagrees with entry.{entry_field}"
        );
    }
    Ok(())
}

fn captured_number(value: &Json) -> Result<f64> {
    ensure!(value["kind"] == "number", "captured value is not a number");
    if let Some(number) = value["value"].as_f64() {
        ensure!(number.is_finite(), "captured number is not finite");
        return Ok(number);
    }
    match value["tag"].as_str() {
        Some("NaN") => Ok(f64::NAN),
        Some("Infinity") => Ok(f64::INFINITY),
        Some("-Infinity") => Ok(f64::NEG_INFINITY),
        Some("-0") => Ok(-0.0),
        _ => bail!("captured number has no value"),
    }
}

fn digest(program: &Json, path: &str) -> Result<[u8; 32]> {
    let text = required_string(program, "sha256")?;
    ensure!(text.len() == 64, "{path}.sha256 is not SHA-256");
    let mut output = [0; 32];
    for (index, byte) in output.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&text[index * 2..index * 2 + 2], 16)
            .with_context(|| format!("{path}.sha256 is not hexadecimal"))?;
    }
    Ok(output)
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn byte(value: u64, what: &str) -> Result<u8> {
    value
        .try_into()
        .with_context(|| format!("{what} is not a byte"))
}

fn required_array<'a>(value: &'a Json, field: &str) -> Result<&'a Vec<Json>> {
    value[field]
        .as_array()
        .with_context(|| format!("{field} is not an array"))
}

fn required_string<'a>(value: &'a Json, field: &str) -> Result<&'a str> {
    value[field]
        .as_str()
        .with_context(|| format!("{field} is not a string"))
}

fn required_u64(value: &Json, field: &str) -> Result<u64> {
    value[field]
        .as_u64()
        .with_context(|| format!("{field} is not an unsigned integer"))
}

fn required_f64(value: &Json, field: &str) -> Result<f64> {
    value[field]
        .as_f64()
        .with_context(|| format!("{field} is not a number"))
}

#[cfg(test)]
mod tests {
    use serde_json::{json, Value as Json};
    use sha2::{Digest, Sha256};

    use super::super::CapturedDefinition;
    use super::{location_offset, RawDecodedMap};
    use crate::script::Source;
    use crate::vm::output::{Constant, Effect, Term};
    use crate::vm::value::Value;
    use crate::vm::Machine;

    const SOURCE: &str = r#"
function factory() {
    var d6 = [];
    var captured = 2;
    class wF {}
    class wu {}
    function wU() {}
    function um() {}
    function uy() {}
    function uW() {}
    function uM() {}
    function up() {}
    function ur() {}
    function d3() {}
    function d5() {}
    function wB(yw,yL,yy,yM) {
        var ym,yp;
        for (ym=[0],yp=0;yp!==1;) {
            ym[0]=yM[0]^yp;
            (yp,d6[ym[0]])(yw);
        }
    }
    var handler = function(yw){yw.i[8]=yw.i[121]+yw.i[209][0].value+yw.i.C.value+captured;};
}
"#;

    fn hash(bytes: impl AsRef<[u8]>) -> String {
        Sha256::digest(bytes.as_ref())
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect()
    }

    fn expected_error<T, E>(result: Result<T, E>, message: &str) -> E {
        match result {
            Ok(_) => panic!("{message}"),
            Err(error) => error,
        }
    }

    fn span(source: &str, marker: &str) -> (usize, usize) {
        let start = source
            .find(marker)
            .unwrap_or_else(|| panic!("missing {marker}"));
        let open = source[start..].find('{').expect("span body") + start;
        let mut depth = 0;
        for (offset, character) in source[open..].char_indices() {
            match character {
                '{' => depth += 1,
                '}' => {
                    depth -= 1;
                    if depth == 0 {
                        return (start, open + offset + 1);
                    }
                }
                _ => {}
            }
        }
        panic!("unterminated {marker}")
    }

    fn role_span(source: &str, name: &str, kind: &str, marker: &str, id: usize) -> Json {
        let (start, end) = span(source, marker);
        json!({
            "node_id": id,
            "kind": kind,
            "name": name,
            "start_utf16": start,
            "end_utf16": end,
        })
    }

    fn location(source: &str, offset: usize) -> Json {
        let prefix = &source[..offset];
        let line = prefix.bytes().filter(|byte| *byte == b'\n').count();
        let start = prefix.rfind('\n').map_or(0, |ending| ending + 1);
        json!({
            "scriptId":"s",
            "lineNumber":line,
            "columnNumber":source[start..offset].encode_utf16().count(),
        })
    }

    fn spans(source: &str) -> Json {
        let (handler, kind) = if source.contains("(yw)=>{yw.i[8]") {
            (span(source, "(yw)=>{yw.i[8]"), "ArrowFunctionExpression")
        } else {
            (span(source, "function(yw"), "FunctionExpression")
        };
        let handler_param = handler.0 + source[handler.0..].find('(').unwrap();
        let handlers: Vec<Json> = (0..=255)
            .map(|slot| {
                json!({
                    "slot": slot,
                    "node_id": 100,
                    "kind": kind,
                    "name": null,
                    "start_utf16": handler.0,
                    "end_utf16": handler.1,
                    "raw_location": {"scriptId":"s","lineNumber":0,"columnNumber":handler_param},
                })
            })
            .collect();
        let mut roles = serde_json::Map::new();
        for (id, role_name, name, kind) in [
            (0, "caller", "wU", "FunctionDeclaration"),
            (1, "read", "um", "FunctionDeclaration"),
            (2, "write", "uy", "FunctionDeclaration"),
            (3, "pc_get", "uW", "FunctionDeclaration"),
            (4, "key_get", "uM", "FunctionDeclaration"),
            (5, "cells_write", "up", "FunctionDeclaration"),
            (6, "register_read", "ur", "FunctionDeclaration"),
            (7, "decode", "d3", "FunctionDeclaration"),
            (8, "reentry", "d5", "FunctionDeclaration"),
            (9, "dispatch", "wB", "FunctionDeclaration"),
        ] {
            roles.insert(
                role_name.into(),
                role_span(source, name, kind, &format!("function {name}("), id),
            );
        }
        roles.insert(
            "machine_class".into(),
            role_span(source, "wu", "ClassDeclaration", "class wu", 10),
        );
        roles.insert(
            "register_class".into(),
            role_span(source, "wF", "ClassDeclaration", "class wF", 11),
        );
        json!({
            "schema": "captured-ast-spans-v2",
            "script_id":"s",
            "decoded_sha256": hash(source),
            "roles": roles,
            "handlers": handlers,
        })
    }

    fn capture(program: &[u8], mapped: &Json, source: &str) -> Json {
        let field =
            |name: &str, value: Json| json!({"key":{"kind":"name","name":name},"value":value});
        let number = |value: i32| json!({"kind":"number","value":value});
        let factory = span(source, "function factory()");
        let call = if source.contains("(yw,yL,[2])") {
            "(yp,d6[ym[0]])(yw,yL,[2])"
        } else {
            "(yp,d6[ym[0]])(yw)"
        };
        let call_start = source.find(call).unwrap();
        let call_end = call_start + call.len();
        let table: Vec<Json> = mapped["handlers"].as_array().unwrap().iter().map(|handler| {
            json!({"slot":handler["slot"],"kind":"function","functionLocation":handler["raw_location"]})
        }).collect();
        json!({
            "schema": "captured-session-v2",
            "captured": true,
            "entry_phase":"wB_entry_before_decode",
            "dispatch_phase":"after_opcode_before_handler",
            "scriptId":"s",
            "dispatch":{"table":"d6","frameArray":"ym","machine":"yw","start":call_start,"end":call_end},
            "table":{"length":256,"functions":table},
            "entry": {"pc": 0, "inputKey": 0, "opcode": 182},
            "machine": {
                "fields": [
                    field("i", json!({"kind":"object_reference","identity":"object#1","objectId":"registers","className":"wF"})),
                    field("W", number(15)),
                    field("j", number(104)),
                    field("la", number(246)),
                    field("ka", number(160)),
                    field("da", number(82)),
                    field("o", number(185)),
                    field("Y", json!({"kind":"unavailable","className":"Window","reason":"host_or_class_object"})),
                    {"key":{"kind":"symbol","identity":"symbol#1"},"value":{"kind":"typed_array","identity":"object#2","objectId":"program","className":"Uint8Array"}},
                    {"key":{"kind":"symbol","identity":"symbol#2"},"value":{"kind":"object","identity":"object#3","className":"Object","fields":[field("answer", number(7))]}}
                ],
                "registers": {
                    "fields": [
                        field("N", number(131)),
                        field("C", json!({"kind":"object","identity":"object#6","className":"Object","fields":[field("value", number(0))]}))
                    ],
                    "register_fields":{"pc":"G","key":"I","special":"N"},
                    "special_value":{"kind":"object","identity":"object#6","className":"Object","fields":[field("value", number(0))]},
                    "rawMask": {"field":"m","value":-220457690},
                    "rawIndices": {
                        "machine": {
                            "j":{"field":"j","value":104},
                            "la":{"field":"la","value":246},
                            "ka":{"field":"ka","value":160},
                            "da":{"field":"da","value":82},
                            "o":{"field":"o","value":185}
                        },
                        "registers": {
                            "N":{"field":"N","value":131},
                            "G":{"field":"G","value":246},
                            "I":{"field":"I","value":160}
                        }
                    },
                    "decoded": {
                        "evaluationSucceeded":true,
                        "values":[
                            {"rawIndex":160,"value":number(0)},
                            {"rawIndex":246,"value":number(0)},
                            {"rawIndex":17,"value":number(41)},
                            {"rawIndex":256,"value":number(1256)}
                        ]
                    },
                    "rawTags": {"length":257,"values":[
                        {"rawIndex":17,"value":0},
                        {"rawIndex":256,"value":0}
                    ]},
                    "slot256":{
                        "rawIndex":256,
                        "raw":{"rawIndex":256,"value":number(1256)},
                        "tag":{"rawIndex":256,"value":0},
                        "decoded":{"rawIndex":256,"value":number(1256)}
                    },
                    "cells": {"rawIndex":185,"value":{
                        "kind":"array","identity":"object#4","length":1,"items":[
                            {"rawIndex":0,"value":{"kind":"object","identity":"object#5","className":"Object","fields":[field("value", number(1))]}}
                        ],"fields":[]
                    }}
                },
                "program": {"length":program.len(),"sha256":hash(program)}
            },
            "arguments": {"length":4,"values":[
                {"slot":0,"type":"object","objectId":"machine","className":"wu"},
                {"slot":1,"type":"object","objectId":"registers","className":"wF"},
                {"slot":2,"type":"object","objectId":"guard","subtype":"array","length":1},
                {"slot":3,"type":"object","objectId":"program","subtype":"typedarray","className":"Uint8Array","length":program.len()}
            ]},
            "closures": [{
                "scopeIndex":2,
                "name":null,
                "objectId":"closure",
                "startLocation":location(source, factory.0),
                "endLocation":location(source, factory.1),
                "fields":[field("captured", number(2))]
            }]
        })
    }

    fn function_spans(source: &str) -> Json {
        let mapped = spans(source);
        let mut functions = Vec::new();
        for role in mapped["roles"].as_object().unwrap().values() {
            let start = role["start_utf16"].as_u64().unwrap() as usize;
            let param_start = if role["kind"].as_str().unwrap().starts_with("Class") {
                start
            } else {
                start + source[start..].find('(').unwrap()
            };
            functions.push(json!({
                "id":role["node_id"], "kind":role["kind"], "name":role["name"],
                "start":start, "param_start":param_start, "end":role["end_utf16"]
            }));
        }
        let handler = &mapped["handlers"][0];
        let start = handler["start_utf16"].as_u64().unwrap() as usize;
        functions.push(json!({
            "id":handler["node_id"], "kind":handler["kind"], "name":handler["name"],
            "start":start, "param_start":start + source[start..].find('(').unwrap(),
            "end":handler["end_utf16"]
        }));
        json!({"schema":"decoded-function-spans-v1","source_sha256":hash(source),"functions":functions})
    }

    #[test]
    fn json_binder_constructs_the_captured_machine_without_static_recovery() {
        let source = Source::try_new_captured(SOURCE).unwrap();
        let program = [182];
        let captured = CapturedDefinition::from_json(
            &source,
            SOURCE,
            &capture(&program, &spans(SOURCE), SOURCE),
            &spans(SOURCE),
            &function_spans(SOURCE),
        )
        .unwrap();

        assert_eq!(captured.session.layout.pc, 158);
        assert_eq!(captured.session.layout.key, 200);
        assert_eq!(captured.session.layout.program, 58);
        assert_eq!(captured.session.layout.cells, 209);
        assert_eq!(captured.session.layout.special, Some(235));
        let accessors = captured.definition.run.accessors.unwrap();
        assert_eq!(accessors.read.id.as_ref().unwrap().name, "ur");
        assert_eq!(accessors.write.id.as_ref().unwrap().name, "up");
        assert!(!captured.session.state.contains_key("N"));
        assert!(
            matches!(captured.session.register_fields.get("N"), Some(Value::Number(value)) if *value == 235.0)
        );
        assert!(captured.session.special_value.is_some());
        assert!(
            captured.session.registers.iter().any(|(register, value)| {
                *register == 121 && matches!(value, Value::Number(number) if *number == 41.0)
            }),
            "registers={:?}",
            captured
                .session
                .registers
                .iter()
                .map(|(register, _)| *register)
                .collect::<Vec<_>>()
        );
        assert!(
            matches!(captured.session.state.get("j"), Some(Value::Number(value)) if *value == 0.0)
        );
        assert!(
            matches!(captured.session.fields.get("W"), Some(Value::Number(value)) if *value == 15.0)
        );
        assert!(!captured.session.fields.contains_key("Y"));
        assert!(captured.session.program_key.is_some());
        assert_eq!(captured.session.symbol_fields.len(), 1);

        let machine = Machine::from_captured(&captured, &program).unwrap();
        let instruction = machine.instruction(&program, 0, 0).unwrap();
        assert_eq!(instruction.opcode, 182);
        assert!(
            instruction.paths[0].effects.iter().any(|effect| matches!(
                effect,
                Effect::Set(8, Term::Const(Constant::Number(value))) if *value == 44.0
            )),
            "{instruction:#?}"
        );
    }

    #[test]
    fn json_binder_rejects_an_inconsistent_slot_256() {
        let source = Source::try_new_captured(SOURCE).unwrap();
        let program = [182];
        let mut capture = capture(&program, &spans(SOURCE), SOURCE);
        capture["machine"]["registers"]["slot256"]["rawIndex"] = json!(255);

        let error = expected_error(
            CapturedDefinition::from_json(
                &source,
                SOURCE,
                &capture,
                &spans(SOURCE),
                &function_spans(SOURCE),
            ),
            "inconsistent slot 256 must fail",
        );

        assert!(error.to_string().contains("slot 256"), "{error:#}");
    }

    #[test]
    fn json_binder_accepts_a_continuation_program_argument() {
        let source = Source::try_new_captured(SOURCE).unwrap();
        let program = [182];
        let mut capture = capture(&program, &spans(SOURCE), SOURCE);
        let arguments = capture["arguments"]["values"].as_array_mut().unwrap();
        arguments[3]["slot"] = json!(4);
        arguments.insert(3, json!({"slot":3,"type":"undefined"}));
        capture["arguments"]["length"] = json!(5);

        CapturedDefinition::from_json(
            &source,
            SOURCE,
            &capture,
            &spans(SOURCE),
            &function_spans(SOURCE),
        )
        .unwrap();
    }

    #[test]
    fn json_binder_binds_anonymous_arrow_handlers() {
        let text = SOURCE.replace(
            "function(yw){yw.i[8]=yw.i[121]+yw.i[209][0].value+yw.i.C.value+captured;}",
            "(yw)=>{yw.i[8]=yw.i[121]+yw.i[209][0].value+yw.i.C.value+captured;}",
        );
        let source = Source::try_new_captured(&text).unwrap();
        let program = [182];
        let captured = CapturedDefinition::from_json(
            &source,
            &text,
            &capture(&program, &spans(&text), &text),
            &spans(&text),
            &function_spans(&text),
        )
        .unwrap();

        let instruction = Machine::from_captured(&captured, &program)
            .unwrap()
            .instruction(&program, 0, 0)
            .unwrap();
        assert_eq!(instruction.opcode, 182);
    }

    #[test]
    fn json_binder_does_not_fabricate_special_index_from_machine_n() {
        let source = Source::try_new_captured(SOURCE).unwrap();
        let program = [182];
        let mut capture = capture(&program, &spans(SOURCE), SOURCE);
        capture["machine"]["registers"]["fields"]
            .as_array_mut()
            .unwrap()
            .retain(|field| field["key"]["name"] != "N");
        capture["machine"]["fields"]
            .as_array_mut()
            .unwrap()
            .push(json!({
                "key":{"kind":"name","name":"N"},"value":{"kind":"number","value":131}
            }));

        let error = expected_error(
            CapturedDefinition::from_json(
                &source,
                SOURCE,
                &capture,
                &spans(SOURCE),
                &function_spans(SOURCE),
            ),
            "machine N must not replace register-file N",
        );
        assert!(error.to_string().contains("special index"), "{error:#}");
    }

    #[test]
    fn json_binder_marks_host_bindings_unavailable() {
        let source = Source::try_new_captured(SOURCE).unwrap();
        let program = [182];
        let mut capture = capture(&program, &spans(SOURCE), SOURCE);
        capture["closures"][0]["fields"][0]["value"] = json!({
            "kind":"unavailable","className":"Window","reason":"host_or_class_object"
        });
        let captured = CapturedDefinition::from_json(
            &source,
            SOURCE,
            &capture,
            &spans(SOURCE),
            &function_spans(SOURCE),
        )
        .unwrap();

        assert!(captured
            .session
            .unavailable
            .values()
            .any(|reason| reason == "host_or_class_object"));
        let instruction = Machine::from_captured(&captured, &program)
            .unwrap()
            .instruction(&program, 0, 0)
            .unwrap();
        assert!(matches!(
            &instruction.paths[0].exit,
            crate::vm::Exit::Unfollowed { reason, .. } if reason.contains("setup stopped")
        ));
    }

    #[test]
    fn json_binder_preserves_three_actual_handler_arguments() {
        let text = SOURCE
            .replace(
                "function(yw){yw.i[8]=yw.i[121]",
                "function(yw,yL,guard){yw.i[8]=yL[121]",
            )
            .replace("+captured;}", "+captured+guard[0];}")
            .replace("(yp,d6[ym[0]])(yw)", "(yp,d6[ym[0]])(yw,yL,[2])");
        let source = Source::try_new_captured(&text).unwrap();
        let program = [182];
        let captured = CapturedDefinition::from_json(
            &source,
            &text,
            &capture(&program, &spans(&text), &text),
            &spans(&text),
            &function_spans(&text),
        )
        .unwrap();

        let instruction = Machine::from_captured(&captured, &program)
            .unwrap()
            .instruction(&program, 0, 0)
            .unwrap();
        assert!(
            instruction.paths[0].effects.iter().any(|effect| matches!(
                effect,
                Effect::Set(8, Term::Const(Constant::Number(value))) if *value == 46.0
            )),
            "{instruction:#?}"
        );
    }

    #[test]
    fn json_binder_decodes_raw_h_d_without_a_generic_reader() {
        let source = Source::try_new_captured(SOURCE).unwrap();
        let program = [182];
        let mut capture = capture(&program, &spans(SOURCE), SOURCE);
        let cells = capture["machine"]["registers"]["cells"]["value"].clone();
        let mut values = Vec::new();
        let mut tags = Vec::new();
        let mut decoded = Vec::new();
        for raw in 0..=256_i32 {
            let value = match raw {
                17 => json!({"kind":"number","value":184436329_i32 ^ 41}),
                185 => cells.clone(),
                256 => json!({"kind":"number","value":1256}),
                _ => json!({"kind":"number","value":0}),
            };
            let tag = if raw == 17 { 737745317 } else { 0 };
            let source = match raw {
                160 => "keyGetter",
                246 => "pcGetter",
                _ => "raw_H_D",
            };
            values.push(json!({"rawIndex":raw,"value":value}));
            tags.push(json!({"rawIndex":raw,"value":tag}));
            decoded.push(json!({"rawIndex":raw,"value":value,"tag":tag,"source":source}));
        }
        capture["machine"]["registers"]["values"] = json!({
            "kind":"array","identity":"object#7","length":257,"items":values,"fields":[]
        });
        capture["machine"]["registers"]["rawTags"]["values"] = json!(tags);
        capture["machine"]["registers"]["slot256"]["decoded"] = decoded[256].clone();
        capture["machine"]["registers"]["no_generic_reader"] = json!(true);
        capture["machine"]["registers"]["storage"] = json!({
            "semantics":"Stored","genericReader":false,"getterSlots":{"pc":"G","key":"I"}
        });
        capture["machine"]["registers"]["decoded"]["reader"] = json!(null);
        capture["machine"]["registers"]["decoded"]["pcGetter"] =
            json!({"kind":"function","name":"tC"});
        capture["machine"]["registers"]["decoded"]["keyGetter"] =
            json!({"kind":"function","name":"tj"});
        capture["machine"]["registers"]["decoded"]["mode"] = json!("pc_key_getters_plus_raw_H_D");
        capture["machine"]["registers"]["decoded"]["values"] = json!(decoded);
        let mut mapped = spans(SOURCE);
        mapped["roles"]
            .as_object_mut()
            .unwrap()
            .remove("register_read");

        let captured = CapturedDefinition::from_json(
            &source,
            SOURCE,
            &capture,
            &mapped,
            &function_spans(SOURCE),
        )
        .unwrap();
        assert!(captured.definition.run.accessors.is_none());
        assert!(captured.session.accessors.is_none());
        assert_eq!(
            captured.session.writer.unwrap().id.as_ref().unwrap().name,
            "up"
        );
        let instruction = Machine::from_captured(&captured, &program)
            .unwrap()
            .instruction(&program, 0, 0)
            .unwrap();
        assert!(
            instruction.paths[0].effects.iter().any(|effect| matches!(
                effect,
                Effect::Set(8, Term::Const(Constant::Number(value))) if *value == 44.0
            )),
            "{instruction:#?}"
        );
    }

    #[test]
    fn json_binder_allows_missing_special_value_when_capture_records_it() {
        let source = Source::try_new_captured(SOURCE).unwrap();
        let program = [182];
        let mut capture = capture(&program, &spans(SOURCE), SOURCE);
        capture["machine"]["registers"]["special_value"] = json!(null);
        capture["machine"]["registers"]["fields"]
            .as_array_mut()
            .unwrap()
            .retain(|field| field["key"]["name"] != "C");
        capture["missing"] = json!(["special_value:i.C"]);

        let captured = CapturedDefinition::from_json(
            &source,
            SOURCE,
            &capture,
            &spans(SOURCE),
            &function_spans(SOURCE),
        )
        .unwrap();
        assert!(captured.session.special_value.is_none());
    }

    #[test]
    fn raw_locations_map_through_decoded_strings_and_utf16() {
        let raw = "var π=\"😀\";var x=a0(`eA==`);\nfunction f(ym){return ym}";
        let decoded = "var π=\"😀\";var x=\"x\";\nfunction f(ym){return ym}";
        let map = RawDecodedMap::new(raw, decoded).unwrap();
        let raw_parameter = raw.find("(ym)").unwrap();
        let decoded_parameter = decoded.find("(ym)").unwrap();
        let raw_location = location(raw, raw_parameter);
        assert_eq!(
            location_offset(
                raw,
                1,
                raw_location["columnNumber"].as_u64().unwrap() as usize
            )
            .unwrap(),
            raw[..raw_parameter].encode_utf16().count()
        );
        assert_eq!(map.replacements.len(), 1);
        let replacement = map.replacements[0];
        assert_eq!(replacement.raw_end - replacement.raw_start, 10);
        assert_eq!(replacement.decoded_end - replacement.decoded_start, 3);

        assert_eq!(
            map.decoded_offset(&raw_location, raw).unwrap(),
            decoded[..decoded_parameter].encode_utf16().count()
        );
    }
}
