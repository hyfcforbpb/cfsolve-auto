//! Reads and writes properties on VM state and JavaScript values.

use std::borrow::Cow;
use std::rc::Rc;

use oxc::syntax::operator::BinaryOperator;

use super::builtin::{self, Builtin};
use super::run::{Evaluation, Run, Stop};
use super::semantics;
use super::trace;
use crate::js;
use crate::vm::convert::{self, MAXIMUM_LENGTH};
use crate::vm::output::{Constant, Effect, Term};
use crate::vm::registers::{Member, Slots, Stored};
use crate::vm::value::{Callable, JsString, Value};

/// A property key with text retained for named-property lookup.
#[derive(Clone)]
pub(super) enum Key<'key, 'ast> {
    Name(Cow<'key, str>),
    /// Other keys: numbers, symbols, lone-surrogate strings with no usable name, or
    /// register-dependent values.
    Value(Value<'ast>),
}

impl<'ast> From<Value<'ast>> for Key<'_, 'ast> {
    fn from(value: Value<'ast>) -> Self {
        match &value {
            Value::String(string) => match string.text() {
                Some(text) => Self::Name(Cow::Owned(text)),
                None => Self::Value(value),
            },
            _ => Self::Value(value),
        }
    }
}

impl<'key> Key<'key, '_> {
    pub(super) fn name(name: &'key str) -> Self {
        Self::Name(Cow::Borrowed(name))
    }

    fn text(&self) -> Option<&str> {
        match self {
            Self::Name(name) => Some(name),
            Self::Value(_) => None,
        }
    }

    /// Numeric key after JavaScript's `ToNumber` conversion.
    fn number(&self) -> Option<f64> {
        match self {
            Self::Name(name) => Some(js::string_number(name)),
            Self::Value(value) => value.number(),
        }
    }

    /// The key as property-name text (see [`semantics::property_key`]).
    pub(super) fn property(&self) -> Option<String> {
        match self {
            Self::Name(name) => Some(name.to_string()),
            Self::Value(value) => semantics::property_key(value),
        }
    }

    /// Calls `visit` with the property-name text (see [`Self::property`]), without allocating
    /// for names and small integers, the usual keys of object lookups.
    fn with_property<R>(&self, visit: impl FnOnce(&str) -> R) -> Option<R> {
        match self {
            Self::Name(name) => Some(visit(name)),
            // Integers below 10^15 are exact in i64 and print as plain digits; -0 prints as 0.
            Self::Value(Value::Number(number)) if number.fract() == 0.0 && number.abs() < 1e15 => {
                use std::io::Write;

                let mut buffer = [0; 20];
                let mut unwritten = &mut buffer[..];
                write!(unwritten, "{}", *number as i64).expect("20 bytes hold any i64");
                let length = 20 - unwritten.len();
                let text = std::str::from_utf8(&buffer[..length]).expect("digits are ASCII");
                Some(visit(text))
            }
            Self::Value(value) => semantics::property_key(value).map(|name| visit(&name)),
        }
    }

    fn expr(&self) -> Term {
        match self {
            Self::Name(name) => Term::Const(Constant::String(name.clone().into_owned())),
            Self::Value(value) => value.expr(),
        }
    }
}

impl<'ast> Run<'ast, '_> {
    pub(super) fn get(
        &mut self,
        object: &Value<'ast>,
        key: &Key<'_, 'ast>,
    ) -> Evaluation<'ast, Value<'ast>> {
        let result = self.get_inner(object, key);
        let result = match result {
            Ok(Value::Unavailable(reason)) => Err(Stop::unsupported(&reason)),
            result => result,
        };
        if self.trace.enabled() {
            let target = trace::value_tag(object) as u64;
            let keyhash = key.text().map(trace::stable_hash).unwrap_or(0);
            let value = match &result {
                Ok(value) => trace::value_tag(value),
                Err(_) => 255,
            };
            self.trace.get(target, keyhash, value);
        }
        result
    }

    fn get_inner(
        &mut self,
        object: &Value<'ast>,
        key: &Key<'_, 'ast>,
    ) -> Evaluation<'ast, Value<'ast>> {
        let name = key.text();
        // Arrays and strings interpret string keys as numbers only when canonically spelled.
        // Lone-surrogate keys have no usable name and produce NaN here.
        let index = match key {
            Key::Name(_) => None,
            Key::Value(value) => value.number(),
        };
        Ok(match object {
            Value::Registers
                if let Some(member) = name.and_then(|name| self.session.members.of(name)) =>
            {
                self.register_member(member)
            }
            Value::Registers | Value::RegisterSlots(Slots::Values) => {
                let register = self.register(key)?;
                if self.session.unavailable_registers.contains(&register) {
                    return Err(Stop::unsupported(&format!(
                        "captured register {register} is unavailable"
                    )));
                }
                if let Some((getter, _)) = self.register_descriptors.get(&register).cloned()
                    && matches!(object, Value::Registers)
                {
                    let Some(getter) = getter else {
                        return Ok(Value::Undefined);
                    };
                    let descriptor = self.register_descriptors.remove(&register).expect("descriptor");
                    let result = self.apply(getter, Value::Registers, Vec::new());
                    self.register_descriptors.insert(register, descriptor);
                    return result;
                }
                self.register_value(register)
            }
            Value::RegisterSlots(Slots::Tags) => {
                let register = self.register(key)?;
                self.tags
                    .get(&register)
                    .cloned()
                    .ok_or_else(|| unsupported("tag of a register", key))?
            }
            Value::Program => match (index, name) {
                (Some(index), _) => convert::index(index)
                    .and_then(|index| self.program.get(index))
                    .map_or(Value::Undefined, |byte| Value::Number(f64::from(*byte))),
                (None, Some("length")) => Value::Number(self.program.len() as f64),
                _ => return Err(unsupported("program member", key)),
            },
            Value::Machine => match (key, name) {
                (Key::Value(Value::Symbol(symbol)), _)
                    if self
                        .session
                        .program_key
                        .as_ref()
                        .is_some_and(|key| Rc::ptr_eq(key, symbol)) =>
                {
                    Value::Program
                }
                (Key::Value(Value::Symbol(symbol)), _) => {
                    let (_, field) = self
                        .session
                        .symbol_fields
                        .iter()
                        .find(|(key, _)| Rc::ptr_eq(key, symbol))
                        .ok_or_else(|| unsupported("machine member", key))?;
                    self.isolate(field)
                }
                (_, Some(name)) if self.session.unavailable_fields.contains(name) => {
                    return Err(Stop::unsupported(&format!(
                        "captured machine field {name} is unavailable"
                    )));
                }
                (_, Some(name)) => match self.session.state.get(name) {
                    Some(value) => value.clone(),
                    None => self.field(name),
                },
                _ => return Err(unsupported("machine member", key)),
            },
            // A page's realm has the same builtins; only the document differs.
            Value::Namespace(path) => match name {
                Some("document") if path.is_empty() => Value::Undefined,
                Some(name) => builtin::member(path, name),
                None => return Err(unsupported("global member", key)),
            },
            Value::Cells => match (index.and_then(convert::position), name) {
                (Some(index), _) => match &self.session.captured_cells {
                    Some(cells) => {
                        let value = cells.get(&index).cloned().ok_or_else(|| {
                            Stop::unsupported(&format!("captured cell {index} is missing"))
                        })?;
                        self.isolate(&value)
                    }
                    None => Value::Cell(index),
                },
                (None, Some(_)) => {
                    Value::symbolic(Term::Get(Box::new(Term::Cells), Box::new(key.expr())))
                }
                _ => return Err(unsupported("cells member", key)),
            },
            // A cell is an object holding one value, under whichever name
            // the script gives it.
            Value::Cell(cell) => match name {
                Some(_) => Value::symbolic(Term::Cell(*cell)),
                None => return Err(unsupported("cell member", key)),
            },
            Value::Array(elements) => match (index.or_else(|| key_index(name?)), name) {
                // Any other number names a property no array here has.
                (Some(index), _) => convert::index(index)
                    .and_then(|index| elements.borrow().get(index).cloned())
                    .unwrap_or(Value::Undefined),
                (None, Some("length")) => Value::Number(elements.borrow().len() as f64),
                (None, Some(method)) => builtin::method("Array.prototype", method)
                    .ok_or_else(|| Stop::unsupported(&format!("array method {method}")))?,
                _ => return Err(unsupported("array member", key)),
            },
            Value::String(string) => match (index.or_else(|| key_index(name?)), name) {
                (Some(index), _) => convert::index(index)
                    .and_then(|index| string.unit(index))
                    .map_or(Value::Undefined, |unit| {
                        Value::String(JsString::from(vec![unit]))
                    }),
                (None, Some("length")) => Value::Number(string.len() as f64),
                (None, Some("charCodeAt")) => {
                    Value::function(Callable::Builtin(Builtin::CharCodeAt))
                }
                (None, Some("repeat")) => Value::function(Callable::Builtin(Builtin::Repeat)),
                (None, Some(method)) if STRING_MEMBERS.contains(&method) => {
                    return Err(Stop::unsupported(&format!("string method {method}")));
                }
                // The property is absent on strings, but a handler may still try to call it,
                // such as reading `call` from a name string.
                (None, Some(_)) => Value::Undefined,
                _ => return Err(unsupported("string member", key)),
            },
            Value::Object(properties) => key
                .with_property(|name| {
                    properties
                        .borrow()
                        .iter()
                        .find(|(key, _)| key == name)
                        .map_or(Value::Undefined, |(_, value)| value.clone())
                })
                .ok_or_else(|| unsupported("object key", key))?,
            Value::Map(_) => name
                .and_then(|name| builtin::method("Map.prototype", name))
                .ok_or_else(|| unsupported("map member", key))?,
            Value::Set(_) => name
                .and_then(|name| builtin::method("Set.prototype", name))
                .ok_or_else(|| unsupported("set member", key))?,
            Value::Function(function) => {
                let Some(address) = self.function_property_owner_id(function) else {
                    return Err(Stop::unsupported("function property owner retention is missing"));
                };
                if let Some(name) = name
                    && let Some(value) = self
                        .function_properties
                        .get(&address)
                        .and_then(|properties| properties.get(name))
                {
                    return Ok(value.clone());
                }
                match (&**function, name) {
                    (_, Some("call")) => Value::function(Callable::Call(object.clone())),
                    (_, Some("apply")) => Value::function(Callable::Apply(object.clone())),
                    (_, Some("bind")) => Value::function(Callable::Bind(object.clone())),
                    (_, Some("length")) => Value::Number(callable_arity(function)),
                    (Callable::Script { name, .. }, Some("name")) => {
                        Value::string(name.unwrap_or(""))
                    }
                    (Callable::Standard(path), Some("name")) => Value::string(path),
                    (Callable::Builtin(builtin), Some("name")) => Value::string(builtin.path()),
                    (_, Some("name")) => Value::string(""),
                    (_, Some("prototype")) if has_constructor_prototype(function) => {
                        Value::Object(Rc::default())
                    }
                    (Callable::Script { function, .. }, Some("arguments" | "caller"))
                        if !self
                            .session
                            .script
                            .scoping
                            .scope_flags(function.scope_id())
                            .is_strict_mode() =>
                    {
                        Value::Null
                    }
                    (Callable::Builtin(function), Some(name)) => {
                        builtin::member(function.path(), name)
                    }
                    (Callable::Standard(path), Some(name)) => builtin::member(path, name),
                    (_, Some(_)) => Value::Undefined,
                    (_, None) => return Err(unsupported("function member", key)),
                }
            }
            Value::Symbolic(expr) => match (&**expr, name) {
                (Term::Global(path), Some(name)) => builtin::member(path, name),
                (_, Some("call")) => Value::function(Callable::Call(object.clone())),
                (_, Some("apply")) => Value::function(Callable::Apply(object.clone())),
                _ => Value::symbolic(Term::Get(Box::new((**expr).clone()), Box::new(key.expr()))),
            },
            Value::Unavailable(reason) => return Err(Stop::unsupported(reason)),
            Value::Undefined | Value::Null => {
                let error = format!("TypeError: reading {}", key.expr());
                return Err(Stop::throw(Value::string(&error)));
            }
            Value::Bool(_) | Value::Number(_) | Value::Symbol(_) => {
                return Err(unsupported("member of a primitive", key));
            }
        })
    }

    pub(super) fn set(
        &mut self,
        object: &Value<'ast>,
        key: &Key<'_, 'ast>,
        value: Value<'ast>,
    ) -> Evaluation<'ast, ()> {
        let result = self.set_inner(object, key, value.clone());
        if self.trace.enabled() {
            let target = trace::value_tag(object) as u64;
            let keyhash = key.text().map(trace::stable_hash).unwrap_or(0);
            let value = match &result {
                Ok(_) => trace::value_tag(&value),
                Err(_) => 255,
            };
            self.trace.set(target, keyhash, value);
        }
        result
    }

    fn set_inner(
        &mut self,
        object: &Value<'ast>,
        key: &Key<'_, 'ast>,
        value: Value<'ast>,
    ) -> Evaluation<'ast, ()> {
        self.setup_mutation(object);
        let layout = self.session.layout;
        match object {
            Value::Registers => match key.text().and_then(|name| self.session.members.of(name)) {
                Some(Member::Pc | Member::OtherPc) => self.set_register(layout.pc, value),
                Some(Member::Key | Member::OtherKey) => self.set_register(layout.key, value),
                // These fields have fixed values in the interpreter model.
                Some(
                    Member::Mask
                    | Member::Integer
                    | Member::PcIndex
                    | Member::KeyIndex
                    | Member::SpecialIndex
                    | Member::SpecialValue,
                ) => {}
                Some(_) => return Err(unsupported("register file member", key)),
                None => {
                    let register = self.register(key)?;
                    if let Some((_, setter)) = self.register_descriptors.get(&register).cloned() {
                        let Some(setter) = setter else {
                            return Err(Stop::throw(Value::string(
                                "TypeError: setter is undefined",
                            )));
                        };
                        let descriptor = self.register_descriptors.remove(&register).expect("descriptor");
                        let result = self.apply(setter, Value::Registers, vec![value]);
                        self.register_descriptors.insert(register, descriptor);
                        return result.map(|_| ());
                    }
                    self.write_register(register, value)
                }
            },
            Value::Function(function) => {
                let name = key
                    .property()
                    .ok_or_else(|| unsupported("function property", key))?;
                self.set_function_property(function, name, value)?;
            }
            Value::RegisterSlots(Slots::Tags) => {
                let register = self.register(key)?;
                self.set_tag(register, value);
            }
            // Value storage helpers write the tag before writing the value.
            Value::RegisterSlots(Slots::Values) => {
                let register = self.register(key)?;
                let tag = self.consume_tag(register).and_then(|tag| tag.number());
                let tag = tag.map_or(Stored::Plain, Stored::of);
                let value = match (tag, &value) {
                    // `read` decrypts on every access, but caching the decrypted value has the same
                    // result. Values copied from another register were already decrypted when first
                    // stored.
                    (Stored::Record, Value::Array(_)) => self.decrypted(value)?,
                    (tag, _) => stored(tag, value),
                };
                self.write_register(register, value);
            }
            Value::Cells => {
                let cell = key
                    .number()
                    .and_then(convert::position)
                    .ok_or_else(|| unsupported("cell index", key))?;
                self.effects.push(Effect::NewCell(cell));
            }
            Value::Cell(cell) => self.effects.push(Effect::SetCell(*cell, value.expr())),
            Value::Machine => {
                let name = key
                    .text()
                    .ok_or_else(|| unsupported("machine member", key))?;
                self.set_field(name.to_owned(), value);
            }
            Value::Array(elements) if key.text() == Some("length") => {
                self.writable(object)?;
                match value.number() {
                    Some(length) => {
                        let length = convert::length(length)
                            .filter(|&length| length < MAXIMUM_LENGTH)
                            .ok_or_else(|| unsupported("array length", key))?;
                        elements.borrow_mut().resize(length, Value::Undefined);
                    }
                    // An earlier instruction restored the stack length. Keep the known elements
                    // from this run; see `Builtin::Pop`.
                    None if value.is_symbolic() => {}
                    None => return Err(unsupported("array length", key)),
                }
            }
            Value::Array(elements) => {
                let index = match key {
                    Key::Name(name) => key_index(name),
                    Key::Value(Value::String(_)) => None,
                    Key::Value(key) => key.number(),
                };
                let index = index
                    .and_then(convert::length)
                    .filter(|&index| index < MAXIMUM_LENGTH)
                    .ok_or_else(|| unsupported("array index", key))?;
                self.writable(object)?;
                let mut elements = elements.borrow_mut();
                if elements.len() <= index {
                    elements.resize(index + 1, Value::Undefined);
                }
                elements[index] = value;
            }
            Value::Object(properties) => {
                let existing = key
                    .with_property(|name| {
                        properties
                            .borrow()
                            .iter()
                            .position(|(existing, _)| existing == name)
                    })
                    .ok_or_else(|| unsupported("object key", key))?;
                self.writable(object)?;
                let mut properties = properties.borrow_mut();
                match existing {
                    Some(index) => properties[index].1 = value,
                    None => properties.push((key.property().expect("the key has a name"), value)),
                }
            }
            Value::Symbolic(_) | Value::Namespace(_) => self.effects.push(Effect::SetProperty {
                object: Box::new(object.expr()),
                key: Box::new(key.expr()),
                value: Box::new(value.expr()),
            }),
            Value::Undefined | Value::Null => {
                let error = format!("TypeError: setting {}", key.expr());
                return Err(Stop::throw(Value::string(&error)));
            }
            _ => return Err(unsupported("setting a member", key)),
        }
        Ok(())
    }

    /// Returns the register value, using a symbolic value unless this run has assigned it.
    pub(super) fn register_value(&self, register: u8) -> Value<'ast> {
        match self.registers.get(&register) {
            Some(value) => self.refined(value),
            None => self.refined(&Value::symbolic(Term::Reg(register))),
        }
    }

    /// Sets a register, recording the write unless it moves the program counter or key.
    pub(super) fn write_register(&mut self, register: u8, value: Value<'ast>) {
        let layout = self.session.layout;
        if register != layout.pc && register != layout.key {
            self.effects.push(Effect::Set(register, value.expr()));
        }
        self.set_register(register, value);
    }

    /// Decrypts a string record using the same logic as the register file's `read` method.
    fn decrypted(&mut self, record: Value<'ast>) -> Evaluation<'ast, Value<'ast>> {
        let decoder = self
            .session
            .record_decoder
            .ok_or_else(|| Stop::unsupported("an encrypted string with no decoder"))?;
        self.script(decoder, None, Value::Undefined, vec![record])
    }

    /// A member of the register file (see [`Member`]).
    fn register_member(&self, member: Member) -> Value<'ast> {
        let layout = self.session.layout;
        match member {
            Member::Mask => Value::Number(0.0),
            Member::Integer => Value::Number(1.0),
            Member::Pc => self.register_value(layout.pc),
            Member::Key => self.register_value(layout.key),
            Member::OtherPc | Member::OtherKey => Value::Undefined,
            Member::PcIndex => Value::Number(f64::from(layout.pc)),
            Member::KeyIndex => Value::Number(f64::from(layout.key)),
            Member::SpecialIndex => Value::Number(f64::from(layout.special)),
            Member::SpecialValue => self
                .session
                .special_value
                .clone()
                .unwrap_or(Value::Undefined),
            Member::Values => Value::RegisterSlots(Slots::Values),
            Member::Tags => Value::RegisterSlots(Slots::Tags),
        }
    }

    /// Resolves the register index identified by `key`.
    pub(super) fn register(&self, key: &Key<'_, 'ast>) -> Evaluation<'ast, u8> {
        match key {
            Key::Value(value) if !matches!(value, Value::String(_)) => {
                value.number().and_then(convert::byte)
            }
            _ => None,
        }
        .ok_or_else(|| unsupported("register index", key))
    }
}

/// Parses a canonical numeric property key so `a["0"]` matches `a[0]`. Noncanonical strings
/// such as `"01"` and `"-0"` remain named properties.
fn key_index(name: &str) -> Option<f64> {
    // Most property keys are names rather than numeric strings.
    let first = name.bytes().next()?;
    if !(first.is_ascii_digit() || matches!(first, b'-' | b'I' | b'N')) {
        return None;
    }
    let number = js::string_number(name);
    (semantics::number_text(number) == name).then_some(number)
}

/// Decodes `value` stored with `tag`, matching the value returned by the register reader.
fn stored(tag: Stored, value: Value<'_>) -> Value<'_> {
    match tag {
        Stored::Integer(upper) => semantics::binary_value(
            BinaryOperator::BitwiseXOR,
            Value::Number(f64::from(upper)),
            value,
        ),
        Stored::Boolean(upper) => {
            let bits = semantics::binary_value(
                BinaryOperator::BitwiseXOR,
                value,
                Value::Number(f64::from(upper)),
            );
            semantics::binary_value(BinaryOperator::StrictInequality, bits, Value::Number(0.0))
        }
        Stored::Plain | Stored::Record => value,
    }
}

fn callable_arity(callable: &Callable<'_>) -> f64 {
    match callable {
        Callable::Script { function, .. } => function.params.items.len() as f64,
        Callable::Arrow { arrow, .. } => arrow.params.items.len() as f64,
        Callable::Bound {
            target, arguments, ..
        } => (value_arity(target) - arguments.len() as f64).max(0.0),
        Callable::Call(_) | Callable::Apply(_) | Callable::Bind(_) => 1.0,
        Callable::Standard(_) | Callable::Builtin(_) => 0.0,
    }
}

fn value_arity(value: &Value<'_>) -> f64 {
    match value {
        Value::Function(callable) => callable_arity(callable),
        _ => 0.0,
    }
}

fn has_constructor_prototype(callable: &Callable<'_>) -> bool {
    match callable {
        Callable::Script { .. } => true,
        Callable::Standard(path) => {
            path != "Proxy" && CONSTRUCTORS.contains(&path.as_str())
        }
        Callable::Builtin(builtin) => {
            builtin.path() != "Proxy" && CONSTRUCTORS.contains(&builtin.path())
        }
        _ => false,
    }
}

const CONSTRUCTORS: &[&str] = &[
    "Array",
    "ArrayBuffer",
    "BigInt",
    "Boolean",
    "DataView",
    "Date",
    "Error",
    "Float32Array",
    "Float64Array",
    "Function",
    "Int16Array",
    "Int32Array",
    "Int8Array",
    "Map",
    "Number",
    "Object",
    "Promise",
    "Proxy",
    "RangeError",
    "RegExp",
    "Set",
    "String",
    "Symbol",
    "TextDecoder",
    "TextEncoder",
    "TypeError",
    "Uint16Array",
    "Uint32Array",
    "Uint8Array",
    "Uint8ClampedArray",
    "WeakMap",
    "WeakSet",
];

pub(super) fn unsupported<'a>(what: &str, key: &Key<'_, '_>) -> Box<Stop<'a>> {
    Stop::unsupported(&format!("{what} {}", key.expr()))
}

/// Properties strings inherit from `String.prototype` and `Object.prototype`.
const STRING_MEMBERS: &[&str] = &[
    "anchor",
    "at",
    "big",
    "blink",
    "bold",
    "charAt",
    "codePointAt",
    "concat",
    "constructor",
    "endsWith",
    "fixed",
    "fontcolor",
    "fontsize",
    "hasOwnProperty",
    "includes",
    "indexOf",
    "isPrototypeOf",
    "isWellFormed",
    "italics",
    "lastIndexOf",
    "link",
    "localeCompare",
    "match",
    "matchAll",
    "normalize",
    "padEnd",
    "padStart",
    "propertyIsEnumerable",
    "replace",
    "replaceAll",
    "search",
    "slice",
    "small",
    "split",
    "startsWith",
    "strike",
    "sub",
    "substr",
    "substring",
    "sup",
    "toLocaleLowerCase",
    "toLocaleString",
    "toLocaleUpperCase",
    "toLowerCase",
    "toString",
    "toUpperCase",
    "toWellFormed",
    "trim",
    "trimEnd",
    "trimLeft",
    "trimRight",
    "trimStart",
    "valueOf",
    "__proto__",
    "__defineGetter__",
    "__defineSetter__",
    "__lookupGetter__",
    "__lookupSetter__",
];

#[cfg(test)]
mod tests {
    use super::*;
    use crate::js::ast::ParsedScript;
    use crate::vm::registers::Members;
    use crate::vm::session::{Layout, Session};

    #[test]
    fn realm_key_field_reads_the_key_register_not_a_register_index() {
        let parsed = ParsedScript::parse("t", "").unwrap();
        let mut session = Session::empty(parsed.script());
        session.members = Members::realm();
        session.layout = Layout {
            pc: 30,
            key: 50,
            program: 60,
            cells: 206,
            special: 151,
        };
        let mut run = Run::new(&session, &[], Vec::new(), None);
        run.start_at(0, 9);

        let key = run.get(&Value::Registers, &Key::name("A"));
        let Ok(key) = key else {
            panic!("realm A must read the dispatch key, not a register index");
        };

        assert_eq!(key.expr(), Value::Number(9.0).expr());
    }
}
