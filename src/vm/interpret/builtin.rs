//! Standard-library functions used by handlers and the global paths exposing them.

use std::cell::RefCell;
use std::rc::Rc;

use super::access::Key;
use super::run::{Evaluation, Run, Stop};
use super::semantics;
use crate::js;
use crate::vm::convert;
use crate::vm::output::{Constant, Term};
use crate::vm::value::{Callable, JsString, Value};

/// Defines builtins and global paths in one list. [`Builtin::path`] maps builtins to paths;
/// [`member`] resolves paths to builtins.
macro_rules! builtins {
    ($($(#[$attribute:meta])* $builtin:ident => $path:literal,)*) => {
        #[derive(Clone, Copy, Debug, PartialEq, Eq)]
        pub(crate) enum Builtin {
            $($(#[$attribute])* $builtin,)*
        }

        /// Standard-library functions supported by the interpreter, identified by global path.
        const BUILTINS: &[(Builtin, &str)] = &[$((Builtin::$builtin, $path),)*];

        impl Builtin {
            /// Returns the function's path from the global object.
            #[must_use]
            pub(crate) fn path(self) -> &'static str {
                match self {
                    $(Self::$builtin => $path,)*
                }
            }
        }
    };
}

builtins! {
    FromCharCode => "String.fromCharCode",
    Join => "Array.prototype.join",
    Slice => "Array.prototype.slice",
    Push => "Array.prototype.push",
    Pop => "Array.prototype.pop",
    IsArray => "Array.isArray",
    Sort => "Array.prototype.sort",
    HasOwnProperty => "Object.prototype.hasOwnProperty",
    CharCodeAt => "String.prototype.charCodeAt",
    Repeat => "String.prototype.repeat",
    /// `Function.prototype.call`, `apply`, and `bind`, plus `Reflect.apply` and
    /// `Reflect.construct`.
    Call => "Function.prototype.call",
    Apply => "Function.prototype.apply",
    Bind => "Function.prototype.bind",
    ReflectApply => "Reflect.apply",
    Construct => "Reflect.construct",
    DefineProperty => "Reflect.defineProperty",
    Pow => "Math.pow",
    Min => "Math.min",
    Max => "Math.max",
    Floor => "Math.floor",
    Array => "Array",
    From => "Array.from",
    Error => "Error",
    RegExp => "RegExp",
    Symbol => "Symbol",
    /// `Set` and `WeakSet`, and their methods.
    Set => "Set",
    Has => "Set.prototype.has",
    Add => "Set.prototype.add",
    Delete => "Set.prototype.delete",
    /// `Map` and `WeakMap`, and their methods.
    Map => "Map",
    MapGet => "Map.prototype.get",
    MapSet => "Map.prototype.set",
    MapHas => "Map.prototype.has",
    MapDelete => "Map.prototype.delete",
    /// Int32Array is modeled as an empty object because the script only uses it to cache values
    /// it can recompute.
    Int32Array => "Int32Array",
    /// Uint8Array backs concrete key-transform probe outputs.
    Uint8Array => "Uint8Array",
}

impl<'ast> Run<'ast, '_> {
    pub(super) fn builtin(
        &mut self,
        builtin: Builtin,
        this: Value<'ast>,
        arguments: Vec<Value<'ast>>,
    ) -> Evaluation<'ast, Value<'ast>> {
        // A call with a register-dependent result.
        let symbolic = |run: &mut Self, callee: Term| {
            Ok(run.temp(Term::Call {
                callee: Box::new(callee),
                this: None,
                arguments: arguments.iter().map(Value::expr).collect(),
            }))
        };
        let global = || Term::Global(builtin.path().into());
        let numbers = || -> Evaluation<'ast, Vec<f64>> {
            arguments
                .iter()
                .map(|argument| {
                    argument.number().ok_or_else(|| {
                        Stop::unsupported(&format!("{} of {}", builtin.path(), argument.expr()))
                    })
                })
                .collect()
        };
        // A missing argument is `undefined`.
        let argument = |index: usize| arguments.get(index).cloned().unwrap_or(Value::Undefined);
        let registers_decide = arguments.iter().any(Value::is_symbolic);
        match builtin {
            Builtin::FromCharCode if registers_decide => symbolic(self, global()),
            Builtin::FromCharCode => {
                let units: JsString = numbers()?
                    .into_iter()
                    .map(|code| js::uint32(code) as u16)
                    .collect();
                Ok(Value::String(units))
            }
            Builtin::Join => {
                let Value::Array(elements) = this else {
                    return Err(Stop::unsupported(&format!("join of {}", this.expr())));
                };
                let separator = match argument(0) {
                    Value::Undefined => JsString::from(","),
                    separator => text_units(&separator)?,
                };
                let elements = elements.borrow();
                let mut units = Vec::new();
                for (index, element) in elements.iter().enumerate() {
                    if index > 0 {
                        units.extend_from_slice(separator.units());
                    }
                    match element {
                        Value::Undefined | Value::Null => {}
                        element => units.extend_from_slice(text_units(element)?.units()),
                    }
                }
                Ok(Value::String(units.into()))
            }
            Builtin::Repeat => {
                let (Value::String(string), Some(count)) = (&this, argument(0).number()) else {
                    return symbolic(self, global());
                };
                let count = convert::length(count)
                    .filter(|&count| count.saturating_mul(string.len()) <= convert::MAXIMUM_LENGTH)
                    .ok_or_else(|| Stop::unsupported(&format!("repeating {count} times")))?;
                Ok(Value::String(JsString::from(string.units().repeat(count))))
            }
            Builtin::CharCodeAt => {
                let method = || {
                    let name = Term::Const(Constant::String("charCodeAt".into()));
                    Term::Get(Box::new(this.expr()), Box::new(name))
                };
                let string = match &this {
                    Value::String(string) if !registers_decide => string,
                    _ if registers_decide || this.is_symbolic() => return symbolic(self, method()),
                    _ => return Err(Stop::unsupported(&format!("charCodeAt of {}", this.expr()))),
                };
                // `ToIntegerOrInfinity` converts NaN and `undefined` to index 0.
                let index = argument(0).number().map_or(0.0, |index| {
                    if index.is_nan() { 0.0 } else { index.trunc() }
                });
                let unit = (index >= 0.0)
                    .then(|| string.unit(index as usize))
                    .flatten();
                Ok(Value::Number(unit.map_or(f64::NAN, f64::from)))
            }
            Builtin::Call => self.invoke(&Callable::Call(this), Value::Undefined, arguments),
            Builtin::Apply => self.invoke(&Callable::Apply(this), Value::Undefined, arguments),
            Builtin::Bind => self.invoke(&Callable::Bind(this), Value::Undefined, arguments),
            Builtin::ReflectApply => {
                let mut arguments = arguments.into_iter();
                let target = arguments.next().unwrap_or(Value::Undefined);
                let rest: Vec<Value<'ast>> = arguments.collect();
                self.invoke(&Callable::Apply(target), Value::Undefined, rest)
            }
            Builtin::Construct => {
                let target = argument(0);
                match argument(1) {
                    Value::Array(list) => {
                        let list = list.borrow().clone();
                        self.construct(target, list)
                    }
                    list => Err(Stop::unsupported(&format!(
                        "constructing over {}",
                        list.expr()
                    ))),
                }
            }
            Builtin::DefineProperty => {
                let [target, key, descriptor] = arguments.as_slice() else {
                    return Err(Stop::throw(Value::string(
                        "TypeError: Reflect.defineProperty expects three arguments",
                    )));
                };
                if matches!(target, Value::Function(_) | Value::Array(_) | Value::Object(_)) {
                    let (has_value, data, accessor) = {
                        let Value::Object(properties) = descriptor else {
                            return Err(Stop::throw(Value::string(
                                "TypeError: property descriptor must be an object",
                            )));
                        };
                        let properties = properties.borrow();
                        let has = |name: &str| {
                            properties.iter().any(|(property, _)| property == name)
                        };
                        (
                            has("value"),
                            has("value") || has("writable"),
                            has("get") || has("set"),
                        )
                    };
                    if data && accessor {
                        return Err(Stop::throw(Value::string(
                            "TypeError: descriptor cannot be both data and accessor",
                        )));
                    }
                    if accessor {
                        return Err(Stop::unsupported(
                            "defineProperty accessors on ordinary objects",
                        ));
                    }
                    if !has_value {
                        return Err(Stop::unsupported(
                            "defineProperty without a captured data value",
                        ));
                    }
                    let value = self.get(descriptor, &Key::name("value"))?;
                    self.set(target, &Key::from(key.clone()), value)?;
                    return Ok(Value::Bool(true));
                }
                if !matches!(target, Value::Registers) {
                    return Err(Stop::unsupported("defineProperty on this target"));
                }
                let register = self.register(&Key::from(key.clone()))?;
                if let Value::Object(properties) = descriptor {
                    let properties = properties.borrow();
                    let has = |name: &str| {
                        properties.iter().any(|(property, _)| property == name)
                    };
                    if (has("value") || has("writable")) && (has("get") || has("set")) {
                        return Err(Stop::throw(Value::string(
                            "TypeError: descriptor cannot be both data and accessor",
                        )));
                    }
                }
                let get = self.get(descriptor, &Key::name("get"))?;
                let set = self.get(descriptor, &Key::name("set"))?;
                if !matches!(get, Value::Function(_) | Value::Undefined)
                    || !matches!(set, Value::Function(_) | Value::Undefined)
                {
                    return Err(Stop::throw(Value::string(
                        "TypeError: accessor must be a function or undefined",
                    )));
                }
                let get = (!matches!(get, Value::Undefined)).then_some(get);
                let set = (!matches!(set, Value::Undefined)).then_some(set);
                self.set_register_descriptor(register, (get, set));
                Ok(Value::Bool(true))
            }
            Builtin::Slice => {
                let Value::Array(elements) = &this else {
                    return self.apply(Value::symbolic(global()), this, arguments);
                };
                let elements = elements.borrow();
                let length = elements.len() as f64;
                // `ToIntegerOrInfinity` interprets negative bounds relative to the end.
                let bound = |value: Value<'ast>, default: f64| -> Evaluation<'ast, usize> {
                    let value = match value {
                        Value::Undefined => default,
                        value => value.number().ok_or_else(|| {
                            Stop::unsupported(&format!("slice at {}", value.expr()))
                        })?,
                    };
                    let value = if value.is_nan() { 0.0 } else { value.trunc() };
                    let value = if value < 0.0 { length + value } else { value };
                    Ok(value.clamp(0.0, length) as usize)
                };
                let start = bound(argument(0), 0.0)?;
                let end = bound(argument(1), length)?;
                Ok(Value::array(elements[start..end.max(start)].to_vec()))
            }
            Builtin::Push => {
                let Value::Array(elements) = &this else {
                    return self.apply(Value::symbolic(global()), this, arguments);
                };
                self.writable(&this)?;
                let mut elements = elements.borrow_mut();
                elements.extend(arguments);
                Ok(Value::Number(elements.len() as f64))
            }
            // Handlers start with constructor-created stacks that earlier instructions may have
            // filled. Popping beyond values pushed in this run returns a value from an earlier
            // instruction.
            Builtin::Pop => {
                let Value::Array(elements) = &this else {
                    return self.apply(Value::symbolic(global()), this, arguments);
                };
                self.writable(&this)?;
                let popped = elements.borrow_mut().pop();
                match popped {
                    Some(value) => Ok(value),
                    None => symbolic(self, global()),
                }
            }
            Builtin::IsArray => match argument(0) {
                Value::Array(_) => Ok(Value::Bool(true)),
                value if value.is_symbolic() => symbolic(self, global()),
                _ => Ok(Value::Bool(false)),
            },
            Builtin::Sort => {
                let Value::Array(elements) = &this else {
                    return self.apply(Value::symbolic(global()), this, arguments);
                };
                let comparator = argument(0);
                if !matches!(comparator, Value::Function(_)) {
                    return Err(Stop::unsupported("sort without a comparator"));
                }
                self.writable(&this)?;
                let mut sorted = elements.borrow().clone();
                for index in 1..sorted.len() {
                    let mut current = index;
                    while current > 0 {
                        let order = self.apply(
                            comparator.clone(),
                            Value::Undefined,
                            vec![sorted[current - 1].clone(), sorted[current].clone()],
                        )?;
                        let order = order.number().ok_or_else(|| {
                            Stop::unsupported("a nonnumeric sort comparator result")
                        })?;
                        if order.is_nan() || order <= 0.0 {
                            break;
                        }
                        sorted.swap(current - 1, current);
                        current -= 1;
                    }
                }
                *elements.borrow_mut() = sorted;
                Ok(this.clone())
            }
            Builtin::HasOwnProperty => {
                let name = Key::from(argument(0))
                    .property()
                    .ok_or_else(|| Stop::unsupported("an own property key"))?;
                let index = || {
                    convert::index(js::string_number(&name))
                        .filter(|index| index.to_string() == name)
                };
                let owns = match &this {
                    Value::Array(elements) => {
                        name == "length"
                            || index().is_some_and(|index| index < elements.borrow().len())
                    }
                    Value::Object(properties) => properties
                        .borrow()
                        .iter()
                        .any(|(property, _)| property == &name),
                    Value::String(string) => {
                        name == "length" || index().is_some_and(|index| index < string.len())
                    }
                    Value::Function(callable) => {
                        let Some(address) = self.function_property_owner_id(callable) else {
                            return Err(Stop::unsupported(
                                "function property owner retention is missing",
                            ));
                        };
                        let custom = self
                            .function_properties
                            .get(&address)
                            .is_some_and(|properties| properties.contains_key(&name));
                        custom
                            || match name.as_str() {
                                "length" | "name" => true,
                                "arguments" | "caller" => match &**callable {
                                    Callable::Script { function, .. } => !self
                                        .session
                                        .script
                                        .scoping
                                        .scope_flags(function.scope_id())
                                        .is_strict_mode(),
                                    _ => false,
                                },
                                "prototype" => match &**callable {
                                    Callable::Script { .. } => true,
                                    Callable::Standard(path) => {
                                        path != "Proxy" && CONSTRUCTORS.contains(&path.as_str())
                                    }
                                    Callable::Builtin(builtin) => {
                                        builtin.path() != "Proxy"
                                            && CONSTRUCTORS.contains(&builtin.path())
                                    }
                                    _ => false,
                                },
                                _ => false,
                            }
                    }
                    Value::Registers => index().is_some_and(|index| {
                        u8::try_from(index).ok().is_some_and(|register| {
                            self.registers.contains_key(&register)
                                || self.register_descriptors.contains_key(&register)
                        })
                    }),
                    Value::Set(_)
                    | Value::Map(_)
                    | Value::Bool(_)
                    | Value::Number(_)
                    | Value::Symbol(_) => false,
                    Value::Undefined | Value::Null => {
                        return Err(Stop::throw(Value::string(
                            "TypeError: hasOwnProperty of null or undefined",
                        )));
                    }
                    _ => return Err(Stop::unsupported("own properties of this value")),
                };
                Ok(Value::Bool(owns))
            }
            Builtin::Pow | Builtin::Min | Builtin::Max | Builtin::Floor if registers_decide => {
                symbolic(self, global())
            }
            Builtin::Pow => {
                let values = numbers()?;
                let value = |index: usize| values.get(index).copied().unwrap_or(f64::NAN);
                Ok(Value::Number(semantics::exponentiate(value(0), value(1))))
            }
            Builtin::Floor => {
                let value = numbers()?.first().copied().unwrap_or(f64::NAN);
                Ok(Value::Number(value.floor()))
            }
            Builtin::Min | Builtin::Max => {
                let values = numbers()?;
                // Except for NaN, `total_cmp` matches this numeric ordering, including -0
                // before +0.
                let value = if values.iter().any(|value| value.is_nan()) {
                    f64::NAN
                } else if builtin == Builtin::Min {
                    let minimum = values.into_iter().min_by(f64::total_cmp);
                    minimum.unwrap_or(f64::INFINITY)
                } else {
                    let maximum = values.into_iter().max_by(f64::total_cmp);
                    maximum.unwrap_or(f64::NEG_INFINITY)
                };
                Ok(Value::Number(value))
            }
            Builtin::Array => match arguments.as_slice() {
                [Value::Number(length)] => match convert::length(*length) {
                    Some(length) => Ok(Value::array(vec![Value::Undefined; length])),
                    None if convert::position(*length).is_some() => {
                        Err(Stop::unsupported(&format!("an array of {length} elements")))
                    }
                    None => Err(Stop::throw(Value::string(&format!(
                        "RangeError: invalid array length {length}"
                    )))),
                },
                [length] if length.is_symbolic() => symbolic(self, global()),
                _ => Ok(Value::array(arguments)),
            },
            Builtin::From => {
                let elements: Vec<Value<'ast>> = match argument(0) {
                    Value::Array(elements) => elements.borrow().clone(),
                    source @ Value::Object(_) => {
                        let length = self.get(&source, &Key::name("length"))?;
                        let length =
                            length.number().and_then(convert::length).ok_or_else(|| {
                                let length = length.expr();
                                Stop::unsupported(&format!("Array.from of length {length}"))
                            })?;
                        (0..length)
                            .map(|index| {
                                self.get(&source, &Key::Value(Value::Number(index as f64)))
                            })
                            .collect::<Evaluation<'ast, _>>()?
                    }
                    source => {
                        return Err(Stop::unsupported(&format!(
                            "Array.from of {}",
                            source.expr()
                        )));
                    }
                };
                let map = match argument(1) {
                    Value::Undefined => return Ok(Value::array(elements)),
                    map => map,
                };
                let mut mapped = Vec::with_capacity(elements.len());
                for (index, element) in elements.into_iter().enumerate() {
                    let index = Value::Number(index as f64);
                    mapped.push(self.apply(map.clone(), Value::Undefined, vec![element, index])?);
                }
                Ok(Value::array(mapped))
            }
            Builtin::Symbol => Ok(Value::Symbol(Rc::new(()))),
            Builtin::Uint8Array => match arguments.as_slice() {
                [] => Ok(Value::array(Vec::new())),
                [Value::Number(length)]
                    if length.is_finite()
                        && *length >= 0.0
                        && length.fract() == 0.0
                        && *length <= 1_000_000.0 =>
                {
                    Ok(Value::array(vec![Value::Number(0.0); *length as usize]))
                }
                [Value::Number(length)] if *length > 1_000_000.0 => {
                    Err(Stop::unsupported("execution fuel exhausted"))
                }
                [Value::Array(elements)] => Ok(Value::array(elements.borrow().clone())),
                _ => Ok(self.temp(Term::Call {
                    callee: Box::new(Term::Global("Uint8Array".into())),
                    this: None,
                    arguments: arguments.iter().map(Value::expr).collect(),
                })),
            },
            Builtin::Int32Array => Ok(Value::Object(Rc::default())),
            Builtin::Set => match argument(0) {
                Value::Undefined | Value::Null => Ok(Value::Set(Rc::default())),
                Value::Array(elements) => {
                    let elements = elements.borrow();
                    let mut members = Vec::new();
                    for element in elements.iter() {
                        // Retain register-dependent members. Possible duplicates do not affect
                        // the supported set operations.
                        if contains(&members, element) != Some(true) {
                            members.push(element.clone());
                        }
                    }
                    Ok(Value::Set(Rc::new(RefCell::new(members))))
                }
                source => Err(Stop::unsupported(&format!("a set of {}", source.expr()))),
            },
            Builtin::Has | Builtin::Add | Builtin::Delete => {
                let Value::Set(members) = &this else {
                    return self.apply(Value::symbolic(global()), this, arguments);
                };
                let key = argument(0);
                match builtin {
                    // Objects in the machine's validation sets were checked when created.
                    Builtin::Has
                        if matches!(
                            key,
                            Value::Machine | Value::Registers | Value::Program | Value::Cells
                        ) =>
                    {
                        Ok(Value::Bool(true))
                    }
                    Builtin::Has => match contains(&members.borrow(), &key) {
                        Some(contained) => Ok(Value::Bool(contained)),
                        None => {
                            let has = Term::Const(Constant::String("has".into()));
                            symbolic(self, Term::Get(Box::new(this.expr()), Box::new(has)))
                        }
                    },
                    Builtin::Add => {
                        if contains(&members.borrow(), &key) == Some(false) {
                            self.writable(&this)?;
                            members.borrow_mut().push(key);
                        }
                        Ok(this.clone())
                    }
                    _ => {
                        self.writable(&this)?;
                        let mut members = members.borrow_mut();
                        let before = members.len();
                        members.retain(|member| {
                            semantics::same_value_zero(member, &key) != Some(true)
                        });
                        Ok(Value::Bool(members.len() < before))
                    }
                }
            }
            Builtin::Map => match argument(0) {
                Value::Undefined | Value::Null => Ok(Value::Map(Rc::default())),
                source => Err(Stop::unsupported(&format!("a map of {}", source.expr()))),
            },
            // Handlers start with constructor-created maps, such as the program closure registry.
            // Earlier instructions may have filled them. Treat keys that depend on register values
            // as absent.
            Builtin::MapGet | Builtin::MapSet | Builtin::MapHas | Builtin::MapDelete => {
                let Value::Map(entries) = &this else {
                    return self.apply(Value::symbolic(global()), this, arguments);
                };
                let key = argument(0);
                let position = entries
                    .borrow()
                    .iter()
                    .position(|(member, _)| semantics::same_value_zero(member, &key) == Some(true));
                match builtin {
                    Builtin::MapGet => Ok(position.map_or(Value::Undefined, |position| {
                        entries.borrow()[position].1.clone()
                    })),
                    Builtin::MapHas => Ok(Value::Bool(position.is_some())),
                    Builtin::MapSet => {
                        let value = argument(1);
                        self.writable(&this)?;
                        let mut entries = entries.borrow_mut();
                        match position {
                            Some(position) => entries[position].1 = value,
                            None => entries.push((key, value)),
                        }
                        Ok(this.clone())
                    }
                    _ => {
                        if let Some(position) = position {
                            self.writable(&this)?;
                            entries.borrow_mut().remove(position);
                        }
                        Ok(Value::Bool(position.is_some()))
                    }
                }
            }
            Builtin::Error => Ok(Value::Object(Rc::new(RefCell::new(vec![(
                "name".into(),
                Value::string("Error"),
            )])))),
            Builtin::RegExp => Ok(Value::symbolic(Term::Call {
                callee: Box::new(global()),
                this: None,
                arguments: arguments.iter().map(Value::expr).collect(),
            })),
        }
    }
}

/// Tests membership using `SameValueZero`, unless the result depends on registers.
fn contains<'a>(members: &[Value<'a>], key: &Value<'a>) -> Option<bool> {
    let mut unknown = false;
    for member in members {
        match semantics::same_value_zero(member, key) {
            Some(true) => return Some(true),
            Some(false) => {}
            None => unknown = true,
        }
    }
    (!unknown).then_some(false)
}

/// Applies `ToString` when the value is determined by program bytes.
fn text_units<'a>(value: &Value<'a>) -> Evaluation<'a, JsString> {
    semantics::text(value).ok_or_else(|| match value {
        Value::Symbolic(_) => Stop::unsupported(&format!("joining {}", value.expr())),
        value => Stop::unsupported(&format!("text of {}", value.expr())),
    })
}

/// Resolves a builtin at `object.name` without constructing its full path.
fn builtin_at(object: &str, name: &str) -> Option<Builtin> {
    BUILTINS
        .iter()
        .find(|(_, path)| is_member(path, object, name))
        .map(|&(builtin, _)| builtin)
}

/// Resolves instance method `name` inherited from `prototype`.
pub(super) fn method<'a>(prototype: &str, name: &str) -> Option<Value<'a>> {
    builtin_at(prototype, name).map(|builtin| Value::function(Callable::Builtin(builtin)))
}

/// Resolves the global at `object.name`, or `name` when the object path is empty.
pub(super) fn member<'a>(object: &str, name: &str) -> Value<'a> {
    if let Some(builtin) = builtin_at(object, name) {
        return Value::function(Callable::Builtin(builtin));
    }
    const MAX_FLAT_GLOBAL_PATH: usize = 1024;
    if !object.is_empty()
        && object.len().saturating_add(name.len()).saturating_add(1) > MAX_FLAT_GLOBAL_PATH
    {
        return Value::symbolic(Term::Get(
            Box::new(Term::Global(object.to_owned())),
            Box::new(Term::Const(Constant::String(name.to_owned()))),
        ));
    }
    let path = match object {
        "" => name.to_owned(),
        object => format!("{object}.{name}"),
    };
    match &*path {
        "WeakSet" => Value::function(Callable::Builtin(Builtin::Set)),
        "WeakMap" => Value::function(Callable::Builtin(Builtin::Map)),
        "Number.NaN" => Value::Number(f64::NAN),
        "Number.POSITIVE_INFINITY" => Value::Number(f64::INFINITY),
        "Number.NEGATIVE_INFINITY" => Value::Number(f64::NEG_INFINITY),
        "Atomics" | "Intl" | "JSON" | "Math" | "Reflect" => Value::Namespace(Rc::new(path)),
        _ if is_standard_function(&path) => Value::function(Callable::Standard(path)),
        _ => Value::symbolic(Term::Global(path)),
    }
}

/// Whether `path` is `object.name`, or `name` when `object` is empty.
fn is_member(path: &str, object: &str, name: &str) -> bool {
    match object {
        "" => path == name,
        object => {
            path.strip_prefix(object)
                .and_then(|rest| rest.strip_prefix('.'))
                == Some(name)
        }
    }
}

/// Checks for a function shared by every realm, as scripts do before trusting a realm's
/// builtins.
fn is_standard_function(path: &str) -> bool {
    match path.split_once('.') {
        None => CONSTRUCTORS.contains(&path),
        Some(("Reflect", _)) => true,
        Some(("Math", name)) => name.starts_with(|first: char| first.is_ascii_lowercase()),
        Some(_) => STATIC_FUNCTIONS.contains(&path),
    }
}

pub(super) const CONSTRUCTORS: &[&str] = &[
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

const STATIC_FUNCTIONS: &[&str] = &[
    "Array.from",
    "Array.isArray",
    "Array.of",
    "ArrayBuffer.isView",
    "Number.isFinite",
    "Number.isInteger",
    "Number.isNaN",
    "Object.assign",
    "Object.create",
    "Object.defineProperty",
    "Object.entries",
    "Object.freeze",
    "Object.getOwnPropertyDescriptor",
    "Object.getOwnPropertyNames",
    "Object.getPrototypeOf",
    "Object.keys",
    "Object.values",
    "String.fromCharCode",
];

#[cfg(test)]
mod tests {
    use oxc::ast::AstKind;
    use oxc::syntax::operator::BinaryOperator;

    use super::super::{Run, semantics};
    use super::*;
    use crate::js::ast::ParsedScript;
    use crate::vm::session::Session;

    fn number(value: Evaluation<'_, Value<'_>>) -> f64 {
        match value {
            Ok(Value::Number(number)) => number,
            _ => panic!("not a number"),
        }
    }

    #[test]
    fn math_follows_javascript() {
        let parsed = ParsedScript::parse("t", "").expect("an empty script parses");
        let mut session = Session::empty(parsed.script());
        session.layout = crate::vm::session::Layout {
            pc: 0,
            key: 1,
            program: 2,
            cells: 3,
            special: 0,
        };
        let mut run = Run::method(&session);
        let mut call = |builtin, arguments: &[f64]| {
            let arguments = arguments.iter().copied().map(Value::Number).collect();
            number(run.builtin(builtin, Value::Undefined, arguments))
        };
        assert!(call(Builtin::Min, &[0.0, -0.0]).is_sign_negative());
        assert!(call(Builtin::Max, &[-0.0, 0.0]).is_sign_positive());
        assert!(call(Builtin::Max, &[1.0, f64::NAN, 2.0]).is_nan());
        assert_eq!(call(Builtin::Min, &[]), f64::INFINITY);
        assert!(call(Builtin::Pow, &[1.0, f64::INFINITY]).is_nan());
        assert!(call(Builtin::Pow, &[2.0]).is_nan());
        assert!(call(Builtin::Floor, &[]).is_nan());
    }

    #[test]
    fn own_property_checks_array_indices_and_object_names() {
        let parsed = ParsedScript::parse(
            "t",
            "function sloppy() {} function strictFn() { 'use strict'; } var arrow = () => {};",
        )
        .expect("function fixtures parse");
        let mut session = Session::empty(parsed.script());
        session.layout = crate::vm::session::Layout {
            pc: 0,
            key: 1,
            program: 2,
            cells: 3,
            special: 0,
        };
        let mut run = Run::method(&session);
        run.start_at(0, 9);
        let has_own = member("Object.prototype", "hasOwnProperty");
        let mut owns = |this, key| {
            matches!(
                run.apply(has_own.clone(), this, vec![key]),
                Ok(Value::Bool(true))
            )
        };
        let array = Value::array(vec![Value::Number(10.0), Value::Undefined]);
        assert!(owns(array.clone(), Value::Number(0.0)));
        assert!(owns(array.clone(), Value::string("length")));
        assert!(!owns(array, Value::Number(2.0)));
        let object = Value::Object(Rc::new(RefCell::new(vec![(
            "answer".into(),
            Value::Number(42.0),
        )])));
        assert!(owns(object.clone(), Value::string("answer")));
        assert!(!owns(object, Value::string("missing")));
        let function = Value::function(Callable::Builtin(Builtin::Array));
        assert!(owns(function.clone(), Value::string("length")));
        assert!(owns(function.clone(), Value::string("name")));
        assert!(owns(function.clone(), Value::string("prototype")));
        assert!(!owns(function, Value::string("custom")));
        let method = Value::function(Callable::Standard("Math.pow".into()));
        assert!(!owns(method, Value::string("prototype")));
        let bound = Value::function(Callable::Bind(Value::Undefined));
        assert!(!owns(bound, Value::string("prototype")));
        let sloppy = Value::function(Callable::Script {
            name: Some("sloppy"),
            function: parsed
                .script()
                .functions()
                .find(|function| function.id.as_ref().is_some_and(|id| id.name == "sloppy"))
                .unwrap(),
            scope: None,
        });
        assert!(owns(sloppy.clone(), Value::string("arguments")));
        assert!(owns(sloppy, Value::string("caller")));
        let strict = Value::function(Callable::Script {
            name: Some("strictFn"),
            function: parsed
                .script()
                .functions()
                .find(|function| function.id.as_ref().is_some_and(|id| id.name == "strictFn"))
                .unwrap(),
            scope: None,
        });
        assert!(!owns(strict.clone(), Value::string("arguments")));
        assert!(!owns(strict, Value::string("caller")));
        let arrow = parsed
            .script()
            .nodes
            .iter()
            .find_map(|node| AstKind::as_arrow_function_expression(node.kind()))
            .expect("arrow fixture");
        let arrow = Value::function(Callable::Arrow {
            arrow,
            this: Value::Undefined,
            scope: None,
        });
        assert!(owns(arrow.clone(), Value::string("length")));
        assert!(owns(arrow.clone(), Value::string("name")));
        assert!(!owns(arrow.clone(), Value::string("arguments")));
        assert!(!owns(arrow.clone(), Value::string("caller")));
        assert!(!owns(arrow, Value::string("prototype")));
        let proxy = Value::function(Callable::Standard("Proxy".into()));
        assert!(!owns(proxy, Value::string("prototype")));
        assert!(owns(Value::Registers, Value::Number(0.0)));
        assert!(owns(Value::Registers, Value::Number(1.0)));
        assert!(!owns(Value::Registers, Value::Number(17.0)));
    }

    #[test]
    fn sort_runs_the_supplied_numeric_comparator() {
        let parsed = ParsedScript::parse("t", "function compare(a, b) { return a - b; }")
            .expect("comparator parses");
        let session = Session::empty(parsed.script());
        let mut run = Run::method(&session);
        let comparator = Value::function(Callable::Script {
            name: Some("compare"),
            function: session.declared("compare"),
            scope: None,
        });
        let sort = member("Array.prototype", "sort");
        let array = Value::array(vec![
            Value::Number(3.0),
            Value::Number(1.0),
            Value::Number(2.0),
        ]);
        let sorted = run.apply(sort, array, vec![comparator]);
        let Ok(Value::Array(elements)) = sorted else {
            panic!("comparator sort failed")
        };
        assert!(matches!(
            &elements.borrow()[..],
            [Value::Number(1.0), Value::Number(2.0), Value::Number(3.0)]
        ));
    }

    #[test]
    fn function_define_property_writes_length_and_custom_values() {
        let parsed = ParsedScript::parse("t", "function f(a, b) {}").expect("function fixture parses");
        let session = Session::empty(parsed.script());
        let mut run = Run::method(&session);
        let function = Value::function(Callable::Script {
            name: Some("f"),
            function: session.declared("f"),
            scope: None,
        });
        let define = member("Reflect", "defineProperty");
        let has_own = member("Object.prototype", "hasOwnProperty");
        for (key, value) in [("length", 3.0), ("custom", 42.0)] {
            let descriptor = Value::Object(Rc::new(RefCell::new(vec![(
                "value".into(),
                Value::Number(value),
            )])));
            let result = run.apply(
                define.clone(),
                Value::Undefined,
                vec![function.clone(), Value::string(key), descriptor],
            );
            assert!(
                matches!(result, Ok(Value::Bool(true))),
                "function data defineProperty must return true"
            );
            let Ok(read) = run.get(&function, &Key::name(key)) else {
                panic!("reading function data property failed")
            };
            assert_eq!(read.number(), Some(value));
            assert!(matches!(
                run.apply(has_own.clone(), function.clone(), vec![Value::string(key)]),
                Ok(Value::Bool(true))
            ));
        }
    }

    #[test]
    fn ordinary_define_property_writes_data_values() {
        let parsed = ParsedScript::parse("t", "").expect("an empty script parses");
        let session = Session::empty(parsed.script());
        let mut run = Run::method(&session);
        let define = member("Reflect", "defineProperty");
        let object = Value::Object(Rc::default());
        let descriptor = Value::Object(Rc::new(RefCell::new(vec![(
            "value".into(),
            Value::Number(42.0),
        )])));
        let result = run.apply(
            define,
            Value::Undefined,
            vec![object.clone(), Value::string("answer"), descriptor],
        );
        assert!(
            matches!(result, Ok(Value::Bool(true))),
            "ordinary data defineProperty must return true"
        );
        let Ok(value) = run.get(&object, &Key::name("answer")) else {
            panic!("reading the defined data property failed")
        };
        assert_eq!(value.number(), Some(42.0));
    }

    #[test]
    fn ordinary_define_property_rejects_accessor_descriptors() {
        let parsed = ParsedScript::parse("t", "function read() { return 41; }")
            .expect("accessor fixture parses");
        let session = Session::empty(parsed.script());
        let mut run = Run::method(&session);
        let define = member("Reflect", "defineProperty");
        let object = Value::Object(Rc::default());
        let getter = Value::function(Callable::Script {
            name: Some("read"),
            function: session.declared("read"),
            scope: None,
        });
        for (properties, mixed) in [
            (vec![("get".into(), getter.clone())], false),
            (
                vec![
                    ("get".into(), getter),
                    ("value".into(), Value::Number(42.0)),
                ],
                true,
            ),
        ] {
            let descriptor = Value::Object(Rc::new(RefCell::new(properties)));
            let result = run.apply(
                define.clone(),
                Value::Undefined,
                vec![object.clone(), Value::string("answer"), descriptor],
            );
            match result {
                Err(stop) if mixed => assert!(matches!(*stop, Stop::Throw(_))),
                Err(stop) => assert!(matches!(*stop, Stop::Unsupported(_))),
                Ok(_) => panic!("accessor descriptor was miscompiled as a data property"),
            }
        }
    }

    #[test]
    fn array_define_property_writes_an_index_value() {
        let parsed = ParsedScript::parse("t", "").expect("an empty script parses");
        let session = Session::empty(parsed.script());
        let mut run = Run::method(&session);
        let array = Value::array(Vec::new());
        let descriptor = Value::Object(Rc::new(RefCell::new(vec![(
            "value".into(),
            Value::Number(42.0),
        )])));
        let result = run.apply(
            member("Reflect", "defineProperty"),
            Value::Undefined,
            vec![array.clone(), Value::Number(0.0), descriptor],
        );
        assert!(matches!(result, Ok(Value::Bool(true))));
        let Ok(value) = run.get(&array, &Key::from(Value::Number(0.0))) else {
            panic!("reading the defined array element failed")
        };
        assert_eq!(value.number(), Some(42.0));
    }

    #[test]
    fn register_accessors_define_use_and_roll_back_properties() {
        let parsed = ParsedScript::parse(
            "t",
            "function read() { return 41; } function write(value) { this[7] = value; }",
        )
        .expect("accessor fixtures parse");
        let session = Session::empty(parsed.script());
        let mut run = Run::method(&session);
        let has_own = member("Object.prototype", "hasOwnProperty");
        let define = member("Reflect", "defineProperty");
        let descriptor = Value::Object(Rc::new(RefCell::new(vec![
            (
                "get".into(),
                Value::function(Callable::Script {
                    name: Some("read"),
                    function: session.declared("read"),
                    scope: None,
                }),
            ),
            (
                "set".into(),
                Value::function(Callable::Script {
                    name: Some("write"),
                    function: session.declared("write"),
                    scope: None,
                }),
            ),
        ])));
        let key = Key::from(Value::Number(7.0));
        assert!(!matches!(
            run.apply(has_own.clone(), Value::Registers, vec![Value::Number(7.0)]),
            Ok(Value::Bool(true))
        ));
        let checkpoint = run.checkpoint();
        let result = run.apply(
            define,
            Value::Undefined,
            vec![Value::Registers, Value::Number(7.0), descriptor],
        );
        assert!(
            matches!(result, Ok(Value::Bool(true))),
            "register accessor defineProperty must return true"
        );
        assert!(matches!(
            run.apply(has_own, Value::Registers, vec![Value::Number(7.0)]),
            Ok(Value::Bool(true))
        ));
        let Ok(read) = run.get(&Value::Registers, &key) else {
            panic!("register getter failed")
        };
        assert_eq!(read.number(), Some(41.0));
        if let Err(stop) = run.set(&Value::Registers, &key, Value::Number(23.0)) {
            panic!(
                "register setter failed: {}",
                match *stop {
                    Stop::Throw(value) => format!("throw {}", value.expr()),
                    Stop::Unsupported(reason) => reason,
                }
            );
        }
        assert_eq!(run.register_value(7).number(), Some(23.0));
        run.restore(checkpoint);
        assert!(!matches!(
            run.apply(member("Object.prototype", "hasOwnProperty"), Value::Registers, vec![
                Value::Number(7.0)
            ]),
            Ok(Value::Bool(true))
        ));

        let mixed = Value::Object(Rc::new(RefCell::new(vec![
            ("value".into(), Value::Number(0.0)),
            ("get".into(), Value::Undefined),
        ])));
        assert!(matches!(
            run.apply(
                member("Reflect", "defineProperty"),
                Value::Undefined,
                vec![Value::Registers, Value::Number(8.0), mixed],
            ),
            Err(stop) if matches!(*stop, Stop::Throw(_))
        ));
    }

    /// Checks `SameValueZero` membership: the set contains 1, "1", NaN, and 0 after duplicate
    /// removal.
    #[test]
    fn a_set_keeps_each_member_once() {
        let parsed = ParsedScript::parse("t", "").expect("an empty script parses");
        let session = Session::empty(parsed.script());
        let mut run = Run::method(&session);
        let source = [1.0, 1.0, f64::NAN, f64::NAN, 0.0, -0.0].map(Value::Number);
        let mut source = source.to_vec();
        source.insert(2, Value::string("1"));
        let Ok(Value::Set(members)) =
            run.builtin(Builtin::Set, Value::Undefined, vec![Value::array(source)])
        else {
            panic!("new Set of an array is not a set");
        };
        assert_eq!(members.borrow().len(), 4);
        let mut has = |key: f64| {
            let set = Value::Set(members.clone());
            let has = run.builtin(Builtin::Has, set, vec![Value::Number(key)]);
            matches!(has, Ok(Value::Bool(true)))
        };
        assert!(has(f64::NAN));
        assert!(has(-0.0));
        assert!(!has(2.0));
    }

    /// Checks that each builtin and its global path resolve to each other.
    #[test]
    fn every_builtin_is_found_at_its_path() {
        let builtin_of = |value: Value<'_>| match value {
            Value::Function(callable) => match *callable {
                Callable::Builtin(found) => Some(found),
                _ => None,
            },
            _ => None,
        };
        for &(builtin, path) in BUILTINS {
            assert_eq!(builtin_of(member("", path)), Some(builtin), "{path}");
            if let Some((object, name)) = path.rsplit_once('.') {
                let found = builtin_of(member(object, name));
                assert_eq!(
                    found,
                    Some(builtin),
                    "{path} is not found as member {name} of {object}"
                );
            }
            let value = Value::function(Callable::Builtin(builtin));
            assert_eq!(
                value.expr(),
                Term::Global(path.into()),
                "{path} does not print as its path"
            );
        }
        assert!(
            method("Array.prototype", "splice").is_none(),
            "an array method that is not a builtin is not followed"
        );
        assert!(
            matches!(member("", "Array.prototype.splice"), Value::Symbolic(_)),
            "what is not a builtin stays a global the registers decide"
        );
        let Value::Function(random) = member("Math", "random") else {
            panic!("Math.random is not a function");
        };
        assert!(
            matches!(&*random, Callable::Standard(path) if path == "Math.random"),
            "a standard function that is not a builtin is known to exist"
        );
    }

    #[test]
    fn long_global_paths_stay_structural_instead_of_growing_flat_strings() {
        let object = "x".repeat(1024);
        let Value::Symbolic(term) = member(&object, "next") else {
            panic!("an unknown long global path must stay symbolic");
        };
        let Term::Get(base, key) = &*term else {
            panic!("a long global path must not be flattened into a larger string");
        };
        assert!(matches!(&**base, Term::Global(path) if path == &object));
        assert!(matches!(&**key, Term::Const(Constant::String(name)) if name == "next"));
    }

    /// Surrogate halves survive until `join` or `+` puts them together. Length, indexing, and
    /// `charCodeAt` operate on code units, and a string with a lone surrogate prints as units.
    #[test]
    fn strings_are_code_units() {
        let parsed = ParsedScript::parse("t", "").expect("an empty script parses");
        let session = Session::empty(parsed.script());
        let mut run = Run::method(&session);
        let mut call = |builtin: Builtin, this, arguments| {
            let Ok(value) = run.builtin(builtin, this, arguments) else {
                panic!("{builtin:?} failed");
            };
            value
        };
        let halves = [55356.0, 56826.0, 55356.0, 56824.0].map(|unit| {
            call(
                Builtin::FromCharCode,
                Value::Undefined,
                vec![Value::Number(unit)],
            )
        });
        let joined = call(
            Builtin::Join,
            Value::array(halves.to_vec()),
            vec![Value::string("")],
        );
        let string = Value::String([0x61, 0xd83c, 0x62].into_iter().collect());
        let codes = [1.0, -1.0].map(|index| {
            call(
                Builtin::CharCodeAt,
                string.clone(),
                vec![Value::Number(index)],
            )
            .expr()
        });
        let sum = halves
            .into_iter()
            .reduce(|left, right| semantics::binary_value(BinaryOperator::Addition, left, right))
            .expect("there are four halves");
        for string in [joined, sum] {
            let text = semantics::text(&string).and_then(|text| text.text());
            assert_eq!(text.as_deref(), Some("🇺🇸"));
        }
        let mut read: Vec<String> = codes.iter().map(ToString::to_string).collect();
        read.push(string.expr().to_string());
        let keys = [
            Value::Number(1.0),
            Value::string("2"),
            Value::Number(3.0),
            Value::string("length"),
        ];
        for key in keys {
            let Ok(value) = run.get(&string, &Key::from(key)) else {
                panic!("reading a string member failed");
            };
            read.push(value.expr().to_string());
        }
        assert_eq!(
            read,
            [
                "55356",
                "NaN",
                "<String.fromCharCode(97, 55356, 98)>",
                "<String.fromCharCode(55356)>",
                "\"b\"",
                "undefined",
                "3"
            ]
        );
    }
}
