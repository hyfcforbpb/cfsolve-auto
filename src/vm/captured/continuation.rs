//! Concrete native state passed from one captured handler to the next.
//!
//! This is deliberately separate from independent per-position V2 snapshots. A capsule is born
//! from one concrete native `Exit::Next`; its source position and program hash are checked before
//! a machine transitions. This spike rejects ambiguous branches, residual symbolic values, and
//! direct cell-slot writes whose assigned values the current `Path` effects do not retain.

use crate::js::ast::Binding;
use crate::vm::HashMap;
use crate::vm::captured::CapturedSession;
use crate::vm::output::{ContinuationProvenance, Instruction, Position};
use crate::vm::session::{FunctionProperties, RegisterDescriptor};
use crate::vm::value::Callable;
use crate::vm::value::Value;

/// Concrete state at a native dispatch entry.
#[derive(Clone)]
pub(crate) struct ContinuationState<'ast> {
    pub(crate) registers: HashMap<u8, Value<'ast>>,
    pub(crate) tags: HashMap<u8, Value<'ast>>,
    pub(crate) register_descriptors: HashMap<u8, RegisterDescriptor<'ast>>,
    pub(crate) function_properties: FunctionProperties<'ast>,
    pub(crate) function_roots: HashMap<usize, std::rc::Rc<()>>,
    pub(crate) function_owner_values: HashMap<usize, Value<'ast>>,
    pub(crate) cells: HashMap<u32, Value<'ast>>,
    pub(crate) fields: HashMap<String, Value<'ast>>,
    pub(crate) globals: HashMap<Binding<'ast>, Value<'ast>>,
}

/// Concrete state at a native dispatch entry.
#[derive(Clone)]
pub(crate) struct ContinuationCapsule<'ast> {
    pub(crate) position: Position,
    pub(crate) provenance: ContinuationProvenance,
    pub(crate) registers: HashMap<u8, Value<'ast>>,
    pub(crate) tags: HashMap<u8, Value<'ast>>,
    pub(crate) register_descriptors: HashMap<u8, RegisterDescriptor<'ast>>,
    pub(crate) function_properties: FunctionProperties<'ast>,
    pub(crate) function_roots: HashMap<usize, std::rc::Rc<()>>,
    pub(crate) function_owner_values: HashMap<usize, Value<'ast>>,
    pub(crate) cells: HashMap<u32, Value<'ast>>,
    pub(crate) fields: HashMap<String, Value<'ast>>,
    pub(crate) globals: HashMap<Binding<'ast>, Value<'ast>>,
}

impl<'ast> ContinuationCapsule<'ast> {
    pub(crate) fn new(
        position: Position,
        provenance: ContinuationProvenance,
        state: ContinuationState<'ast>,
    ) -> Result<Self, String> {
        let ContinuationState {
            registers,
            tags,
            register_descriptors,
            function_properties,
            function_roots,
            function_owner_values,
            cells,
            fields,
            globals,
        } = state;
        for (kind, values) in [("register", &registers), ("tag", &tags)] {
            for (slot, value) in values {
                ensure_concrete(&format!("{kind} {slot}"), value, 0)?;
            }
        }
        for (name, value) in &fields {
            ensure_concrete(&format!("field {name}"), value, 0)?;
        }
        for (register, (getter, setter)) in &register_descriptors {
            for (role, value) in [("getter", getter), ("setter", setter)] {
                if let Some(value) = value {
                    ensure_concrete(&format!("register {register} {role}"), value, 0)?;
                }
            }
        }
        for (address, properties) in &function_properties {
            for (name, value) in properties {
                ensure_concrete(&format!("function {address} property {name}"), value, 0)?;
            }
        }
        for allocation in function_roots.keys() {
            let Some(Value::Function(owner)) = function_owner_values.get(allocation) else {
                return Err(format!(
                    "continuation function allocation {allocation} has no retained owner value"
                ));
            };
            if std::rc::Rc::as_ptr(owner).addr() != *allocation {
                return Err(format!(
                    "continuation function allocation {allocation} retained the wrong owner"
                ));
            }
        }
        for address in function_properties.keys() {
            if !function_roots
                .values()
                .any(|root| std::rc::Rc::as_ptr(root).addr() == *address)
            {
                return Err(format!(
                    "continuation function property root {address} has no retained token"
                ));
            }
        }
        for (allocation, value) in &function_owner_values {
            ensure_concrete(&format!("function allocation {allocation}"), value, 0)?;
        }
        for (cell, value) in &cells {
            ensure_concrete(&format!("cell {cell}"), value, 0)?;
        }
        for (binding, value) in &globals {
            ensure_concrete(&format!("global {binding:?}"), value, 0)?;
        }
        Ok(Self {
            position,
            provenance,
            registers,
            tags,
            register_descriptors,
            function_properties,
            function_roots,
            function_owner_values,
            cells,
            fields,
            globals,
        })
    }

    #[cfg(test)]
    pub(crate) fn register(&self, register: u8) -> Option<&Value<'ast>> {
        self.registers.get(&register)
    }

    fn equivalent(&self, other: &Self) -> bool {
        self.first_difference(other).is_none()
    }

    pub(in crate::vm) fn first_difference(&self, other: &Self) -> Option<String> {
        if self.position != other.position {
            return Some(format!("position {} != {}", self.position, other.position));
        }
        if self.provenance.program_sha256 != other.provenance.program_sha256 {
            return Some("program hash differs".into());
        }
        if let Some(reason) = first_root_mismatch(&self.function_roots, &other.function_roots) {
            return Some(reason);
        }
        first_map_mismatch("register", &self.registers, &other.registers)
            .or_else(|| {
                first_map_mismatch(
                    "function owner",
                    &self.function_owner_values,
                    &other.function_owner_values,
                )
            })
            .or_else(|| first_map_mismatch("tag", &self.tags, &other.tags))
            .or_else(|| {
                first_descriptor_mismatch(&self.register_descriptors, &other.register_descriptors)
            })
            .or_else(|| {
                first_function_property_mismatch(
                    &self.function_properties,
                    &other.function_properties,
                )
            })
            .or_else(|| first_map_mismatch("cell", &self.cells, &other.cells))
            .or_else(|| first_map_mismatch("field", &self.fields, &other.fields))
            .or_else(|| first_map_mismatch("global", &self.globals, &other.globals))
    }

    /// Compares with an independent entry without turning elided oracle content into equality.
    pub(crate) fn compare_oracle(&self, oracle: &CapturedSession<'ast>) -> OracleComparison {
        let state = [
            oracle.layout.pc,
            oracle.layout.key,
            oracle.layout.program,
            oracle.layout.cells,
        ];
        let registers: HashMap<u8, Value<'ast>> = self
            .registers
            .iter()
            .filter(|(register, _)| !state.contains(register))
            .map(|(register, value)| (*register, value.clone()))
            .collect();
        let observed: HashMap<u8, Value<'ast>> = oracle.registers.iter().cloned().collect();
        let mut context = OracleComparisonContext::default();
        let mut keys: Vec<u8> = registers.keys().chain(observed.keys()).copied().collect();
        keys.sort_unstable();
        keys.dedup();
        for register in keys {
            let native = registers.get(&register);
            let expected = observed.get(&register);
            if native.is_some()
                && expected.is_none()
                && oracle.unavailable_registers.contains(&register)
            {
                return OracleComparison::OracleUnavailable(format!("register{register}"));
            }
            match (native, expected) {
                (Some(native), Some(expected)) => {
                    match compare_oracle_values_with(native, expected, 0, &mut context) {
                        OracleComparison::Match => {}
                        OracleComparison::Mismatch(reason) => {
                            return OracleComparison::Mismatch(format!(
                                "register {register}: {reason}"
                            ));
                        }
                        OracleComparison::OracleUnavailable(reason) => {
                            return OracleComparison::OracleUnavailable(reason);
                        }
                    }
                }
                (Some(_), None) => {
                    return OracleComparison::Mismatch(format!(
                        "register {register}: native value is absent from V2"
                    ));
                }
                (None, Some(_)) => {
                    return OracleComparison::Mismatch(format!(
                        "register {register}: native state lacks a V2 value"
                    ));
                }
                (None, None) => {}
            }
        }
        let comparison =
            first_oracle_map_comparison_with("tag", &self.tags, &oracle.tags, &mut context);
        if comparison != OracleComparison::Match {
            return comparison;
        }
        let comparison =
            first_oracle_map_comparison_with("cell", &self.cells, &oracle.cells, &mut context);
        if comparison != OracleComparison::Match {
            return comparison;
        }
        let comparison =
            first_oracle_map_comparison_with("field", &self.fields, &oracle.fields, &mut context);
        if comparison != OracleComparison::Match {
            return comparison;
        }
        let comparison = first_oracle_map_comparison_with(
            "global",
            &self.globals,
            &oracle.bindings,
            &mut context,
        );
        if comparison != OracleComparison::Match {
            return comparison;
        }
        if !self.register_descriptors.is_empty() || !self.function_properties.is_empty() {
            return OracleComparison::OracleUnavailable("descriptor state identity".into());
        }
        OracleComparison::Match
    }
}

/// Result of comparing native continuation state with an independent V2 entry.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum OracleComparison {
    Match,
    Mismatch(String),
    OracleUnavailable(String),
}

impl std::fmt::Display for OracleComparison {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Match => formatter.write_str("Match"),
            Self::Mismatch(reason) => formatter.write_str(reason),
            Self::OracleUnavailable(reason) => {
                write!(formatter, "OracleUnavailable({reason})")
            }
        }
    }
}

fn first_oracle_map_comparison<'ast, K>(
    kind: &str,
    native: &HashMap<K, Value<'ast>>,
    oracle: &HashMap<K, Value<'ast>>,
) -> OracleComparison
where
    K: Clone + Ord + std::fmt::Debug + std::hash::Hash,
{
    let mut context = OracleComparisonContext::default();
    first_oracle_map_comparison_with(kind, native, oracle, &mut context)
}

fn first_oracle_map_comparison_with<'ast, K>(
    kind: &str,
    native: &HashMap<K, Value<'ast>>,
    oracle: &HashMap<K, Value<'ast>>,
    context: &mut OracleComparisonContext,
) -> OracleComparison
where
    K: Clone + Ord + std::fmt::Debug + std::hash::Hash,
{
    let mut keys: Vec<K> = native.keys().chain(oracle.keys()).cloned().collect();
    keys.sort_unstable();
    keys.dedup();
    for key in keys {
        match (native.get(&key), oracle.get(&key)) {
            (Some(native), Some(expected)) => {
                match compare_oracle_values_with(native, expected, 0, context) {
                    OracleComparison::Match => {}
                    OracleComparison::Mismatch(reason) => {
                        return OracleComparison::Mismatch(format!("{kind} {key:?}: {reason}"));
                    }
                    OracleComparison::OracleUnavailable(reason) => {
                        return OracleComparison::OracleUnavailable(format!(
                            "{kind} {key:?}: {reason}"
                        ));
                    }
                }
            }
            (Some(_), None) => {
                return OracleComparison::Mismatch(format!(
                    "{kind} {key:?}: native value is absent from V2"
                ));
            }
            (None, Some(_)) => {
                return OracleComparison::Mismatch(format!(
                    "{kind} {key:?}: native state lacks a V2 value"
                ));
            }
            (None, None) => unreachable!(),
        }
    }
    OracleComparison::Match
}

#[derive(Default)]
struct OracleComparisonContext {
    forward: HashMap<(&'static str, usize), usize>,
    reverse: HashMap<(&'static str, usize), usize>,
}

impl OracleComparisonContext {
    /// Links one heap identity pair. `Ok(false)` is an already-proven alias; a crossed link is a
    /// concrete difference between shared and duplicated heap positions.
    fn link(
        &mut self,
        kind: &'static str,
        left: usize,
        right: usize,
    ) -> Result<bool, OracleComparison> {
        let forward = (kind, left);
        let reverse = (kind, right);
        if self.forward.get(&forward) == Some(&right)
            && self.reverse.get(&reverse) == Some(&left)
        {
            return Ok(false);
        }
        if self.forward.contains_key(&forward) || self.reverse.contains_key(&reverse) {
            return Err(OracleComparison::Mismatch(format!(
                "{kind} identity topology differs"
            )));
        }
        self.forward.insert(forward, right);
        self.reverse.insert(reverse, left);
        Ok(true)
    }
}

fn compare_oracle_values<'ast>(
    left: &Value<'ast>,
    right: &Value<'ast>,
    depth: usize,
) -> OracleComparison {
    compare_oracle_values_with(left, right, depth, &mut OracleComparisonContext::default())
}

fn compare_oracle_values_with<'ast>(
    left: &Value<'ast>,
    right: &Value<'ast>,
    depth: usize,
    context: &mut OracleComparisonContext,
) -> OracleComparison {
    if depth > 64 {
        return OracleComparison::OracleUnavailable("heap depth exceeds comparison limit".into());
    }
    match (left, right) {
        (Value::Map(left), Value::Map(right)) => {
            if std::rc::Rc::ptr_eq(left, right) {
                return OracleComparison::Match;
            }
            let left = left.borrow();
            let right = right.borrow();
            if left.iter().chain(right.iter()).any(|(key, _)| {
                matches!(
                    key,
                    Value::Array(_)
                        | Value::Object(_)
                        | Value::Set(_)
                        | Value::Map(_)
                        | Value::Function(_)
                        | Value::Symbol(_)
                )
            }) {
                return OracleComparison::OracleUnavailable("map key identity".into());
            }
            if left.len() != right.len() {
                return OracleComparison::Mismatch("map lengths differ".into());
            }
            let comparison = compare_pairs(
                left.iter()
                    .map(|(key, value)| (key, value))
                    .zip(right.iter().map(|(key, value)| (key, value))),
                depth,
                context,
            );
            match comparison {
                OracleComparison::Match => {
                    OracleComparison::OracleUnavailable("map identity".into())
                }
                other => other,
            }
        }
        (Value::Set(left), Value::Set(right)) => {
            if std::rc::Rc::ptr_eq(left, right) {
                return OracleComparison::Match;
            }
            let left = left.borrow();
            let right = right.borrow();
            if left.iter().chain(right.iter()).any(|value| {
                matches!(
                    value,
                    Value::Array(_)
                        | Value::Object(_)
                        | Value::Set(_)
                        | Value::Map(_)
                        | Value::Function(_)
                        | Value::Symbol(_)
                )
            }) {
                return OracleComparison::OracleUnavailable("set element identity".into());
            }
            if left.len() != right.len() {
                return OracleComparison::Mismatch("set lengths differ".into());
            }
            let left_pairs = left.iter().map(|value| (value, value));
            let right_pairs = right.iter().map(|value| (value, value));
            let comparison = compare_pairs(left_pairs.zip(right_pairs), depth, context);
            match comparison {
                OracleComparison::Match => {
                    OracleComparison::OracleUnavailable("set identity".into())
                }
                other => other,
            }
        }
        (Value::Array(left), Value::Array(right)) => {
            match context.link(
                "array",
                std::rc::Rc::as_ptr(left).addr(),
                std::rc::Rc::as_ptr(right).addr(),
            ) {
                Ok(true) => {}
                Ok(false) => return OracleComparison::Match,
                Err(comparison) => return comparison,
            }
            let left = left.borrow();
            let right = right.borrow();
            if left.len() != right.len() {
                return OracleComparison::Mismatch("array lengths differ".into());
            }
            let left_pairs = left.iter().map(|value| (value, value));
            let right_pairs = right.iter().map(|value| (value, value));
            compare_pairs(left_pairs.zip(right_pairs), depth, context)
        }
        (Value::Object(left), Value::Object(right)) => {
            match context.link(
                "object",
                std::rc::Rc::as_ptr(left).addr(),
                std::rc::Rc::as_ptr(right).addr(),
            ) {
                Ok(true) => {}
                Ok(false) => return OracleComparison::Match,
                Err(comparison) => return comparison,
            }
            let left = left.borrow();
            let right = right.borrow();
            if left.len() != right.len()
                || left
                    .iter()
                    .zip(right.iter())
                    .any(|((left, _), (right, _))| left != right)
            {
                return OracleComparison::Mismatch(
                    "object lengths or property names differ".into(),
                );
            }
            let left_pairs = left.iter().map(|(_, value)| (value, value));
            let right_pairs = right.iter().map(|(_, value)| (value, value));
            compare_pairs(left_pairs.zip(right_pairs), depth, context)
        }
        (Value::Symbol(left), Value::Symbol(right)) => {
            if std::rc::Rc::ptr_eq(left, right) {
                OracleComparison::Match
            } else {
                OracleComparison::OracleUnavailable("symbol identity".into())
            }
        }
        _ if same_value(left, right, depth) => OracleComparison::Match,
        _ => mismatch(left, right),
    }
}

fn compare_pairs<'a, 'ast: 'a>(
    pairs: impl Iterator<
        Item = (
            (&'a Value<'ast>, &'a Value<'ast>),
            (&'a Value<'ast>, &'a Value<'ast>),
        ),
    >,
    depth: usize,
    context: &mut OracleComparisonContext,
) -> OracleComparison {
    let mut unavailable = None;
    for ((left_key, left_value), (right_key, right_value)) in pairs {
        for (left, right) in [(left_key, right_key), (left_value, right_value)] {
            match compare_oracle_values_with(left, right, depth + 1, context) {
                OracleComparison::Match => {}
                OracleComparison::Mismatch(reason) => {
                    return OracleComparison::Mismatch(reason);
                }
                OracleComparison::OracleUnavailable(reason) => {
                    unavailable.get_or_insert(reason);
                }
            }
        }
    }
    unavailable.map_or(OracleComparison::Match, |reason| {
        OracleComparison::OracleUnavailable(reason)
    })
}

fn mismatch(_left: &Value<'_>, _right: &Value<'_>) -> OracleComparison {
    OracleComparison::Mismatch("values differ".into())
}

/// One native instruction and the state its selected result emits.
pub(crate) struct ContinuationStep<'ast> {
    pub(crate) instruction: Instruction,
    pub(crate) decoder: Position,
    pub(crate) capsule: ContinuationCapsule<'ast>,
}

impl ContinuationStep<'_> {
    pub(in crate::vm) fn equivalent(&self, other: &Self) -> bool {
        self.instruction.paths[0].effects == other.instruction.paths[0].effects
            && self.capsule.equivalent(&other.capsule)
    }

    pub(in crate::vm) fn effect_difference(&self, other: &Self) -> Option<String> {
        let left = &self.instruction.paths[0].effects;
        let right = &other.instruction.paths[0].effects;
        for (index, (left, right)) in left.iter().zip(right).enumerate() {
            if left != right {
                return Some(format!("effect {index} differs"));
            }
        }
        (left.len() != right.len()).then(|| {
            format!("effect count {} != {}", left.len(), right.len())
        })
    }
}

fn ensure_concrete(label: &str, value: &Value<'_>, depth: usize) -> Result<(), String> {
    if depth > 64 {
        return Err(format!(
            "continuation {label} exceeds the concrete heap depth limit"
        ));
    }
    match value {
        Value::Symbolic(_) => Err(format!("continuation {label} remains symbolic")),
        // Captured unavailable values remain explicit opaque state. Property access already
        // fails if execution tries to read one; no string or other value is fabricated here.
        Value::Unavailable(_) => Ok(()),
        Value::Array(elements) => {
            for (index, value) in elements.borrow().iter().enumerate() {
                ensure_concrete(&format!("{label}[{index}]"), value, depth + 1)?;
            }
            Ok(())
        }
        Value::Object(properties) => {
            for (name, value) in properties.borrow().iter() {
                ensure_concrete(&format!("{label}.{name}"), value, depth + 1)?;
            }
            Ok(())
        }
        Value::Set(elements) => {
            for (index, value) in elements.borrow().iter().enumerate() {
                ensure_concrete(&format!("{label}[{index}]"), value, depth + 1)?;
            }
            Ok(())
        }
        Value::Map(entries) => {
            for (index, (key, value)) in entries.borrow().iter().enumerate() {
                ensure_concrete(&format!("{label} key {index}"), key, depth + 1)?;
                ensure_concrete(&format!("{label} value {index}"), value, depth + 1)?;
            }
            Ok(())
        }
        Value::Function(callable) => match &**callable {
            Callable::Script {
                scope: Some(scope), ..
            } => ensure_scope_concrete(label, scope, depth + 1),
            Callable::Arrow { this, scope, .. } => {
                ensure_concrete(label, this, depth + 1)?;
                if let Some(scope) = scope {
                    ensure_scope_concrete(label, scope, depth + 1)?;
                }
                Ok(())
            }
            Callable::Call(target) | Callable::Apply(target) | Callable::Bind(target) => {
                ensure_concrete(label, target, depth + 1)
            }
            Callable::Bound {
                target,
                this,
                arguments,
            } => {
                ensure_concrete(label, target, depth + 1)?;
                ensure_concrete(label, this, depth + 1)?;
                for (index, value) in arguments.iter().enumerate() {
                    ensure_concrete(&format!("{label} argument {index}"), value, depth + 1)?;
                }
                Ok(())
            }
            _ => Ok(()),
        },
        _ => Ok(()),
    }
}

fn ensure_scope_concrete(
    label: &str,
    scope: &crate::vm::value::Scope<'_>,
    depth: usize,
) -> Result<(), String> {
    if depth > 64 {
        return Err(format!(
            "continuation {label} exceeds the concrete closure depth limit"
        ));
    }
    let scope = scope.borrow();
    for (binding, value) in &scope.variables {
        ensure_concrete(&format!("{label} closure {binding:?}"), value, depth + 1)?;
    }
    if let Some(outer) = &scope.outer {
        ensure_scope_concrete(label, outer, depth + 1)?;
    }
    Ok(())
}

fn first_descriptor_mismatch<'ast>(
    native: &HashMap<u8, RegisterDescriptor<'ast>>,
    other: &HashMap<u8, RegisterDescriptor<'ast>>,
) -> Option<String> {
    let mut keys: Vec<u8> = native.keys().chain(other.keys()).copied().collect();
    keys.sort_unstable();
    keys.dedup();
    for register in keys {
        match (native.get(&register), other.get(&register)) {
            (Some(native), Some(other)) => {
                for (role, native, other) in [
                    ("getter", &native.0, &other.0),
                    ("setter", &native.1, &other.1),
                ] {
                    let equal = match (native, other) {
                        (Some(native), Some(other)) => same_value(native, other, 0),
                        (None, None) => true,
                        _ => false,
                    };
                    if !equal {
                        return Some(format!("register descriptor {register} {role} differs"));
                    }
                }
            }
            (Some(_), None) => {
                return Some(format!(
                    "register descriptor {register} is absent from right"
                ));
            }
            (None, Some(_)) => {
                return Some(format!(
                    "register descriptor {register} is absent from left"
                ));
            }
            (None, None) => unreachable!(),
        }
    }
    None
}

fn first_function_property_mismatch<'ast>(
    native: &FunctionProperties<'ast>,
    other: &FunctionProperties<'ast>,
) -> Option<String> {
    let mut addresses: Vec<usize> = native.keys().chain(other.keys()).copied().collect();
    addresses.sort_unstable();
    addresses.dedup();
    for address in addresses {
        match (native.get(&address), other.get(&address)) {
            (Some(native), Some(other)) => {
                if let Some(reason) = first_map_mismatch("function property", native, other) {
                    return Some(format!("function {address}: {reason}"));
                }
            }
            (Some(_), None) => return Some(format!("function {address} is absent from right")),
            (None, Some(_)) => return Some(format!("function {address} is absent from left")),
            (None, None) => unreachable!(),
        }
    }
    None
}

fn first_root_mismatch(
    native: &HashMap<usize, std::rc::Rc<()>>,
    other: &HashMap<usize, std::rc::Rc<()>>,
) -> Option<String> {
    let mut keys: Vec<usize> = native.keys().chain(other.keys()).copied().collect();
    keys.sort_unstable();
    keys.dedup();
    for key in keys {
        match (native.get(&key), other.get(&key)) {
            (Some(native), Some(other)) if std::rc::Rc::ptr_eq(native, other) => {}
            (Some(_), Some(_)) => return Some(format!("function root {key} differs")),
            (Some(_), None) => return Some(format!("function root {key} is absent from right")),
            (None, Some(_)) => return Some(format!("function root {key} is absent from left")),
            (None, None) => unreachable!(),
        }
    }
    None
}

fn first_map_mismatch<'ast, K>(
    kind: &str,
    native: &HashMap<K, Value<'ast>>,
    oracle: &HashMap<K, Value<'ast>>,
) -> Option<String>
where
    K: Clone + Ord + std::fmt::Debug + std::hash::Hash,
{
    let mut keys: Vec<K> = native.keys().chain(oracle.keys()).cloned().collect();
    keys.sort_unstable();
    keys.dedup();
    for key in keys {
        match (native.get(&key), oracle.get(&key)) {
            (Some(native), Some(oracle)) if same_value(native, oracle, 0) => {}
            (Some(_), Some(_)) => {
                return Some(format!("{kind} {key:?}: values differ"));
            }
            (Some(_), None) => {
                return Some(format!("{kind} {key:?}: value is absent from right"));
            }
            (None, Some(_)) => {
                return Some(format!("{kind} {key:?}: value is absent from left"));
            }
            (None, None) => unreachable!(),
        }
    }
    None
}

fn same_value<'ast>(left: &Value<'ast>, right: &Value<'ast>, depth: usize) -> bool {
    if depth > 64 {
        return false;
    }
    match (left, right) {
        (Value::Undefined, Value::Undefined)
        | (Value::Null, Value::Null)
        | (Value::Machine, Value::Machine)
        | (Value::Registers, Value::Registers)
        | (Value::Program, Value::Program)
        | (Value::Cells, Value::Cells) => true,
        (Value::Bool(left), Value::Bool(right)) => left == right,
        (Value::Number(left), Value::Number(right)) => left.to_bits() == right.to_bits(),
        (Value::String(left), Value::String(right)) => left == right,
        (Value::Symbolic(left), Value::Symbolic(right)) => left == right,
        (Value::Map(left), Value::Map(right)) => std::rc::Rc::ptr_eq(left, right),
        (Value::Set(left), Value::Set(right)) => std::rc::Rc::ptr_eq(left, right),
        (Value::Array(left), Value::Array(right)) => std::rc::Rc::ptr_eq(left, right),
        (Value::Object(left), Value::Object(right)) => std::rc::Rc::ptr_eq(left, right),
        (Value::Function(left), Value::Function(right)) => {
            std::rc::Rc::ptr_eq(left, right)
                || match (&**left, &**right) {
                    (Callable::Builtin(left), Callable::Builtin(right)) => {
                        left.path() == right.path()
                    }
                    (Callable::Standard(left), Callable::Standard(right)) => left == right,
                    _ => false,
                }
        }
        (Value::Symbol(left), Value::Symbol(right)) => std::rc::Rc::ptr_eq(left, right),
        (Value::Unavailable(left), Value::Unavailable(right)) => left == right,
        (Value::Namespace(left), Value::Namespace(right)) => left == right,
        (Value::RegisterSlots(left), Value::RegisterSlots(right)) => left == right,
        (Value::Cell(left), Value::Cell(right)) => left == right,
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use oxc::ast::AstKind;
    use oxc::ast::ast::{Expression, Function, MemberExpression, Statement};
    use serde_json::Value as Json;
    use sha2::{Digest, Sha256};

    use super::super::{Definition, Machine};
    use crate::js::ast::{ParsedScript, Script};
    use crate::script::Source;
    use crate::vm::HashMap;
    use crate::vm::captured::{CapturedDefinition, CapturedLayout, CapturedSession};
    use crate::vm::dispatch::{Decoder, Dispatch};
    use crate::vm::extract::{Accessors, Argument, DispatchLoop, RegisterIndex, RunFunction};
    use crate::vm::output::{CapturedEntry, Position};
    use crate::vm::registers::Members;
    use crate::vm::session::{Handler, HandlerFunction};
    use crate::vm::value::Value;

    const PROGRAM: &[u8] = &[101, 0, 0, 0, 0, 180, 0, 0, 0, 0, 233];
    const SOURCE: &str = r#"
        function factory() {
            class Machine { constructor() {} }
            function run() {}
            function read(registers, index) { return registers[index]; }
            function write(registers, index, value) { registers[index] = value; }
            function handler(machine) {
                if (machine.R[7] === 1) {
                    machine.R.H[7] = 42;
                    machine.answer = 40;
                    machine.R[3][0].value = 3;
                    machine.R[0] = 5;
                    machine.R[1] = 2;
                } else {
                    machine.R[8] = machine.R[7] + machine.answer + machine.R[3][0].value;
                    machine.R[0] = 10;
                    machine.R[1] = 95;
                }
            }
            function dispatch(machine, registers, program) {
                var opcode;
                for (;;) {
                    opcode = program[registers[machine.pcField]] ^ registers[machine.keyField];
                    registers[machine.pcField] += 1;
                    (0, table[opcode])(machine);
                }
            }
        }
    "#;

    fn hash(bytes: impl AsRef<[u8]>) -> [u8; 32] {
        Sha256::digest(bytes.as_ref()).into()
    }

    fn named<'a>(script: Script<'a>, name: &str) -> &'a Function<'a> {
        script
            .functions()
            .find(|function| function.id.as_ref().is_some_and(|id| id.name == name))
            .unwrap_or_else(|| panic!("missing test function {name}"))
    }

    fn captured(script: Script<'_>) -> CapturedDefinition<'_> {
        let entry = CapturedEntry {
            position: Position::new(0, 211),
            opcode: 182,
        };
        let body = named(script, "factory").body.as_deref().unwrap();
        let class = script
            .nodes
            .iter()
            .find_map(|node| AstKind::as_class(node.kind()))
            .expect("captured class");
        let dispatch_function = named(script, "dispatch");
        let handler = named(script, "handler");
        let accessors = Accessors {
            read: named(script, "read"),
            write: named(script, "write"),
            members: Members::default(),
        };
        let dispatch_body = dispatch_function.body.as_deref().unwrap();
        let Statement::ForStatement(looping) = &dispatch_body.statements[1] else {
            panic!("captured dispatch loop")
        };
        let Statement::BlockStatement(loop_body) = &looping.body else {
            panic!("captured dispatch block")
        };
        let Statement::ExpressionStatement(statement) = &loop_body.body[2] else {
            panic!("captured dispatch call")
        };
        let Expression::CallExpression(call) = statement.expression.without_parentheses() else {
            panic!("captured outer table call")
        };
        let Expression::SequenceExpression(sequence) = call.callee.without_parentheses() else {
            panic!("captured detached dispatch")
        };
        let member = sequence.expressions[1].as_member_expression().unwrap();
        let MemberExpression::ComputedMemberExpression(computed) = member else {
            panic!("captured computed table")
        };
        let declarations = match &dispatch_body.statements[0] {
            Statement::VariableDeclaration(declaration) => vec![&**declaration],
            _ => panic!("captured dispatch declaration"),
        };
        let dispatch_loop = DispatchLoop {
            function: dispatch_function,
            arguments: vec![Argument::Machine, Argument::Registers, Argument::Program],
            members: Members::default(),
        };
        let dispatch = Dispatch {
            decoder: Decoder {
                function: dispatch_function,
                declarations,
                initializer: None,
                decoding: &loop_body.body[..2],
                opcode: &computed.expression,
            },
            arguments: dispatch_loop.arguments.clone(),
        };
        let functions = script
            .functions()
            .filter(|function| function.is_declaration())
            .map(|function| (function.id.as_ref().unwrap().symbol_id(), function))
            .collect();
        let definition = Definition {
            script,
            body,
            class,
            prelude: Vec::new(),
            functions,
            run: RunFunction {
                members: Members::default(),
                registers: "R".into(),
                cells: "cellsField".into(),
                program: RegisterIndex::Field("programField".into()),
                accessors: Some(accessors),
                dispatch: dispatch_loop,
            },
            entry: entry.position,
            arguments: Vec::new(),
            dispatch,
        };
        let session = CapturedSession {
            members: Members::default(),
            handlers: HashMap::from_iter([(
                182,
                Handler {
                    function: HandlerFunction::Function(handler),
                    arguments: vec![Value::Machine],
                },
            )]),
            accessors: Some(accessors),
            writer: Some(accessors.write),
            layout: CapturedLayout {
                pc_field: "pcField".into(),
                key_field: "keyField".into(),
                pc: 0,
                key: 1,
                program: 2,
                cells: 3,
                special_field: None,
                special: None,
                mask_field: None,
            },
            registers: vec![(7, Value::Number(1.0))],
            tags: HashMap::from_iter([(7, Value::Number(0.0))]),
            cells: HashMap::from_iter([(
                0,
                Value::Object(std::rc::Rc::new(std::cell::RefCell::new(vec![(
                    "value".into(),
                    Value::Number(1.0),
                )]))),
            )]),
            state: HashMap::from_iter([
                ("R".into(), Value::Registers),
                ("pcField".into(), Value::Number(0.0)),
                ("keyField".into(), Value::Number(1.0)),
                ("programField".into(), Value::Number(2.0)),
                ("cellsField".into(), Value::Number(3.0)),
            ]),
            unavailable_fields: Default::default(),
            unavailable_registers: Default::default(),
            register_fields: HashMap::default(),
            special_value: None,
            bindings: HashMap::default(),
            unavailable: HashMap::default(),
            fields: HashMap::from_iter([("answer".into(), Value::Number(1.0))]),
            constructed_fields: HashMap::default(),
            record_decoder: None,
            program_key: None,
            symbol_fields: Vec::new(),
        };
        CapturedDefinition::from_parts(
            definition,
            hash(script.source),
            hash(PROGRAM),
            entry,
            session,
            None,
        )
    }

    #[test]
    fn native_continuation_carries_selected_state_to_the_next_instruction() {
        let parsed = ParsedScript::parse("continuation", SOURCE).unwrap();
        let captured = captured(parsed.script());
        let mut machine = Machine::from_captured(&captured, PROGRAM).unwrap();

        let error = machine
            .native_instruction(PROGRAM, 5, 2)
            .map(|_| ())
            .unwrap_err();
        assert!(error.to_string().contains("only valid"), "{error}");

        let first = machine.native_instruction(PROGRAM, 0, 211).unwrap();
        assert_eq!(first.decoder, Position::new(1, 211));
        assert_eq!(first.instruction.opcode, 182);
        assert_eq!(first.capsule.position, Position::new(5, 2));
        assert_eq!(first.capsule.provenance.source, Position::new(0, 211));
        assert_eq!(first.capsule.provenance.selected_path, 0);
        assert!(first.capsule.provenance.branch_witness.is_empty());
        assert_eq!(
            first.capsule.register(7).and_then(Value::number),
            Some(42.0)
        );
        assert_eq!(
            first.capsule.tags.get(&7).and_then(Value::number),
            Some(0.0)
        );

        let second = machine
            .continue_native(PROGRAM, first.capsule.clone())
            .unwrap();
        assert_eq!(second.instruction.pc, 5);
        assert_eq!(second.instruction.key, 2);
        assert_eq!(second.instruction.opcode, 182);
        assert_eq!(second.capsule.position, Position::new(10, 95));
        assert_eq!(
            second.capsule.register(8).and_then(Value::number),
            Some(85.0)
        );
        assert_eq!(second.capsule.provenance.source, Position::new(5, 2));

        let error = machine.instruction(PROGRAM, 0, 211).unwrap_err();
        assert!(error.to_string().contains("only valid"), "{error}");
        let error = machine
            .continue_native(PROGRAM, first.capsule.clone())
            .map(|_| ())
            .unwrap_err();
        assert!(
            error
                .to_string()
                .contains("not the machine's current captured position"),
            "{error}"
        );
    }

    #[test]
    fn native_continuation_preserves_wz_accessors_and_function_properties() {
        let source = SOURCE
            .replace(
                "function handler(machine) {",
                r#"function wZ(machine) {
                    Reflect.defineProperty(machine.R, 9, {
                        get: function () { return 19; },
                        set: function (value) {
                            machine.setterResult = value;
                            machine.R.H[9] = 0;
                        }
                    });
                    Reflect.defineProperty(wZ, "marker", { value: 41 });
                }
                function handler(machine) {"#,
            )
            .replace(
                "machine.R.H[7] = 42;",
                "wZ(machine);\n                    machine.R[9] = 6;\n                    machine.R.H[7] = 42;",
            )
            .replace(
                "machine.R[8] = machine.R[7] + machine.answer + machine.R[3][0].value;",
                "machine.R[9] = machine.R[9] + 1;\n                    machine.R[8] = machine.setterResult + wZ.marker;",
            );
        let parsed = ParsedScript::parse("continuation-wz", &source).unwrap();
        let captured = captured(parsed.script());
        let mut machine = Machine::from_captured(&captured, PROGRAM).unwrap();

        let first = machine.native_instruction(PROGRAM, 0, 211).unwrap();
        assert_eq!(first.capsule.register(9).and_then(Value::number), Some(0.0));
        assert_eq!(
            first
                .capsule
                .fields
                .get("setterResult")
                .and_then(Value::number),
            Some(6.0)
        );
        let second = machine
            .continue_native(PROGRAM, first.capsule.clone())
            .unwrap();

        assert_eq!(
            second.capsule.register(9).and_then(Value::number),
            Some(0.0)
        );
        assert_eq!(
            second
                .capsule
                .fields
                .get("setterResult")
                .and_then(Value::number),
            Some(20.0)
        );
        assert_eq!(
            second.capsule.register(8).and_then(Value::number),
            Some(61.0)
        );
    }

    #[test]
    fn native_continuation_restores_zero_tag_consumed_by_a_value_write() {
        let source = SOURCE.replace(
            "machine.R.H[7] = 42;",
            "machine.R.J[7] = 0; machine.R.H[7] = 42;",
        );
        let parsed = ParsedScript::parse("continuation-zero-tag", &source).unwrap();
        let mut captured = captured(parsed.script());
        captured.session.tags.insert(7, Value::Number(8.0));
        let machine = Machine::from_captured(&captured, PROGRAM).unwrap();

        let first = machine.native_instruction(PROGRAM, 0, 211).unwrap();

        assert_eq!(
            first.capsule.tags.get(&7).and_then(Value::number),
            Some(0.0)
        );
        assert_eq!(
            first.capsule.register(7).and_then(Value::number),
            Some(42.0)
        );
    }

    #[test]
    fn native_continuation_restores_new_nonzero_tag_consumed_by_a_value_write() {
        let source = SOURCE.replace(
            "machine.R.H[7] = 42;",
            "machine.R.J[7] = 8; machine.R.H[7] = 42;",
        );
        let parsed = ParsedScript::parse("continuation-nonzero-tag", &source).unwrap();
        let captured = captured(parsed.script());
        let machine = Machine::from_captured(&captured, PROGRAM).unwrap();

        let first = machine.native_instruction(PROGRAM, 0, 211).unwrap();

        assert_eq!(
            first.capsule.tags.get(&7).and_then(Value::number),
            Some(8.0)
        );
        assert_eq!(
            first.capsule.register(7).and_then(Value::number),
            Some(42.0)
        );
    }

    #[test]
    fn native_continuation_rejects_symbolic_cell_state() {
        let source = SOURCE.replace(
            "machine.R[3][0].value = 3;",
            "machine.R[3][0].value = machine.R[99];",
        );
        let parsed = ParsedScript::parse("continuation-symbolic-cell", &source).unwrap();
        let captured = captured(parsed.script());
        let machine = Machine::from_captured(&captured, PROGRAM).unwrap();

        let error = machine
            .native_instruction(PROGRAM, 0, 211)
            .map(|_| ())
            .unwrap_err();

        assert!(error.to_string().contains("cell 0.value"), "{error}");
        assert!(error.to_string().contains("symbolic"), "{error}");
    }

    #[test]
    fn native_continuation_rejects_symbolic_global_state() {
        let source = SOURCE.replace("machine.R[3][0].value = 3;", "shared = machine.R[99];");
        let parsed = ParsedScript::parse("continuation-symbolic-global", &source).unwrap();
        let mut captured = captured(parsed.script());
        captured.session.bindings.insert(
            crate::js::ast::Binding::Global("shared"),
            Value::Number(0.0),
        );
        let machine = Machine::from_captured(&captured, PROGRAM).unwrap();

        let error = machine
            .native_instruction(PROGRAM, 0, 211)
            .map(|_| ())
            .unwrap_err();

        assert!(error.to_string().contains("global"), "{error}");
        assert!(error.to_string().contains("shared"), "{error}");
        assert!(error.to_string().contains("symbolic"), "{error}");
    }

    #[test]
    fn native_continuation_rejects_symbolic_accessor_closure_state() {
        let source = SOURCE
            .replace(
                "function handler(machine) {",
                r#"function wZ(machine, residual) {
                    Reflect.defineProperty(machine.R, 9, {
                        get: function () { return residual; }
                    });
                }
                function handler(machine) {"#,
            )
            .replace(
                "machine.R.H[7] = 42;",
                "wZ(machine, machine.R[99]); machine.R.H[7] = 42;",
            );
        let parsed = ParsedScript::parse("continuation-symbolic-accessor", &source).unwrap();
        let captured = captured(parsed.script());
        let machine = Machine::from_captured(&captured, PROGRAM).unwrap();

        let error = machine
            .native_instruction(PROGRAM, 0, 211)
            .map(|_| ())
            .unwrap_err();

        assert!(error.to_string().contains("register 9 getter"), "{error}");
        assert!(error.to_string().contains("symbolic"), "{error}");
    }

    #[test]
    fn native_continuation_reports_the_terminal_next_only_boundary() {
        let source = SOURCE.replace("machine.R[0] = 5;", "machine.R[0] = NaN;");
        let parsed = ParsedScript::parse("continuation-terminal", &source).unwrap();
        let captured = captured(parsed.script());
        let machine = Machine::from_captured(&captured, PROGRAM).unwrap();

        let error = machine
            .native_instruction(PROGRAM, 0, 211)
            .map(|_| ())
            .unwrap_err();

        assert!(error.to_string().contains("requires Exit::Next"), "{error}");
        assert!(error.to_string().contains("Return"), "{error}");
    }

    #[test]
    fn native_continuation_preserves_bound_function_properties() {
        let source = SOURCE
            .replace(
                "machine.R.H[7] = 42;",
                r#"machine.w5 = (function () {}).bind(null);
                    Reflect.defineProperty(machine.w5, "length", { value: 41 });
                    machine.R.H[7] = 42;"#,
            )
            .replace(
                "machine.R[8] = machine.R[7] + machine.answer + machine.R[3][0].value;",
                "machine.R[8] = machine.w5.length;",
            );
        let parsed = ParsedScript::parse("continuation-closure-owner", &source).unwrap();
        let captured = captured(parsed.script());
        let mut machine = Machine::from_captured(&captured, PROGRAM).unwrap();

        let first = machine.native_instruction(PROGRAM, 0, 211).unwrap();
        let second = machine
            .continue_native(PROGRAM, first.capsule.clone())
            .unwrap();

        assert_eq!(second.capsule.register(8).and_then(Value::number), Some(41.0));
        let capsule = second.capsule.clone();
        drop(first);
        drop(second);
        let third = machine
            .continue_native(PROGRAM, capsule)
            .unwrap();
        assert_eq!(third.capsule.register(8).and_then(Value::number), Some(41.0));
    }

    #[test]
    fn continuation_rejects_missing_function_owner_retention() {
        let error = super::ContinuationCapsule::new(
            Position::new(5, 2),
            super::ContinuationProvenance {
                source: Position::new(0, 211),
                selected_path: 0,
                branch_witness: Vec::new(),
                program_sha256: hash(PROGRAM),
            },
            super::ContinuationState {
                registers: HashMap::default(),
                tags: HashMap::default(),
                register_descriptors: HashMap::default(),
                function_properties: HashMap::default(),
                function_roots: HashMap::from_iter([(7, std::rc::Rc::new(()))]),
                function_owner_values: HashMap::default(),
                cells: HashMap::default(),
                fields: HashMap::default(),
                globals: HashMap::default(),
            },
        )
        .map(|_| ())
        .unwrap_err();

        assert!(error.contains("no retained owner value"), "{error}");
    }

    fn register_comparison(
        oracle_value: Option<&str>,
        oracle_unavailable: bool,
    ) -> super::OracleComparison {
        comparison_with_globals(oracle_value, oracle_unavailable, None, None)
    }

    fn comparison_with_globals(
        oracle_value: Option<&str>,
        oracle_unavailable: bool,
        native_global: Option<&str>,
        oracle_global: Option<&str>,
    ) -> super::OracleComparison {
        let parsed = ParsedScript::parse("continuation-oracle", SOURCE).unwrap();
        let mut oracle = captured(parsed.script());
        oracle.session.tags = HashMap::default();
        oracle.session.cells = HashMap::default();
        oracle.session.fields = HashMap::default();
        oracle.session.bindings = oracle_global
            .map(|value| {
                (
                    crate::js::ast::Binding::Global("shared"),
                    Value::string(value),
                )
            })
            .into_iter()
            .collect();
        let native_globals = native_global
            .map(|value| {
                (
                    crate::js::ast::Binding::Global("shared"),
                    Value::string(value),
                )
            })
            .into_iter()
            .collect();
        oracle.session.registers = oracle_value
            .map(|value| (168, Value::string(value)))
            .into_iter()
            .collect();
        if oracle_unavailable {
            oracle.session.unavailable_registers.insert(168);
        }
        let capsule = super::ContinuationCapsule::new(
            Position::new(5, 2),
            super::ContinuationProvenance {
                source: Position::new(0, 211),
                selected_path: 0,
                branch_witness: Vec::new(),
                program_sha256: hash(PROGRAM),
            },
            super::ContinuationState {
                registers: HashMap::from_iter([(168, Value::string("window"))]),
                tags: HashMap::default(),
                register_descriptors: HashMap::default(),
                function_properties: HashMap::default(),
                function_roots: HashMap::default(),
                function_owner_values: HashMap::default(),
                cells: HashMap::default(),
                fields: HashMap::default(),
                globals: native_globals,
            },
        )
        .unwrap();
        capsule.compare_oracle(&oracle.session)
    }

    #[test]
    fn different_oracle_global_text_is_a_concrete_mismatch() {
        let comparison =
            comparison_with_globals(Some("window"), false, Some("native"), Some("oracle"));

        assert!(matches!(
            comparison,
            super::OracleComparison::Mismatch(reason)
                if reason.contains("global")
        ));
    }

    #[test]
    fn omitted_unavailable_register_is_oracle_unavailable_not_match_or_mismatch() {
        let comparison = register_comparison(None, true);

        assert!(matches!(
            comparison,
            super::OracleComparison::OracleUnavailable(reason)
                if reason == "register168"
        ));
    }

    #[test]
    fn omitted_available_register_is_a_concrete_mismatch() {
        let comparison = register_comparison(None, false);

        assert!(matches!(comparison, super::OracleComparison::Mismatch(_)));
    }

    #[test]
    fn different_oracle_register_text_is_a_concrete_mismatch() {
        let comparison = register_comparison(Some("urls"), false);

        assert!(matches!(
            comparison,
            super::OracleComparison::Mismatch(reason)
                if reason.contains("register 168")
        ));
    }

    #[test]
    fn equal_oracle_register_text_matches() {
        assert_eq!(
            register_comparison(Some("window"), false),
            super::OracleComparison::Match
        );
    }

    #[test]
    fn same_rc_map_and_set_match() {
        let map = Value::Map(std::rc::Rc::new(std::cell::RefCell::new(vec![(
            Value::string("answer"),
            Value::Number(42.0),
        )])));
        assert_eq!(
            super::compare_oracle_values(&map, &map.clone(), 0),
            super::OracleComparison::Match
        );
        let set = Value::Set(std::rc::Rc::new(std::cell::RefCell::new(vec![
            Value::string("window"),
        ])));
        assert_eq!(
            super::compare_oracle_values(&set, &set.clone(), 0),
            super::OracleComparison::Match
        );
    }

    #[test]
    fn independent_arrays_and_objects_are_not_equivalent_capsule_values() {
        let array = || {
            Value::Array(std::rc::Rc::new(std::cell::RefCell::new(vec![
                Value::Number(1.0),
            ])))
        };
        assert!(!super::same_value(&array(), &array(), 0));
        let object = || {
            Value::Object(std::rc::Rc::new(std::cell::RefCell::new(vec![(
                "answer".into(),
                Value::Number(42.0),
            )])))
        };
        assert!(!super::same_value(&object(), &object(), 0));
    }

    #[test]
    fn oracle_array_comparison_checks_alias_topology() {
        let element = || Value::Array(std::rc::Rc::new(std::cell::RefCell::new(vec![Value::Number(1.0)])));
        let shared = element();
        let left = Value::Array(std::rc::Rc::new(std::cell::RefCell::new(vec![
            shared.clone(),
            shared,
        ])));
        let independent = Value::Array(std::rc::Rc::new(std::cell::RefCell::new(vec![
            element(),
            element(),
        ])));
        assert!(matches!(
            super::compare_oracle_values(&left, &independent, 0),
            super::OracleComparison::Mismatch(_)
        ));

        let shared = element();
        let aliased = Value::Array(std::rc::Rc::new(std::cell::RefCell::new(vec![
            shared.clone(),
            shared,
        ])));
        assert_eq!(
            super::compare_oracle_values(&left, &aliased, 0),
            super::OracleComparison::Match
        );
    }

    #[test]
    fn independent_maps_with_equal_primitive_entries_are_unavailable() {
        let entries = || {
            Value::Map(std::rc::Rc::new(std::cell::RefCell::new(vec![(
                Value::string("answer"),
                Value::Number(42.0),
            )])))
        };

        assert!(matches!(
            super::compare_oracle_values(&entries(), &entries(), 0),
            super::OracleComparison::OracleUnavailable(reason)
                if reason.contains("map")
        ));
    }

    #[test]
    fn independent_maps_with_different_values_do_not_match() {
        let entries = |value| {
            Value::Map(std::rc::Rc::new(std::cell::RefCell::new(vec![(
                Value::string("answer"),
                Value::Number(value),
            )])))
        };

        assert!(matches!(
            super::compare_oracle_values(&entries(41.0), &entries(42.0), 0),
            super::OracleComparison::Mismatch(_)
        ));
    }

    #[test]
    fn independent_sets_with_equal_primitive_elements_are_unavailable() {
        let elements = || {
            Value::Set(std::rc::Rc::new(std::cell::RefCell::new(vec![
                Value::string("window"),
            ])))
        };

        assert!(matches!(
            super::compare_oracle_values(&elements(), &elements(), 0),
            super::OracleComparison::OracleUnavailable(reason)
                if reason.contains("set")
        ));
    }

    #[test]
    fn independent_sets_with_different_elements_do_not_match() {
        let elements = |value| {
            Value::Set(std::rc::Rc::new(std::cell::RefCell::new(vec![
                Value::string(value),
            ])))
        };

        assert!(matches!(
            super::compare_oracle_values(&elements("urls"), &elements("window"), 0),
            super::OracleComparison::Mismatch(_)
        ));
    }

    #[test]
    fn independent_map_field_reports_which_field_is_unavailable() {
        let entries = || {
            Value::Map(std::rc::Rc::new(std::cell::RefCell::new(vec![(
                Value::string("answer"),
                Value::Number(42.0),
            )])))
        };
        let native = HashMap::from_iter([(String::from("Z"), entries())]);
        let oracle = HashMap::from_iter([(String::from("Z"), entries())]);

        assert_eq!(
            super::first_oracle_map_comparison("field", &native, &oracle),
            super::OracleComparison::OracleUnavailable("field \"Z\": map identity".into())
        );
    }

    #[test]
    fn real_next_sm_trio_matches_without_overclaiming_map_identity() {
        let Ok(prefix_path) = std::env::var("CF_CAPTURED_CONTINUATION_PREFIX") else {
            return;
        };
        let probe_path = std::env::var("CF_CAPTURED_CONTINUATION_NEXT_SM")
            .expect("real continuation requires its corrected next-Sm probe");
        let prefix: Json = serde_json::from_slice(
            &std::fs::read(&prefix_path).expect("read captured prefix sidecar"),
        )
        .unwrap();
        let probe: Json = serde_json::from_slice(
            &std::fs::read(&probe_path).expect("read corrected next-Sm probe"),
        )
        .unwrap();
        assert_eq!(read_json(&probe["binder"]["manifest"]), prefix);
        assert_eq!(probe["schema"], "next-sm-register168-probe-v1");
        assert_eq!(probe["offline"], true);
        assert_eq!(probe["atomicChainValidated"], true);
        assert_eq!(probe["nativeSet168WindowConfirmed"], true);
        let steps = prefix["steps"].as_array().unwrap();
        assert_eq!(steps[0]["seq"], 0);
        assert_eq!(steps[1]["seq"], 1);
        assert_eq!(probe["seq"], 1);
        assert_eq!(probe["entry"], steps[1]["entry"]);
        assert_eq!(probe["decoderPost"], steps[1]["decoderPost"]);
        assert_eq!(probe["next"], steps[1]["next"]);
        assert_eq!(probe["previousStep"]["entry"], steps[0]["entry"]);
        assert_eq!(probe["previousStep"]["next"], steps[0]["next"]);
        assert_eq!(probe["logicalRegister"], 168);
        assert_eq!(probe["machineJ"], 193);
        assert_eq!(probe["rawSlot"], 105);
        assert_eq!(probe["H"]["encoding"]["value"], "window");
        assert_eq!(probe["D"]["value"], 0);
        assert_eq!(
            probe["rawSlot"].as_u64().unwrap(),
            probe["logicalRegister"].as_u64().unwrap() ^ probe["machineJ"].as_u64().unwrap()
        );

        let semantic0 = read_json(&steps[0]["semantic"]);
        let mapped0 = read_json(&steps[0]["mapped"]);
        let raw = String::from_utf8(read_artifact(&semantic0["sources"]["raw"])).unwrap();
        let decoded = String::from_utf8(read_artifact(&semantic0["sources"]["decoded"])).unwrap();
        let functions = read_json(&semantic0["sources"]["functionSpans"]);
        let program = read_artifact(&semantic0["program"]);
        let capture0 = read_json(&steps[0]["capture"]);
        let source = Source::try_new_captured(&decoded).unwrap();
        let captured0 =
            CapturedDefinition::from_json(&source, &raw, &capture0, &mapped0, &functions).unwrap();
        let mut machine = Machine::from_captured(&captured0, &program).unwrap();

        let first = machine
            .native_instruction(&program, 0, 211)
            .expect("native seq0 must execute from its V2 entry");
        let continuation = first.capsule.clone();
        let second = machine
            .continue_native(&program, continuation.clone())
            .expect("native seq1 must execute from the seq0 capsule, not seq1 V2");

        // Bind seq1 only after native seq1 has finished. It is never passed to Machine.
        let capture1 = read_json(&steps[1]["capture"]);
        let mapped1 = read_json(&steps[1]["mapped"]);
        let oracle1 =
            CapturedDefinition::from_json(&source, &raw, &capture1, &mapped1, &functions).unwrap();
        assert_eq!(continuation.position, Position::new(5, 2));
        assert_eq!(first.decoder, Position::new(1, 2));
        assert_eq!(first.instruction.opcode, 182);
        assert_eq!(second.decoder, Position::new(6, 95));
        assert_eq!(second.instruction.pc, 5);
        assert_eq!(second.instruction.key, 2);
        assert_eq!(second.instruction.opcode, 182);
        assert_eq!(second.capsule.position, Position::new(10, 95));
        let comparison = continuation.compare_oracle(&oracle1.session);
        let native168 = continuation.register(168).expect("native register168");
        let oracle168 = oracle1
            .session
            .registers
            .iter()
            .find_map(|(slot, value)| (*slot == 168).then_some(value))
            .expect("V2 register168");
        assert!(
            matches!(native168, Value::String(value) if value.text().as_deref() == Some("window"))
        );
        assert!(
            matches!(oracle168, Value::String(value) if value.text().as_deref() == Some("window"))
        );
        assert_eq!(
            super::compare_oracle_values(native168, oracle168, 0),
            super::OracleComparison::Match
        );
        let native_tag = continuation.tags.get(&168).expect("native tag168");
        let oracle_tag = oracle1.session.tags.get(&168).expect("V2 tag168");
        assert_eq!(native_tag.number(), Some(0.0));
        assert_eq!(oracle_tag.number(), Some(0.0));
        assert_eq!(
            super::compare_oracle_values(native_tag, oracle_tag, 0),
            super::OracleComparison::Match
        );
        let native_z = continuation.fields.get("Z").expect("native field Z");
        let oracle_z = oracle1.session.fields.get("Z").expect("V2 field Z");
        assert!(matches!(native_z, Value::Map(_)));
        assert!(matches!(oracle_z, Value::Map(_)));
        assert_eq!(
            super::compare_oracle_values(native_z, oracle_z, 0),
            super::OracleComparison::OracleUnavailable("map identity".into())
        );
        assert_eq!(
            comparison,
            super::OracleComparison::OracleUnavailable("field \"Z\": map identity".into())
        );
    }

    fn read_json(descriptor: &Json) -> Json {
        serde_json::from_slice(&read_artifact(descriptor)).unwrap()
    }

    fn read_artifact(descriptor: &Json) -> Vec<u8> {
        let path = descriptor["path"].as_str().expect("artifact path");
        let bytes = std::fs::read(Path::new(path)).expect("read artifact");
        if let Some(expected) = descriptor["bytes"].as_u64() {
            assert_eq!(bytes.len() as u64, expected, "artifact byte length: {path}");
        }
        if let Some(expected) = descriptor["sha256"].as_str() {
            assert_eq!(
                hex(&Sha256::digest(&bytes)),
                expected,
                "artifact hash: {path}"
            );
        }
        bytes
    }

    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|byte| format!("{byte:02x}")).collect()
    }
}
