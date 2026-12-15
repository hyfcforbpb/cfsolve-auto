//! Reads messages sent by returned programs to the embedding page.

use std::collections::BTreeMap;
use std::fmt::{self, Display, Formatter};

use oxc::syntax::operator::{BinaryOperator, UnaryOperator};

use crate::js;
use crate::listing::Index;
use crate::vm::{Constant, Effect, Exit, Listing, Term};

/// Challenge outcome inferred from a returned program's strings.
#[derive(Debug)]
pub enum ProgramOutcome {
    /// The challenge passed, with the token the page receives.
    Complete { token: String },
    /// The checkbox program installs click handlers and a proof worker.
    Interaction,
    /// Anything else, described by the program's short strings.
    Other(Vec<String>),
}

impl ProgramOutcome {
    /// Reads `event: "complete"` messages sent to the embedding page. Uses the `token` member.
    /// Pre-clearance widgets also send an `sToken` with the same format, but siteverify rejects
    /// that secondary token.
    #[must_use]
    pub fn of(listing: &Listing) -> Self {
        let index = Index::new(listing);
        let strings: Vec<&str> = index.strings().values().copied().collect();
        if listing.failures.is_empty() {
            if let Some(token) = completion_token(&index) {
                return Self::Complete { token };
            }
            if ["Worker", "click", "SHA-256"]
                .iter()
                .all(|marker| strings.contains(marker))
            {
                return Self::Interaction;
            }
        }
        Self::Other(
            strings
                .iter()
                .filter(|text| text.len() <= 64)
                .map(|text| (*text).to_owned())
                .collect(),
        )
    }
}

/// Finds a token posted in an `event: "complete"` message. Object creation, property writes,
/// aliases, and the `postMessage` call must all occur on one executable path.
fn completion_token(index: &Index<'_>) -> Option<String> {
    for (&pc, instruction) in &index.listing().instructions {
        for (path_index, path) in instruction.paths.iter().enumerate() {
            for (effect_index, effect) in path.effects.iter().enumerate() {
                if matches!(effect, Effect::Set(_, Term::Object(_)))
                    && let Some(token) = posted_completion(index, pc, path_index, effect_index)
                {
                    return Some(token);
                }
            }
        }
    }
    None
}

/// An object is identified by the instruction and effect that create it, not just its register.
type ObjectId = (u32, usize);

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Value {
    Text(String),
    Object(ObjectId),
    Property(String),
}

/// The path-local register values and fields of the candidate completion object.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct CompletionState {
    registers: BTreeMap<u8, Value>,
    complete: bool,
    token: Option<String>,
}

impl CompletionState {
    /// Starts with common names loaded before `created`, stopping at the first closure just as
    /// `Index::header` does. Later assignments are applied only along their executable path.
    fn before_creation(index: &Index<'_>, created: u32) -> Self {
        let mut registers = BTreeMap::new();
        'header: for (_, instruction) in index.listing().instructions.range(..created) {
            for effect in instruction.effects() {
                match effect {
                    Effect::Set(_, Term::Closure { .. }) => break 'header,
                    Effect::Set(register, Term::Const(Constant::String(text))) => {
                        registers.insert(*register, Value::Text(text.clone()));
                    }
                    _ => {}
                }
            }
        }
        Self {
            registers,
            complete: false,
            token: None,
        }
    }

    fn text(&self, term: &Term) -> Option<String> {
        match term {
            Term::Const(Constant::String(text)) => Some(text.clone()),
            Term::Reg(register) => match self.registers.get(register) {
                Some(Value::Text(text)) => Some(text.clone()),
                _ => None,
            },
            _ => None,
        }
    }

    fn holds_object(&self, term: &Term, object: ObjectId) -> bool {
        matches!(term, Term::Reg(register)
            if self.registers.get(register) == Some(&Value::Object(object)))
    }

    fn is_post_message(&self, callee: &Term) -> bool {
        match callee {
            Term::Reg(register) => matches!(
                self.registers.get(register),
                Some(Value::Property(name)) if name == "postMessage"
            ),
            Term::Get(_, key) => self.text(key).as_deref() == Some("postMessage"),
            Term::Const(Constant::String(name)) => name == "postMessage",
            _ => false,
        }
    }

    fn write_field(&mut self, key: &str, value: &Term) {
        match key {
            "event" => self.complete = self.text(value).as_deref() == Some("complete"),
            "token" => self.token = self.text(value),
            _ => {}
        }
    }

    /// Returns the token if this effect posts the candidate object with both completion fields.
    fn posted_token(&self, effect: &Effect, candidate: ObjectId) -> Option<String> {
        let mut posted = None;
        effect.visit_terms(&mut |term| {
            if posted.is_some() {
                return;
            }
            if let Term::Call {
                callee, arguments, ..
            } = term
                && self.is_post_message(callee)
                && arguments
                    .first()
                    .is_some_and(|message| self.holds_object(message, candidate))
                && self.complete
                && let Some(token) = self.token.as_ref().filter(|text| text.starts_with("1."))
            {
                posted = Some(token.clone());
            }
        });
        posted
    }

    /// Applies one effect without using assignments from other functions or control-flow paths.
    fn apply(&mut self, pc: u32, effect_index: usize, effect: &Effect, candidate: ObjectId) {
        match effect {
            Effect::Set(register, term) => {
                let value = match term {
                    Term::Const(Constant::String(text)) => Some(Value::Text(text.clone())),
                    Term::Reg(source) => self.registers.get(source).cloned(),
                    Term::Object(properties) => {
                        let object = (pc, effect_index);
                        if object == candidate {
                            self.complete = false;
                            self.token = None;
                            for (key, value) in properties {
                                self.write_field(key, value);
                            }
                        }
                        Some(Value::Object(object))
                    }
                    Term::Get(_, key) => self.text(key).map(Value::Property),
                    _ => None,
                };
                if let Some(value) = value {
                    self.registers.insert(*register, value);
                } else {
                    self.registers.remove(register);
                }
            }
            Effect::SetProperty { object, key, value } if self.holds_object(object, candidate) => {
                if let Some(key) = self.text(key) {
                    self.write_field(&key, value);
                }
            }
            _ => {}
        }
    }
}

/// A condition split into its base expression and polarity, using the interpreter's rules for
/// logical negation and inequalities.
struct ConditionPolarity<'term> {
    base: ConditionBase<'term>,
    negated: bool,
}

#[derive(PartialEq)]
enum ConditionBase<'term> {
    Binary(BinaryOperator, &'term Term, &'term Term),
    Other(&'term Term),
}

impl<'term> ConditionPolarity<'term> {
    fn of(mut term: &'term Term) -> Self {
        let mut negated = false;
        while let Term::Unary(UnaryOperator::LogicalNot, inner) = term {
            term = inner;
            negated = !negated;
        }
        let base = match term {
            Term::Binary(operator, left, right) => {
                let (operator, inequality) = match operator {
                    BinaryOperator::StrictInequality => (BinaryOperator::StrictEquality, true),
                    BinaryOperator::Inequality => (BinaryOperator::Equality, true),
                    operator => (*operator, false),
                };
                negated ^= inequality;
                ConditionBase::Binary(operator, left, right)
            }
            term => ConditionBase::Other(term),
        };
        Self { base, negated }
    }
}

/// Applies JavaScript's `ToNumber` to a concrete constant, matching the VM's conversion rules.
fn constant_number(constant: &Constant) -> f64 {
    match constant {
        Constant::Undefined => f64::NAN,
        Constant::Null => 0.0,
        Constant::Bool(value) => f64::from(u8::from(*value)),
        Constant::Number(value) => *value,
        Constant::String(text) => js::string_number(text),
    }
}

/// One comparison between an expression and a constant, with the expression on the left.
struct ConstantComparison<'term> {
    expression: &'term Term,
    operator: BinaryOperator,
    constant: &'term Constant,
    expected: bool,
}

impl<'term> ConstantComparison<'term> {
    fn of(mut condition: &'term Term, mut expected: bool) -> Option<Self> {
        while let Term::Unary(UnaryOperator::LogicalNot, inner) = condition {
            condition = inner;
            expected = !expected;
        }
        let Term::Binary(operator, left, right) = condition else {
            return None;
        };
        if !matches!(
            operator,
            BinaryOperator::StrictEquality
                | BinaryOperator::StrictInequality
                | BinaryOperator::Equality
                | BinaryOperator::Inequality
                | BinaryOperator::LessThan
                | BinaryOperator::LessEqualThan
                | BinaryOperator::GreaterThan
                | BinaryOperator::GreaterEqualThan
        ) {
            return None;
        }
        let (expression, constant, mirrored) = match (left.as_ref(), right.as_ref()) {
            (Term::Const(_), Term::Const(_)) => return None,
            (expression, Term::Const(constant)) => (expression, constant, false),
            (Term::Const(constant), expression) => (expression, constant, true),
            _ => return None,
        };
        let operator = if mirrored {
            match operator {
                BinaryOperator::LessThan => BinaryOperator::GreaterThan,
                BinaryOperator::LessEqualThan => BinaryOperator::GreaterEqualThan,
                BinaryOperator::GreaterThan => BinaryOperator::LessThan,
                BinaryOperator::GreaterEqualThan => BinaryOperator::LessEqualThan,
                operator => *operator,
            }
        } else {
            *operator
        };
        Some(Self {
            expression,
            operator,
            constant,
            expected,
        })
    }

    fn requires_strict_equality(&self) -> bool {
        matches!(
            (self.operator, self.expected),
            (BinaryOperator::StrictEquality, true) | (BinaryOperator::StrictInequality, false)
        )
    }

    /// Evaluates this numeric comparison when a strict equality fixes the expression's value.
    fn holds_for(&self, witness: &Constant) -> bool {
        let Constant::Number(value) = self.constant else {
            return true;
        };
        match self.operator {
            BinaryOperator::StrictEquality | BinaryOperator::StrictInequality => {
                let equal = strictly_equal(witness, self.constant);
                (equal == (self.operator == BinaryOperator::StrictEquality)) == self.expected
            }
            BinaryOperator::Equality | BinaryOperator::Inequality => {
                // Null and undefined only compare loosely equal to each other, never a number.
                let equal = !matches!(witness, Constant::Undefined | Constant::Null)
                    && constant_number(witness) == *value;
                (equal == (self.operator == BinaryOperator::Equality)) == self.expected
            }
            BinaryOperator::LessThan
            | BinaryOperator::LessEqualThan
            | BinaryOperator::GreaterThan
            | BinaryOperator::GreaterEqualThan => {
                let witness = constant_number(witness);
                let holds = match self.operator {
                    BinaryOperator::LessThan => witness < *value,
                    BinaryOperator::LessEqualThan => witness <= *value,
                    BinaryOperator::GreaterThan => witness > *value,
                    BinaryOperator::GreaterEqualThan => witness >= *value,
                    _ => unreachable!(),
                };
                holds == self.expected
            }
            _ => true,
        }
    }
}

#[derive(Clone, Copy)]
enum NumericPredicate {
    Equal(f64),
    NotEqual(f64),
    Less(f64),
    LessEqual(f64),
    Greater(f64),
    GreaterEqual(f64),
}

impl NumericPredicate {
    fn of(comparison: &ConstantComparison<'_>) -> Option<Self> {
        let Constant::Number(value) = comparison.constant else {
            return None;
        };
        let operator = if comparison.expected {
            comparison.operator
        } else {
            match comparison.operator {
                BinaryOperator::StrictEquality => BinaryOperator::StrictInequality,
                BinaryOperator::StrictInequality => BinaryOperator::StrictEquality,
                BinaryOperator::Equality => BinaryOperator::Inequality,
                BinaryOperator::Inequality => BinaryOperator::Equality,
                BinaryOperator::LessThan => BinaryOperator::GreaterEqualThan,
                BinaryOperator::LessEqualThan => BinaryOperator::GreaterThan,
                BinaryOperator::GreaterThan => BinaryOperator::LessEqualThan,
                BinaryOperator::GreaterEqualThan => BinaryOperator::LessThan,
                _ => return None,
            }
        };
        Some(match operator {
            BinaryOperator::StrictEquality | BinaryOperator::Equality => Self::Equal(*value),
            BinaryOperator::StrictInequality | BinaryOperator::Inequality => Self::NotEqual(*value),
            BinaryOperator::LessThan => Self::Less(*value),
            BinaryOperator::LessEqualThan => Self::LessEqual(*value),
            BinaryOperator::GreaterThan => Self::Greater(*value),
            BinaryOperator::GreaterEqualThan => Self::GreaterEqual(*value),
            _ => return None,
        })
    }

    fn value(self) -> f64 {
        match self {
            Self::Equal(value)
            | Self::NotEqual(value)
            | Self::Less(value)
            | Self::LessEqual(value)
            | Self::Greater(value)
            | Self::GreaterEqual(value) => value,
        }
    }

    fn holds(self, candidate: f64) -> bool {
        match self {
            Self::Equal(value) => candidate == value,
            Self::NotEqual(value) => candidate != value,
            Self::Less(value) => candidate < value,
            Self::LessEqual(value) => candidate <= value,
            Self::Greater(value) => candidate > value,
            Self::GreaterEqual(value) => candidate >= value,
        }
    }
}

fn strictly_equal(left: &Constant, right: &Constant) -> bool {
    match (left, right) {
        (Constant::Undefined, Constant::Undefined) | (Constant::Null, Constant::Null) => true,
        (Constant::Bool(left), Constant::Bool(right)) => left == right,
        (Constant::Number(left), Constant::Number(right)) => left == right,
        (Constant::String(left), Constant::String(right)) => left == right,
        _ => false,
    }
}

/// Checks strict equalities to different constants, including non-numeric constants.
fn strict_constants_compatible(history: &[(Term, bool)], condition: &Term, expected: bool) -> bool {
    let Some(comparison) = ConstantComparison::of(condition, expected) else {
        return true;
    };
    if !comparison.requires_strict_equality() {
        return true;
    }
    history.iter().all(|(earlier, expected)| {
        let Some(earlier) = ConstantComparison::of(earlier, *expected) else {
            return true;
        };
        earlier.expression != comparison.expression
            || !earlier.requires_strict_equality()
            || strictly_equal(earlier.constant, comparison.constant)
    })
}

/// Checks the intersection of all numeric comparisons against the same expression. A strict
/// equality supplies the only possible witness. Otherwise, constants partition the number line
/// into points and open intervals, so their immediate neighbours are sufficient witnesses.
fn numeric_constants_compatible(
    history: &[(Term, bool)],
    condition: &Term,
    expected: bool,
) -> bool {
    let Some(comparison) = ConstantComparison::of(condition, expected) else {
        return true;
    };
    let mut comparisons = Vec::new();
    let mut fixed = None;
    for (earlier, expected) in history {
        let Some(earlier) = ConstantComparison::of(earlier, *expected) else {
            continue;
        };
        if earlier.expression != comparison.expression {
            continue;
        }
        if earlier.requires_strict_equality() {
            fixed = Some(earlier.constant);
        }
        if NumericPredicate::of(&earlier).is_some() {
            comparisons.push(earlier);
        }
    }
    if comparison.requires_strict_equality() {
        fixed = Some(comparison.constant);
    }
    if NumericPredicate::of(&comparison).is_some() {
        comparisons.push(comparison);
    }
    if let Some(witness) = fixed {
        return comparisons
            .iter()
            .all(|comparison| comparison.holds_for(witness));
    }

    let predicates = comparisons
        .iter()
        .filter_map(NumericPredicate::of)
        .collect::<Vec<_>>();
    let mut candidates = vec![f64::NEG_INFINITY, f64::INFINITY];
    for predicate in predicates.iter().copied() {
        let value = predicate.value();
        if value.is_nan() {
            if !matches!(predicate, NumericPredicate::NotEqual(_)) {
                return false;
            }
            continue;
        }
        candidates.push(value.next_down());
        candidates.push(value);
        candidates.push(value.next_up());
    }
    candidates.into_iter().any(|candidate| {
        predicates
            .iter()
            .all(|predicate| predicate.holds(candidate))
    })
}

/// Adds one path's conditions to the history of a single search branch. Returns `None` when the
/// same expression is required to be both true and false; unrelated expressions stay compatible.
fn extend_conditions(history: &[(Term, bool)], path: &[(Term, bool)]) -> Option<Vec<(Term, bool)>> {
    let mut combined = history.to_vec();
    for (condition, expected) in path {
        if !strict_constants_compatible(&combined, condition, *expected)
            || !numeric_constants_compatible(&combined, condition, *expected)
        {
            return None;
        }
        let polarity = ConditionPolarity::of(condition);
        let required = *expected != polarity.negated;
        let earlier = combined.iter().find_map(|(earlier, expected)| {
            let earlier = ConditionPolarity::of(earlier);
            (earlier.base == polarity.base).then_some(*expected != earlier.negated)
        });
        if let Some(earlier) = earlier {
            if earlier != required {
                return None;
            }
        } else {
            combined.push((condition.clone(), *expected));
        }
    }
    Some(combined)
}

/// Follows the object created by one effect to a `postMessage` call without merging paths.
fn posted_completion(
    index: &Index<'_>,
    created: u32,
    creation_path: usize,
    creation_effect: usize,
) -> Option<String> {
    let candidate = (created, creation_effect);
    let function = index.entry_at_or_before(created);
    let state = CompletionState::before_creation(index, created);
    let conditions = extend_conditions(
        &[],
        &index.listing().instructions[&created].paths[creation_path].conditions,
    )?;
    let mut pending = vec![(created, creation_path, creation_effect, state, conditions)];
    let mut visited: BTreeMap<_, Vec<_>> = BTreeMap::new();
    while let Some((pc, path_index, first_effect, mut state, conditions)) = pending.pop() {
        // Equal object states with different branch constraints remain distinct execution states.
        let histories = visited
            .entry((pc, path_index, first_effect, state.clone()))
            .or_default();
        if histories.contains(&conditions) {
            continue;
        }
        histories.push(conditions.clone());
        let instruction = &index.listing().instructions[&pc];
        let path = &instruction.paths[path_index];
        for (effect_index, effect) in path.effects.iter().enumerate().skip(first_effect) {
            if let Some(token) = state.posted_token(effect, candidate) {
                return Some(token);
            }
            state.apply(pc, effect_index, effect, candidate);
        }
        let next = match &path.exit {
            Exit::Next { pc, .. } => *pc,
            _ => continue,
        };
        if index.entry_at_or_before(next) != function {
            continue;
        }
        let Some(next_instruction) = index.listing().instructions.get(&next) else {
            continue;
        };
        for (next_path, path) in next_instruction.paths.iter().enumerate() {
            let Some(conditions) = extend_conditions(&conditions, &path.conditions) else {
                continue;
            };
            pending.push((next, next_path, 0, state.clone(), conditions));
        }
    }
    None
}

impl Display for ProgramOutcome {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        match self {
            Self::Complete { token } => write!(f, "complete, token {token:.48}…"),
            Self::Interaction => {
                f.write_str("interaction required; checkbox and proof worker returned")
            }
            Self::Other(strings) => write!(f, "not complete; program strings {strings:?}"),
        }
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use super::*;
    use crate::vm::{Cause, Constant, Effect, Exit, Failure, Instruction, Path, Position, Term};

    fn string(text: &str) -> Term {
        Term::Const(Constant::String(text.to_owned()))
    }

    fn store(object: u8, key: &str, value: Term) -> Effect {
        Effect::SetProperty {
            object: Box::new(Term::Reg(object)),
            key: Box::new(string(key)),
            value: Box::new(value),
        }
    }

    fn post_message(message: Term) -> Effect {
        Effect::Let(
            0,
            Term::Call {
                callee: Box::new(Term::Get(
                    Box::new(Term::Global("parent".into())),
                    Box::new(string("postMessage")),
                )),
                this: None,
                arguments: vec![message, string("*")],
            },
        )
    }

    fn instruction(pc: u32, paths: Vec<Path>) -> Instruction {
        Instruction {
            pc,
            key: 0,
            opcode: 0,
            paths,
        }
    }

    fn path(effects: Vec<Effect>, exit: Exit) -> Path {
        Path {
            conditions: Vec::new(),
            effects,
            exit,
        }
    }

    fn guarded_path(condition: Term, effects: Vec<Effect>, exit: Exit) -> Path {
        Path {
            conditions: vec![(condition, true)],
            effects,
            exit,
        }
    }

    fn run(instructions: &mut BTreeMap<u32, Instruction>, start: u32, effects: Vec<Effect>) {
        let last = start + effects.len() as u32 - 1;
        for (pc, effect) in (start..).zip(effects) {
            let exit = if pc == last {
                Exit::Return
            } else {
                Exit::Next { pc: pc + 1, key: 0 }
            };
            instructions.insert(pc, instruction(pc, vec![path(vec![effect], exit)]));
        }
    }

    /// The successful program creates one message, stores both fields, then posts an alias.
    fn completion_listing() -> Listing {
        let mut instructions = BTreeMap::new();
        run(
            &mut instructions,
            10,
            vec![
                Effect::Set(4, Term::Object(Vec::new())),
                Effect::Set(6, string("complete")),
                store(4, "event", Term::Reg(6)),
                Effect::Set(6, string("1.valid-token")),
                store(4, "token", Term::Reg(6)),
                Effect::Set(5, Term::Reg(4)),
                post_message(Term::Reg(5)),
            ],
        );
        Listing {
            instructions,
            functions: vec![Position::new(10, 0)],
            ..Listing::default()
        }
    }

    fn conditional_completion_listing(token_condition: Term) -> Listing {
        let mut instructions = BTreeMap::new();
        run(
            &mut instructions,
            10,
            vec![
                Effect::Set(4, Term::Object(Vec::new())),
                Effect::Set(6, string("complete")),
                Effect::Set(7, string(concat!("1.", "condition-token"))),
            ],
        );
        instructions.get_mut(&12).unwrap().paths[0].exit = Exit::Next { pc: 13, key: 0 };
        instructions.insert(
            13,
            instruction(
                13,
                vec![guarded_path(
                    Term::Reg(8),
                    vec![store(4, "event", Term::Reg(6))],
                    Exit::Next { pc: 14, key: 0 },
                )],
            ),
        );
        instructions.insert(
            14,
            instruction(
                14,
                vec![guarded_path(
                    token_condition,
                    vec![store(4, "token", Term::Reg(7))],
                    Exit::Next { pc: 15, key: 0 },
                )],
            ),
        );
        run(&mut instructions, 15, vec![post_message(Term::Reg(4))]);
        Listing {
            instructions,
            functions: vec![Position::new(10, 0)],
            ..Listing::default()
        }
    }

    fn comparison_completion_listing(event: Term, token: Term) -> Listing {
        let mut listing = conditional_completion_listing(token);
        listing.instructions.get_mut(&13).unwrap().paths[0].conditions = vec![(event, true)];
        listing
    }

    fn comparison(operator: BinaryOperator, value: f64) -> Term {
        Term::Binary(
            operator,
            Box::new(Term::Reg(8)),
            Box::new(Term::Const(Constant::Number(value))),
        )
    }

    fn strict_comparison(constant: Constant) -> Term {
        Term::Binary(
            BinaryOperator::StrictEquality,
            Box::new(Term::Reg(8)),
            Box::new(Term::Const(constant)),
        )
    }

    fn assert_not_complete(listing: &Listing) {
        assert!(matches!(
            ProgramOutcome::of(listing),
            ProgramOutcome::Other(_)
        ));
    }

    #[test]
    fn only_a_structured_posted_complete_message_completes() {
        let listing = completion_listing();
        assert!(matches!(
            ProgramOutcome::of(&listing),
            ProgramOutcome::Complete { token } if token == "1.valid-token"
        ));

        let mut instructions = BTreeMap::new();
        run(
            &mut instructions,
            10,
            vec![
                Effect::Set(4, Term::Object(Vec::new())),
                Effect::Set(6, string("complete")),
                Effect::Set(6, string("1.unposted-token")),
                store(4, "token", Term::Reg(6)),
            ],
        );
        let listing = Listing {
            instructions,
            functions: vec![Position::new(10, 0)],
            ..Listing::default()
        };
        assert_not_complete(&listing);
    }

    #[test]
    fn completion_does_not_combine_different_objects() {
        let mut instructions = BTreeMap::new();
        run(
            &mut instructions,
            10,
            vec![
                Effect::Set(4, Term::Object(Vec::new())),
                Effect::Set(6, string("complete")),
                store(4, "event", Term::Reg(6)),
                Effect::Set(5, Term::Object(Vec::new())),
                Effect::Set(6, string("1.other-object-token")),
                store(5, "token", Term::Reg(6)),
                post_message(Term::Reg(4)),
            ],
        );
        let listing = Listing {
            instructions,
            functions: vec![Position::new(10, 0)],
            ..Listing::default()
        };
        assert_not_complete(&listing);
    }

    #[test]
    fn completion_does_not_cross_function_boundaries() {
        let mut instructions = BTreeMap::new();
        run(
            &mut instructions,
            10,
            vec![
                Effect::Set(4, Term::Object(Vec::new())),
                Effect::Set(6, string("complete")),
                store(4, "event", Term::Reg(6)),
            ],
        );
        run(
            &mut instructions,
            20,
            vec![
                Effect::Set(6, string("1.other-function-token")),
                store(4, "token", Term::Reg(6)),
                post_message(Term::Reg(4)),
            ],
        );
        let listing = Listing {
            instructions,
            functions: vec![Position::new(10, 0), Position::new(20, 0)],
            ..Listing::default()
        };
        assert_not_complete(&listing);
    }

    #[test]
    fn completion_does_not_cross_exclusive_paths() {
        let mut instructions = BTreeMap::new();
        run(
            &mut instructions,
            10,
            vec![
                Effect::Set(4, Term::Object(Vec::new())),
                Effect::Set(6, string("complete")),
                Effect::Set(7, string("1.other-path-token")),
            ],
        );
        instructions.insert(
            13,
            instruction(
                13,
                vec![
                    path(
                        vec![store(4, "event", Term::Reg(6))],
                        Exit::Next { pc: 14, key: 0 },
                    ),
                    path(
                        vec![store(4, "token", Term::Reg(7))],
                        Exit::Next { pc: 14, key: 0 },
                    ),
                ],
            ),
        );
        run(&mut instructions, 14, vec![post_message(Term::Reg(4))]);
        let listing = Listing {
            instructions,
            functions: vec![Position::new(10, 0)],
            ..Listing::default()
        };
        assert_not_complete(&listing);
    }

    #[test]
    fn completion_does_not_combine_contradictory_conditions() {
        let listing = conditional_completion_listing(Term::Unary(
            oxc::syntax::operator::UnaryOperator::LogicalNot,
            Box::new(Term::Reg(8)),
        ));
        assert_not_complete(&listing);
    }

    #[test]
    fn completion_follows_compatible_conditions() {
        let listing = conditional_completion_listing(Term::Reg(8));
        assert!(matches!(
            ProgramOutcome::of(&listing),
            ProgramOutcome::Complete { token } if token == concat!("1.", "condition-token")
        ));
    }

    #[test]
    fn completion_rejects_distinct_strict_constant_equalities() {
        let listing = comparison_completion_listing(
            comparison(BinaryOperator::StrictEquality, 1.0),
            comparison(BinaryOperator::StrictEquality, 2.0),
        );
        assert_not_complete(&listing);
    }

    #[test]
    fn completion_rejects_an_empty_constant_range() {
        let listing = comparison_completion_listing(
            comparison(BinaryOperator::GreaterThan, 0.0),
            comparison(BinaryOperator::LessThan, 0.0),
        );
        assert_not_complete(&listing);
    }

    #[test]
    fn completion_rejects_loose_equality_and_inequality() {
        let listing = comparison_completion_listing(
            comparison(BinaryOperator::Equality, 1.0),
            comparison(BinaryOperator::Inequality, 1.0),
        );
        assert_not_complete(&listing);
    }

    #[test]
    fn completion_preserves_a_nonempty_constant_range() {
        let listing = comparison_completion_listing(
            comparison(BinaryOperator::GreaterThan, 0.0),
            comparison(BinaryOperator::LessThan, 2.0),
        );
        assert!(matches!(
            ProgramOutcome::of(&listing),
            ProgramOutcome::Complete { token } if token == concat!("1.", "condition-token")
        ));
    }

    #[test]
    fn completion_rejects_false_strict_equality_above_one() {
        let listing = comparison_completion_listing(
            strict_comparison(Constant::Bool(false)),
            comparison(BinaryOperator::GreaterThan, 1.0),
        );
        assert_not_complete(&listing);
    }

    #[test]
    fn completion_rejects_zero_string_strict_equality_above_one() {
        let listing = comparison_completion_listing(
            strict_comparison(Constant::String("0".into())),
            comparison(BinaryOperator::GreaterThan, 1.0),
        );
        assert_not_complete(&listing);
    }

    #[test]
    fn completion_preserves_two_string_strict_equality_above_one() {
        let listing = comparison_completion_listing(
            strict_comparison(Constant::String("2".into())),
            comparison(BinaryOperator::GreaterThan, 1.0),
        );
        assert!(matches!(
            ProgramOutcome::of(&listing),
            ProgramOutcome::Complete { token } if token == concat!("1.", "condition-token")
        ));
    }

    #[test]
    fn disassembly_failure_prevents_completion() {
        let mut listing = completion_listing();
        listing.failures.push(Failure {
            pc: 99,
            key: 0,
            cause: Cause::NoHandler { opcode: 255 },
        });
        assert_not_complete(&listing);
    }
}
