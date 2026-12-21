//! Native versions of script functions. Register bookkeeping is recognized structurally;
//! BLAKE3 compression must also agree on test inputs. Calls outside each native version's
//! supported arguments are interpreted.

use std::ptr;

use oxc::ast::ast::{
    BinaryOperator, Expression, Function, NumericLiteral, ObjectProperty, Statement,
};
use oxc::ast_visit::{Visit, walk};
use oxc::semantic::ScopeFlags;
use oxc::span::{GetSpan, Span};
use oxc::syntax::operator::UnaryOperator;

use super::access::Key;
use super::copies::Copies;
use super::mix32::Mix32;
use super::pattern;
use super::register_helpers::{self, Helper};
use super::run::Run;
use super::semantics;
use crate::js;
use crate::vm::session::Session;
use crate::vm::value::{Callable, Value};
use crate::vm::{HashMap, convert, extract};

const UNPROXY_PRIMITIVE: &str = "
function unproxy(value) {
    if (typeof value !== \"object\" || null === value) return value;
    var proxy;
    proxy = $handler;
    if (proxy !== undefined && proxy[13](value) === true) {
        return proxy[16](value);
    } else {
        return value;
    }
}";

const CONVERT_PRIMITIVE: &str = "
function convert(value, hint) {
    var temporary;
    if (value === null || value === undefined || typeof value !== \"object\" && typeof value !== \"function\" && \"undefined\" !== typeof value) return value;
    var method = temporary = $get(value, $realm.Symbol.toPrimitive);
    if (temporary !== undefined && temporary !== null) {
        if (!(typeof temporary === \"function\")) throw new TypeError();
        value = $apply($unwrap(temporary), value, [hint]);
        if (value === null || value === undefined || typeof value !== \"object\" && typeof value !== \"function\" && \"undefined\" !== typeof value) return value;
        throw new TypeError();
    }
    temporary = hint === \"string\" ? \"toString\" : \"valueOf\";
    hint = \"string\" === hint ? \"valueOf\" : \"toString\";
    for (let index = 0; index < 2; index++) {
        var converted;
        converted = $get(value, 0 === index ? temporary : hint);
        if (typeof converted === \"function\" && (converted = $apply($unwrap(converted), value, []), converted === null || converted === undefined || typeof converted !== \"object\" && typeof converted !== \"function\" && \"undefined\" !== typeof converted)) return converted;
    }
    throw new TypeError();
}";

const NUMERIC_PRIMITIVE: &str = "
function numeric(value) {
    if (\"bigint\" === typeof value) {
        return value;
    } else {
        return $number(value);
    }
}";

const NEGATE: &str = "
function negate(operator, value) {
    value = $unproxy(value);
    if (operator === 176) return typeof value;
    if (operator === 8) return !value;
    value = $convert(value, \"number\");
    if (operator === 238) {
        if (\"bigint\" === typeof value) throw new TypeError();
        return $number(value);
    }
    value = \"bigint\" === typeof value ? value : $number(value);
    if (operator === 32) return -value;
    if (operator === 183) return ~value;
    throw new TypeError();
}";

/// A native function equivalent to a script function.
#[derive(Clone, Copy)]
pub(crate) enum Intrinsic {
    /// Bookkeeping on the interpreter's unmasked register file.
    Register(Helper),
    Mix32(Mix32),
    /// The realm's unary-operator helper on symbolic and primitive inputs.
    Negate,
    /// Native operator codes and their canonical unary operators, recovered during recognition.
    NegateDynamic([(u8, UnaryOperator); 5]),
    /// `compress(cv, block, counter, length, flags)`: overwrites the 8 words of `cv` with the
    /// BLAKE3 compression of the 16-word `block`.
    Blake3Compress,
}

/// Script functions with native equivalents, by function address.
pub(crate) type Intrinsics = HashMap<usize, Intrinsic>;

/// The address identifying `function` in [`Intrinsics`].
pub(super) fn address(function: &Function<'_>) -> usize {
    ptr::from_ref(function).addr()
}

/// Finds register accessors, register helpers, and mixers, and validates BLAKE3 candidates
/// taking five parameters and mentioning its initialization vector's first word, which some
/// builds store complemented.
pub(crate) fn intrinsics(session: &Session<'_>) -> Intrinsics {
    let mut intrinsics = Intrinsics::default();
    let script = session.script;
    for function in session.functions.values() {
        let intrinsic = if let Some(helper) =
            register_helpers::recognize(script, session.accessors, function)
        {
            Intrinsic::Register(helper)
        } else if let Some(mixer) = Mix32::recognize(script, function) {
            Intrinsic::Mix32(mixer)
        } else if negates(session, function) {
            Intrinsic::Negate
        } else if let Some(negate) = dynamic_negates(session, function) {
            Intrinsic::NegateDynamic(negate)
        } else if extract::parameter_count(&function.params) == 5
            // `~IV[0]` is written as the negation of `IV[0] + 1`.
            && (mentions(function, f64::from(IV[0]))
                || mentions(function, f64::from(IV[0]) + 1.0))
            && compresses_like_native(session, function)
        {
            Intrinsic::Blake3Compress
        } else {
            continue;
        };
        intrinsics.insert(address(function), intrinsic);
    }
    intrinsics
}

fn bound_function<'ast>(
    session: &Session<'ast>,
    binding: crate::js::ast::Binding<'ast>,
) -> Option<&'ast Function<'ast>> {
    if let Some(value) = session.bindings.get(&binding) {
        pattern::script_function(value)
    } else {
        session.function(binding)
    }
}

fn standard_function(
    session: &Session<'_>,
    binding: crate::js::ast::Binding<'_>,
    expected: &str,
) -> bool {
    matches!(session.bindings.get(&binding), Some(Value::Function(callable))
        if matches!(&**callable, Callable::Standard(path) if path == expected))
}

fn unproxies(session: &Session<'_>, function: &Function<'_>) -> bool {
    pattern::matches(
        &pattern::template(UNPROXY_PRIMITIVE),
        session.script,
        function,
        &pattern::binary_helpers(session),
    )
    .is_some()
}

fn converts(session: &Session<'_>, function: &Function<'_>) -> bool {
    pattern::matches(
        &pattern::template(CONVERT_PRIMITIVE),
        session.script,
        function,
        &pattern::binary_helpers(session),
    )
    .is_some()
}

fn dynamic_converts(session: &Session<'_>, function: &Function<'_>) -> bool {
    converts(session, function)
        || pattern::matches(
            &pattern::template(
                &CONVERT_PRIMITIVE.replace("var method = temporary =", "temporary ="),
            ),
            session.script,
            function,
            &pattern::binary_helpers(session),
        )
        .is_some()
        || pattern::matches(
            &pattern::template(
                &CONVERT_PRIMITIVE
                    .replace("    var temporary;\n", "")
                    .replace("var method = temporary =", "var temporary ="),
            ),
            session.script,
            function,
            &pattern::binary_helpers(session),
        )
        .is_some()
        || pattern::matches(
            &pattern::template(
                &CONVERT_PRIMITIVE
                    .replace("$get", "getMethod")
                    .replace("$apply", "invoke")
                    .replace("$unwrap", "unwrap")
                    .replace("$realm", "realm")
                    .replace("var method = temporary =", "var temporary =")
                    .replace("    var temporary;\n", "")
                    .replace("var method = temporary =", "var temporary ="),
            ),
            session.script,
            function,
            &pattern::binary_helpers(session),
        )
        .is_some()
}

fn numeric_conversion(session: &Session<'_>, function: &Function<'_>) -> bool {
    // Check for direct +value conversion (no bigint branch)
    if pattern::matches(
        &pattern::template("function numeric(value) { return +value; }"),
        session.script,
        function,
        &pattern::binary_helpers(session),
    )
    .is_some()
    {
        return true;
    }
    // Check for bigint-aware conversion with $number capture
    let Some(captures) = pattern::matches(
        &pattern::template(NUMERIC_PRIMITIVE),
        session.script,
        function,
        &pattern::binary_helpers(session),
    ) else {
        return false;
    };
    captures
        .name("$number")
        .is_some_and(|number| standard_function(session, number, "Number"))
}

fn negates<'ast>(session: &Session<'ast>, function: &'ast Function<'ast>) -> bool {
    negates_template(session, function, NEGATE)
}

fn negates_template<'ast>(
    session: &Session<'ast>,
    function: &'ast Function<'ast>,
    template: &str,
) -> bool {
    let script = session.script;
    let helpers = pattern::binary_helpers(session);
    let Some(captures) = pattern::matches(&pattern::template(template), script, function, &helpers)
    else {
        return false;
    };
    let Some(unproxy) = captures
        .name("$unproxy")
        .and_then(|binding| bound_function(session, binding))
    else {
        return false;
    };
    let Some(convert) = captures
        .name("$convert")
        .and_then(|binding| bound_function(session, binding))
    else {
        return false;
    };
    unproxies(session, unproxy)
        && dynamic_converts(session, convert)
        && captures
            .name("$number")
            .is_some_and(|number| standard_function(session, number, "Number"))
}

fn dynamic_negates<'ast>(
    session: &Session<'ast>,
    function: &'ast Function<'ast>,
) -> Option<[(u8, UnaryOperator); 5]> {
    let codes = unary_operator_codes(function)?;
    let operators = codes
        .iter()
        .map(|(canonical, native)| Some((*native, unary_operator(f64::from(*canonical))?)))
        .collect::<Option<Vec<_>>>()?
        .try_into()
        .ok()?;
    let template = operator_template(NEGATE, &codes);
    if negates_template(session, function, &template) {
        return Some(operators);
    }
    let template = template.replace(
        "value = \"bigint\" === typeof value ? value : $number(value);",
        "value = $numeric(value);",
    );
    let captures = pattern::matches(
        &pattern::template(&template),
        session.script,
        function,
        &pattern::binary_helpers(session),
    )?;
    let helper = |name| {
        captures
            .name(name)
            .and_then(|binding| bound_function(session, binding))
    };
    let (Some(unproxy), Some(convert), Some(numeric)) =
        (helper("$unproxy"), helper("$convert"), helper("$numeric"))
    else {
        return None;
    };
    (unproxies(session, unproxy)
        && dynamic_converts(session, convert)
        && captures
            .name("$number")
            .is_some_and(|number| standard_function(session, number, "Number"))
        && numeric_conversion(session, numeric))
    .then_some(operators)
}

fn unary_operator_codes(function: &Function<'_>) -> Option<Vec<(u8, u8)>> {
    let body = function.body.as_deref()?;
    let mut native = Vec::new();
    for statement in &body.statements {
        unary_statement_codes(statement, &mut native)?;
    }
    let canonical = [176, 8, 238, 32, 183];
    if native.len() != canonical.len() {
        return None;
    }
    Some(canonical.into_iter().zip(native).collect())
}

fn unary_statement_codes(statement: &Statement<'_>, native: &mut Vec<u8>) -> Option<()> {
    match statement {
        Statement::BlockStatement(block) => {
            for statement in &block.body {
                unary_statement_codes(statement, native)?;
            }
            Some(())
        }
        Statement::SwitchStatement(switch) => {
            if matches!(
                switch.discriminant.without_parentheses(),
                Expression::Identifier(identifier) if identifier.name == "operator"
            ) {
                for case in &switch.cases {
                    let Some(test) = &case.test else {
                        continue;
                    };
                    let Expression::NumericLiteral(number) = test.without_parentheses() else {
                        return None;
                    };
                    native.push(convert::byte(number.value)?);
                }
            }
            Some(())
        }
        Statement::IfStatement(conditional) => {
            if let Expression::BinaryExpression(test) = conditional.test.without_parentheses()
                && matches!(
                    test.operator,
                    BinaryOperator::Equality | BinaryOperator::StrictEquality
                )
            {
                let code = match (
                    test.left.without_parentheses(),
                    test.right.without_parentheses(),
                ) {
                    (Expression::NumericLiteral(number), _) => Some(number.value),
                    (_, Expression::NumericLiteral(number)) => Some(number.value),
                    _ => None,
                };
                if let Some(code) = code {
                    native.push(convert::byte(code)?);
                }
            }
            // Recurse into consequent and alternate to find nested operator comparisons
            unary_statement_codes(&conditional.consequent, native)?;
            if let Some(alternate) = &conditional.alternate {
                unary_statement_codes(alternate, native)?;
            }
            Some(())
        }
        Statement::ReturnStatement(_) | Statement::ExpressionStatement(_) | Statement::ThrowStatement(_) => {
            // These statements don't contain operator comparisons to extract
            Some(())
        }
        _ => Some(()),
    }
}

pub(crate) fn unary_operator(code: f64) -> Option<UnaryOperator> {
    Some(match code {
        176.0 => UnaryOperator::Typeof,
        8.0 => UnaryOperator::LogicalNot,
        238.0 => UnaryOperator::UnaryPlus,
        32.0 => UnaryOperator::UnaryNegation,
        183.0 => UnaryOperator::BitwiseNot,
        _ => return None,
    })
}

fn operator_template(template: &str, codes: &[(u8, u8)]) -> String {
    reorder_switch_cases(&replace_operator_codes(template, codes), codes)
}

/// Rewrites only numeric literals identified by the parsed operator comparisons and switch
/// cases. Whitespace and `==`/`===` therefore have no effect on the rewrite.
fn replace_operator_codes(template: &str, codes: &[(u8, u8)]) -> String {
    struct Replacements<'a> {
        codes: &'a [(u8, u8)],
        spans: Vec<(Span, String)>,
    }

    impl Replacements<'_> {
        fn number(&mut self, number: &NumericLiteral<'_>) {
            if let Some((_, native)) = self
                .codes
                .iter()
                .find(|(canonical, _)| f64::from(*canonical) == number.value)
            {
                self.spans.push((number.span(), native.to_string()));
            }
        }
    }

    impl<'ast> Visit<'ast> for Replacements<'_> {
        fn visit_binary_expression(&mut self, binary: &oxc::ast::ast::BinaryExpression<'ast>) {
            if matches!(
                binary.operator,
                BinaryOperator::Equality | BinaryOperator::StrictEquality
            ) {
                match (
                    binary.left.without_parentheses(),
                    binary.right.without_parentheses(),
                ) {
                    (Expression::Identifier(identifier), Expression::NumericLiteral(number))
                    | (Expression::NumericLiteral(number), Expression::Identifier(identifier))
                        if identifier.name == "operator" =>
                    {
                        self.number(number);
                    }
                    _ => {}
                }
            }
            walk::walk_binary_expression(self, binary);
        }

        fn visit_switch_statement(&mut self, switch: &oxc::ast::ast::SwitchStatement<'ast>) {
            if matches!(
                switch.discriminant.without_parentheses(),
                Expression::Identifier(identifier) if identifier.name == "operator"
            ) {
                for case in &switch.cases {
                    if let Some(test) = &case.test
                        && let Expression::NumericLiteral(number) = test.without_parentheses()
                    {
                        self.number(number);
                    }
                }
            }
            walk::walk_switch_statement(self, switch);
        }
    }

    let parsed = pattern::template(template);
    let mut replacements = Replacements {
        codes,
        spans: Vec::new(),
    };
    replacements.visit_program(parsed.script().program);
    replace_spans(template, replacements.spans)
}

/// Reorders parsed switch cases by their native codes, retaining default and other cases last.
fn reorder_switch_cases(template: &str, codes: &[(u8, u8)]) -> String {
    type SwitchCases = Vec<(Option<u8>, bool, Span)>;
    struct Switches {
        spans: Vec<(Span, SwitchCases)>,
    }

    impl<'ast> Visit<'ast> for Switches {
        fn visit_switch_statement(&mut self, switch: &oxc::ast::ast::SwitchStatement<'ast>) {
            if !matches!(
                switch.discriminant.without_parentheses(),
                Expression::Identifier(identifier) if identifier.name == "operator"
            ) {
                walk::walk_switch_statement(self, switch);
                return;
            }
            let cases = switch
                .cases
                .iter()
                .map(|case| {
                    let code =
                        case.test
                            .as_ref()
                            .and_then(|test| match test.without_parentheses() {
                                Expression::NumericLiteral(number) => convert::byte(number.value),
                                _ => None,
                            });
                    (code, case.test.is_none(), case.span())
                })
                .collect();
            self.spans.push((switch.span(), cases));
            // Nested switches are covered by their own replacement only when this switch is
            // not rewritten; avoiding overlapping spans keeps source edits well-defined.
        }
    }

    let parsed = pattern::template(template);
    let mut switches = Switches {
        spans: Vec::new(),
    };
    switches.visit_program(parsed.script().program);
    let mut replacements = Vec::new();
    for (span, cases) in switches.spans {
        if cases.is_empty()
            || !cases.iter().any(|(code, _, _)| {
                code.is_some_and(|code| codes.iter().any(|(_, native)| *native == code))
            })
        {
            continue;
        }
        let first = cases.first().expect("nonempty").2;
        let last = cases.last().expect("nonempty").2;
        let mut ordered = Vec::new();
        let mut used = vec![false; cases.len()];
        for (_, native) in codes {
            if let Some(index) = cases.iter().position(|(code, _, _)| *code == Some(*native)) {
                ordered.push(index);
                used[index] = true;
            }
        }
        for (index, (_, default, _)) in cases.iter().enumerate() {
            if !used[index] && !default {
                ordered.push(index);
            }
        }
        for (index, (_, default, _)) in cases.iter().enumerate() {
            if !used[index] && *default {
                ordered.push(index);
            }
        }
        let mut replacement = template[span.start as usize..first.start as usize].to_owned();
        for index in ordered {
            let case = cases[index].2;
            replacement.push_str(&template[case.start as usize..case.end as usize]);
        }
        replacement.push_str(&template[last.end as usize..span.end as usize]);
        replacements.push((span, replacement));
    }
    replace_spans(template, replacements)
}

fn replace_spans(template: &str, mut replacements: Vec<(Span, String)>) -> String {
    replacements.sort_by_key(|(span, _)| std::cmp::Reverse(span.start));
    let mut text = template.to_owned();
    for (span, replacement) in replacements {
        text.replace_range(span.start as usize..span.end as usize, &replacement);
    }
    text
}

impl Intrinsic {
    /// Runs a register helper or mixer natively. Returns `None` for BLAKE3 compression, which
    /// [`blake3_compress`] runs, and for arguments outside what the native version reproduces
    /// exactly, leaving the call to the interpreter.
    pub(super) fn call<'ast>(
        self,
        run: &mut Run<'ast, '_>,
        arguments: &[Value<'ast>],
    ) -> Option<Value<'ast>> {
        let (register, returns) = match self {
            Self::Mix32(mixer) => {
                let Some(Value::Number(number)) = arguments.first() else {
                    return None;
                };
                return Some(Value::Number(mixer.call(*number)));
            }
            Self::Register(Helper::Number) => {
                return arguments
                    .first()
                    .filter(|value| matches!(value, Value::Number(_)))
                    .cloned();
            }
            Self::Register(Helper::Mask) => {
                return matches!(arguments.first(), Some(Value::Registers))
                    .then_some(Value::Undefined);
            }
            Self::Register(Helper::Read) => {
                let [Value::Registers, index] = arguments else {
                    return None;
                };
                let register = run.register(&Key::from(index.clone())).ok()?;
                return Some(run.register_value(register));
            }
            Self::Register(Helper::Write) => {
                let [Value::Registers, index, value] = arguments else {
                    return None;
                };
                let register = run.register(&Key::from(index.clone())).ok()?;
                run.write_register(register, value.clone());
                return Some(Value::Undefined);
            }
            Self::Register(Helper::Pc { returns }) => (run.session.layout.pc, returns),
            Self::Register(Helper::Key { returns }) => (run.session.layout.key, returns),
            Self::Negate | Self::NegateDynamic(_) => {
                let [Value::Number(code), value] = arguments else {
                    return None;
                };
                let operator = match self {
                    Self::Negate => unary_operator(*code)?,
                    Self::NegateDynamic(operators) => {
                        let native = convert::byte(*code)?;
                        let (_, operator) =
                            operators.into_iter().find(|(found, _)| *found == native)?;
                        operator
                    }
                    _ => unreachable!(),
                };
                if !matches!(
                    value,
                    Value::Undefined
                        | Value::Null
                        | Value::Bool(_)
                        | Value::Number(_)
                        | Value::String(_)
                        | Value::Symbol(_)
                        | Value::Symbolic(_)
                ) || (matches!(value, Value::Symbol(_))
                    && !matches!(operator, UnaryOperator::Typeof | UnaryOperator::LogicalNot))
                {
                    return None;
                }
                return Some(semantics::unary_value(operator, value.clone()));
            }
            Self::Blake3Compress => return None,
        };
        let [Value::Registers, value @ Value::Number(number), ..] = arguments else {
            return None;
        };
        // Both setter branches store exactly this value for signed integers other than -0.
        if *number != f64::from(js::int32(*number)) || (*number == 0.0 && number.is_sign_negative())
        {
            return None;
        }
        run.set_register(register, value.clone());
        Some(if returns {
            value.clone()
        } else {
            Value::Undefined
        })
    }
}

/// Runs [`Intrinsic::Blake3Compress`]. Returns `None` if the arguments are outside what it
/// reproduces exactly, leaving the call to the interpreter.
pub(super) fn blake3_compress<'ast>(arguments: &[Value<'ast>]) -> Option<Value<'ast>> {
    let [
        Value::Array(cv),
        Value::Array(block),
        counter,
        length,
        flags,
    ] = arguments
    else {
        return None;
    };
    let output = {
        let (cv, block) = (cv.borrow(), block.borrow());
        compress(
            &words(cv.get(..8)?)?,
            &words(block.get(..16)?)?,
            Counter::of(counter.as_number()?),
            js::int32(length.as_number()?) as u32,
            js::int32(flags.as_number()?) as u32,
        )
    };
    let mut cv = cv.borrow_mut();
    for (slot, word) in cv.iter_mut().zip(output) {
        // The script stores the results of `^`, which are signed.
        *slot = Value::Number(f64::from(word as i32));
    }
    Some(Value::Undefined)
}

impl Value<'_> {
    fn as_number(&self) -> Option<f64> {
        match self {
            Self::Number(number) => Some(*number),
            _ => None,
        }
    }
}

/// Converts state or message words. The script first adds three words before truncating, which
/// matches wrapping addition only while the sum is exact, so larger or fractional words are
/// rejected.
pub(super) fn words<const N: usize>(values: &[Value<'_>]) -> Option<[u32; N]> {
    let mut words = [0; N];
    for (word, value) in words.iter_mut().zip(values) {
        let number = value.as_number()?;
        if number.fract() != 0.0 || number.abs() >= 2f64.powi(51) {
            return None;
        }
        *word = js::int32(number) as u32;
    }
    Some(words)
}

/// A block counter split as the script splits it: `counter | 0` and
/// `counter / 4294967296 | 0`.
#[derive(Clone, Copy)]
pub(super) struct Counter {
    low: u32,
    high: u32,
}

impl Counter {
    pub(super) fn of(counter: f64) -> Self {
        Self {
            low: js::int32(counter) as u32,
            high: js::int32(counter / 4_294_967_296.0) as u32,
        }
    }
}

const IV: [u32; 8] = [
    0x6a09_e667,
    0xbb67_ae85,
    0x3c6e_f372,
    0xa54f_f53a,
    0x510e_527f,
    0x9b05_688c,
    0x1f83_d9ab,
    0x5be0_cd19,
];

/// Message word order of each round after the first, relative to the previous round.
const PERMUTATION: [usize; 16] = [2, 6, 3, 10, 7, 0, 4, 13, 1, 11, 12, 5, 9, 14, 15, 8];

/// The BLAKE3 compression function, truncated to the chaining value.
pub(super) fn compress(
    cv: &[u32; 8],
    block: &[u32; 16],
    counter: Counter,
    length: u32,
    flags: u32,
) -> [u32; 8] {
    let mut state = [0; 16];
    state[..8].copy_from_slice(cv);
    state[8..12].copy_from_slice(&IV[..4]);
    state[12..].copy_from_slice(&[counter.low, counter.high, length, flags]);
    let mut message = *block;
    for round in 0..7 {
        if round > 0 {
            message = PERMUTATION.map(|index| message[index]);
        }
        mix(&mut state, [0, 4, 8, 12], message[0], message[1]);
        mix(&mut state, [1, 5, 9, 13], message[2], message[3]);
        mix(&mut state, [2, 6, 10, 14], message[4], message[5]);
        mix(&mut state, [3, 7, 11, 15], message[6], message[7]);
        mix(&mut state, [0, 5, 10, 15], message[8], message[9]);
        mix(&mut state, [1, 6, 11, 12], message[10], message[11]);
        mix(&mut state, [2, 7, 8, 13], message[12], message[13]);
        mix(&mut state, [3, 4, 9, 14], message[14], message[15]);
    }
    std::array::from_fn(|index| state[index] ^ state[index + 8])
}

/// The BLAKE3 quarter-round `G` on state words `a`, `b`, `c` and `d`.
fn mix(state: &mut [u32; 16], [a, b, c, d]: [usize; 4], x: u32, y: u32) {
    state[a] = state[a].wrapping_add(state[b]).wrapping_add(x);
    state[d] = (state[d] ^ state[a]).rotate_right(16);
    state[c] = state[c].wrapping_add(state[d]);
    state[b] = (state[b] ^ state[c]).rotate_right(12);
    state[a] = state[a].wrapping_add(state[b]).wrapping_add(y);
    state[d] = (state[d] ^ state[a]).rotate_right(8);
    state[c] = state[c].wrapping_add(state[d]);
    state[b] = (state[b] ^ state[c]).rotate_right(7);
}

/// Whether `function` contains the numeric literal `number`.
fn mentions(function: &Function<'_>, number: f64) -> bool {
    struct Finder {
        number: f64,
        found: bool,
    }

    impl<'a> Visit<'a> for Finder {
        fn visit_numeric_literal(&mut self, literal: &NumericLiteral<'a>) {
            self.found |= literal.value == self.number;
        }

        /// A numeric key names a property; only computed keys hold values.
        fn visit_object_property(&mut self, property: &ObjectProperty<'a>) {
            if property.computed {
                walk::walk_object_property(self, property);
            } else {
                self.visit_expression(&property.value);
            }
        }
    }

    let mut finder = Finder {
        number,
        found: false,
    };
    finder.visit_function(function, ScopeFlags::Function);
    finder.found
}

/// Whether interpreting `function` gives the result of [`blake3_compress`] on every
/// test input, returning nothing and recording no effects.
fn compresses_like_native<'ast>(session: &Session<'ast>, function: &'ast Function<'ast>) -> bool {
    TEST_INPUTS.iter().all(|input| {
        let native = input.arguments();
        if blake3_compress(&native).is_none() {
            return false;
        }
        // Clones share the arrays, so `interpreted` shows what the script wrote.
        let interpreted = input.arguments();
        let mut run = Run::new(session, &[], Vec::new(), Some(Copies::default()));
        let callable = Callable::Script {
            name: None,
            function,
            scope: None,
        };
        let outcome = run.invoke(&callable, Value::Undefined, interpreted.clone());
        let same = matches!(outcome, Ok(Value::Undefined))
            && run.effects.is_empty()
            && numbers(&interpreted[0]) == numbers(&native[0]);
        for scope in run.scopes() {
            scope.borrow_mut().variables.clear();
        }
        same
    })
}

/// Arguments for [`Intrinsic::Blake3Compress`], covering signed and unsigned words and a counter
/// above 32 bits.
struct TestInput {
    cv: [f64; 8],
    block: [f64; 16],
    counter: f64,
    length: f64,
    flags: f64,
}

const TEST_INPUTS: [TestInput; 2] = [
    TestInput {
        cv: [
            3_144_134_277.0,
            -1_521_486_534.0,
            7.0,
            4_294_967_295.0,
            1_359_893_119.0,
            0.0,
            -1.0,
            2_147_483_648.0,
        ],
        block: [
            1.0,
            2.0,
            3.0,
            255.0,
            65_536.0,
            -2.0,
            1_779_033_703.0,
            3_000_000_000.0,
            12.0,
            -2_147_483_648.0,
            99.0,
            100_000.0,
            31.0,
            4_000_000_000.0,
            5.0,
            6.0,
        ],
        counter: 4_294_967_301.0,
        length: 64.0,
        flags: 11.0,
    },
    TestInput {
        cv: [
            1_779_033_703.0,
            3_144_134_277.0,
            1_013_904_242.0,
            2_773_480_762.0,
            1_359_893_119.0,
            2_600_822_924.0,
            528_734_635.0,
            1_541_459_225.0,
        ],
        block: [
            827_605_328.0,
            17.0,
            0.0,
            0.0,
            -5.0,
            0.0,
            0.0,
            1_234.0,
            0.0,
            0.0,
            0.0,
            0.0,
            0.0,
            0.0,
            0.0,
            0.0,
        ],
        counter: 3.0,
        length: 13.0,
        flags: 1.0,
    },
];

impl TestInput {
    fn arguments<'ast>(&self) -> Vec<Value<'ast>> {
        let array =
            |numbers: &[f64]| Value::array(numbers.iter().copied().map(Value::Number).collect());
        vec![
            array(&self.cv),
            array(&self.block),
            Value::Number(self.counter),
            Value::Number(self.length),
            Value::Number(self.flags),
        ]
    }
}

fn numbers(value: &Value<'_>) -> Option<Vec<f64>> {
    let Value::Array(elements) = value else {
        return None;
    };
    elements.borrow().iter().map(Value::as_number).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// BLAKE3 of the empty input is one compression of an empty block with the chunk-start,
    /// chunk-end and root flags.
    #[test]
    fn compresses_like_blake3() {
        let digest = compress(&IV, &[0; 16], Counter::of(0.0), 0, 1 | 2 | 8);
        let bytes: Vec<u8> = digest.iter().flat_map(|word| word.to_le_bytes()).collect();
        let hex: String = bytes.iter().map(|byte| format!("{byte:02x}")).collect();
        assert_eq!(
            hex,
            "af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262"
        );
    }

    #[test]
    fn rejects_inexact_words() {
        let mut arguments = TEST_INPUTS[0].arguments();
        arguments[1] = Value::array(vec![Value::Number(0.5); 16]);
        assert!(blake3_compress(&arguments).is_none());
    }

    /// Dynamic op183 must not interpret the conversion helper's valueOf/toString calls.
    #[test]
    fn negate_dynamic_op183_bitwise_not_skips_value_of_and_to_string() {
        use std::cell::RefCell;
        use std::rc::Rc;

        use crate::js::ast::{Binding, ParsedScript};
        use crate::vm::interpret::run::Run;
        use crate::vm::output::Term;
        use crate::vm::session::Session;

        // Native operator codes force NegateDynamic. The convert shape without `var method =`
        // exercises dynamic_converts rather than the static CONVERT_PRIMITIVE shape.
        let source = r#"
            var numberBinding, conversionCalls, realm, proxyHandler;
            function unproxy(value) {
                if (typeof value !== "object" || null === value) return value;
                var proxy;
                proxy = proxyHandler;
                if (proxy !== undefined && proxy[13](value) === true) {
                    return proxy[16](value);
                } else {
                    return value;
                }
            }
            function convert(value, hint) {
                if (value === null || value === undefined || typeof value !== "object" && typeof value !== "function" && "undefined" !== typeof value) return value;
                var temporary = getMethod(value, realm.Symbol.toPrimitive);
                if (temporary !== undefined && temporary !== null) {
                    if (!(typeof temporary === "function")) throw new TypeError();
                    value = invoke(unwrap(temporary), value, [hint]);
                    if (value === null || value === undefined || typeof value !== "object" && typeof value !== "function" && "undefined" !== typeof value) return value;
                    throw new TypeError();
                }
                temporary = hint === "string" ? "toString" : "valueOf";
                hint = "string" === hint ? "valueOf" : "toString";
                for (let index = 0; index < 2; index++) {
                    var converted;
                    converted = getMethod(value, 0 === index ? temporary : hint);
                    if (typeof converted === "function" && (converted = invoke(unwrap(converted), value, []), converted === null || converted === undefined || typeof converted !== "object" && typeof converted !== "function" && "undefined" !== typeof converted)) return converted;
                }
                throw new TypeError();
            }
            function getMethod(object, key) { return object[key]; }
            function unwrap(value) { return value; }
            function asNumber(value) { return +value; }
            function invoke(callable, receiver, arguments) { return callable(); }
            function valueOf() { conversionCalls += 1; return 0; }
            function toString() { conversionCalls += 1; return "0"; }
            function negate(operator, value) {
                value = unproxy(value);
                if (operator===192) return typeof value;
                if (44===operator) return !value;
                value = convert(value, "number");
                if (operator===231) {
                    if ("bigint" === typeof value) throw new TypeError();
                    return numberBinding(value);
                }
                value = "bigint" === typeof value ? value : numberBinding(value);
                if (operator===93) return -value;
                if (operator===28) return ~value;
                throw new TypeError();
            }
        "#;
        let parsed = ParsedScript::parse("t", source).expect("the dynamic helpers parse");
        let binding = |session: &Session<'_>, name: &str| {
            Binding::Symbol(
                session
                    .script
                    .scoping
                    .get_root_binding(name.into())
                    .expect("the test binding is declared"),
            )
        };
        let prepare = |session: &mut Session<'_>| {
            session.bindings.insert(
                binding(session, "numberBinding"),
                Value::function(Callable::Standard("Number".into())),
            );
            session
                .bindings
                .insert(binding(session, "conversionCalls"), Value::Number(0.0));
            let symbol = Value::Object(Rc::new(RefCell::new(vec![(
                "toPrimitive".into(),
                Value::Number(0.0),
            )])));
            let realm = Value::Object(Rc::new(RefCell::new(vec![("Symbol".into(), symbol)])));
            session.bindings.insert(binding(session, "realm"), realm);
            session
                .bindings
                .insert(binding(session, "proxyHandler"), Value::Undefined);
        };
        let calls = |run: &mut Run<'_, '_>| {
            let binding = binding(run.session(), "conversionCalls");
            match run.lookup(binding) {
                Ok(Value::Number(number)) => number,
                _ => panic!("conversionCalls is numeric"),
            }
        };

        let mut native = Session::empty(parsed.script());
        prepare(&mut native);
        native.intrinsics = intrinsics(&native);
        let negate = native.declared("negate");
        // Bounded diagnostics: dump the actual intrinsic state before asserting.
        {
            let addr = address(negate);
            match native.intrinsics.get(&addr) {
                None => eprintln!("DIAG: intrinsics.get(negate) = None"),
                Some(Intrinsic::Negate) => eprintln!("DIAG: intrinsics.get(negate) = Negate (static)"),
                Some(Intrinsic::NegateDynamic(ops)) => {
                    eprintln!("DIAG: intrinsics.get(negate) = NegateDynamic({:?})", ops);
                }
                Some(Intrinsic::Register(_)) => eprintln!("DIAG: intrinsics.get(negate) = Register"),
                Some(Intrinsic::Mix32(_)) => eprintln!("DIAG: intrinsics.get(negate) = Mix32"),
                Some(Intrinsic::Blake3Compress) => eprintln!("DIAG: intrinsics.get(negate) = Blake3Compress"),
            }
            // Also dump unary_operator_codes output
            let codes = unary_operator_codes(negate);
            eprintln!("DIAG: unary_operator_codes(negate) = {:?}", codes);
            // Check dynamic_converts and numeric_conversion
            let convert_fn = native.declared("convert");
            let numeric_fn = native.declared("asNumber");
            eprintln!("DIAG: dynamic_converts(convert) = {}", dynamic_converts(&native, convert_fn));
            eprintln!("DIAG: numeric_conversion(asNumber) = {}", numeric_conversion(&native, numeric_fn));
            // Granular dynamic_converts diagnostics
            eprintln!("DIAG: converts(convert) = {}", converts(&native, convert_fn));
            let t1 = CONVERT_PRIMITIVE.replace("var method = temporary =", "temporary =");
            eprintln!("DIAG: dynamic_converts variant1 (no var method) = {}", pattern::matches(
                &pattern::template(&t1), native.script, convert_fn, &pattern::binary_helpers(&native)).is_some());
            let t2 = CONVERT_PRIMITIVE.replace("    var temporary;\n", "").replace("var method = temporary =", "var temporary =");
            eprintln!("DIAG: dynamic_converts variant2 (no var temporary) = {}", pattern::matches(
                &pattern::template(&t2), native.script, convert_fn, &pattern::binary_helpers(&native)).is_some());
            let t3 = CONVERT_PRIMITIVE.replace("$get", "getMethod").replace("$apply", "invoke").replace("$unwrap", "unwrap").replace("$realm", "realm");
            eprintln!("DIAG: dynamic_converts variant3 (concrete names) = {}", pattern::matches(
                &pattern::template(&t3), native.script, convert_fn, &pattern::binary_helpers(&native)).is_some());
            let t4 = CONVERT_PRIMITIVE.replace("    var temporary;\n", "").replace("var method = temporary =", "var temporary =").replace("$get", "getMethod").replace("$apply", "invoke").replace("$unwrap", "unwrap").replace("$realm", "realm");
            eprintln!("DIAG: dynamic_converts variant4 (var temporary + concrete names) = {}", pattern::matches(
                &pattern::template(&t4), native.script, convert_fn, &pattern::binary_helpers(&native)).is_some());
            // Check if a simple $get placeholder can match a declared function
            let simple_template = "function test(value) { return $get(value, 0); }";
            let simple_source = r#"
                function getMethod(object, key) { return object[key]; }
                function test(value) { return getMethod(value, 0); }
            "#;
            let simple_parsed = ParsedScript::parse("simple", simple_source).unwrap();
            let simple_native = Session::empty(simple_parsed.script());
            let simple_test = simple_native.declared("test");
            let simple_match = pattern::matches(
                &pattern::template(simple_template),
                simple_native.script,
                simple_test,
                &pattern::binary_helpers(&simple_native),
            );
            eprintln!("DIAG: simple $get match with declared function = {}", simple_match.is_some());
            // Check unproxies
            let unproxy_fn = native.declared("unproxy");
            eprintln!("DIAG: unproxies(unproxy) = {}", unproxies(&native, unproxy_fn));
            // Check standard_function for numberBinding
            let nb = binding(&native, "numberBinding");
            eprintln!("DIAG: standard_function(numberBinding, Number) = {}", standard_function(&native, nb, "Number"));
            // Check negates_template with the rewritten template
            if let Some(ref codes) = codes {
                let template = operator_template(NEGATE, codes);
                eprintln!("DIAG: negates_template(rewritten) = {}", negates_template(&native, negate, &template));
                // Check if the pattern match itself succeeds (without sub-checks)
                let pat_match = pattern::matches(&pattern::template(&template), native.script, negate, &pattern::binary_helpers(&native));
                eprintln!("DIAG: pattern::matches(rewritten negate) = {}", pat_match.is_some());
                if let Some(ref captures) = pat_match {
                    let has_unproxy = captures.name("$unproxy").is_some();
                    let has_convert = captures.name("$convert").is_some();
                    let has_number = captures.name("$number").is_some();
                    eprintln!("DIAG: captures $unproxy={}, $convert={}, $number={}", has_unproxy, has_convert, has_number);
                }
                let template2 = template.replace(
                    "value = \"bigint\" === typeof value ? value : $number(value);",
                    "value = $numeric(value);",
                );
                eprintln!("DIAG: negates_template(numeric) = {}", negates_template(&native, negate, &template2));
                let pat_match2 = pattern::matches(&pattern::template(&template2), native.script, negate, &pattern::binary_helpers(&native));
                eprintln!("DIAG: pattern::matches(numeric negate) = {}", pat_match2.is_some());
                if let Some(ref captures) = pat_match2 {
                    let has_unproxy = captures.name("$unproxy").is_some();
                    let has_convert = captures.name("$convert").is_some();
                    let has_number = captures.name("$number").is_some();
                    let has_numeric = captures.name("$numeric").is_some();
                    eprintln!("DIAG: captures $unproxy={}, $convert={}, $number={}, $numeric={}", has_unproxy, has_convert, has_number, has_numeric);
                }
            }
        }
        assert!(
            matches!(
                native.intrinsics.get(&address(negate)),
                Some(Intrinsic::NegateDynamic(operators))
                    if operators.contains(&(28, UnaryOperator::BitwiseNot))
            ),
            "NegateDynamic stores the recovered native BitwiseNot code"
        );
        let mut run = Run::method(&native);
        let value = run
            .invoke(
                &Callable::Script {
                    name: None,
                    function: negate,
                    scope: None,
                },
                Value::Undefined,
                vec![Value::Number(28.0), Value::symbolic(Term::Reg(80))],
            )
            .unwrap_or_else(|_| panic!("the native dynamic negate accepts a symbolic value"));
        assert_eq!(
            value.expr(),
            Term::Unary(UnaryOperator::BitwiseNot, Box::new(Term::Reg(80)))
        );
        assert_eq!(calls(&mut run), 0.0, "valueOf/toString were not invoked");
        assert!(run.branches.decisions.is_empty());

        // Control: the same helpers interpreted on an object really do invoke valueOf,
        // proving that the zero counter above is meaningful instrumentation.
        let mut interpreted = Session::empty(parsed.script());
        prepare(&mut interpreted);
        interpreted.bindings.insert(
            binding(&interpreted, "numberBinding"),
            Value::function(Callable::Script {
                name: None,
                function: interpreted.declared("asNumber"),
                scope: None,
            }),
        );
        let negate = interpreted.declared("negate");
        let mut run = Run::method(&interpreted);
        let value = run
            .invoke(
                &Callable::Script {
                    name: None,
                    function: negate,
                    scope: None,
                },
                Value::Undefined,
                vec![
                    Value::Number(28.0),
                    Value::Object(Rc::new(RefCell::new(vec![(
                        "valueOf".into(),
                        Value::function(Callable::Script {
                            name: None,
                            function: interpreted.declared("valueOf"),
                            scope: None,
                        }),
                    )]))),
                ],
            )
            .unwrap_or_else(|_| panic!("the interpreted control converts an object"));
        assert!(matches!(value, Value::Number(number) if number == -1.0));
        assert!(calls(&mut run) > 0.0, "the control invoked valueOf");
    }

    #[test]
    fn operator_template_rewrites_ast_comparisons_and_switch_cases() {
        let template = r#"
            function negate(operator, value) {
                var untouched = 176;
                if (operator==176) return typeof value;
                if (8===operator) return !value;
                switch (operator) {
                    case 183: return ~value;
                    case 238: return +value;
                    case 32: return -value;
                    default: throw new TypeError();
                }
            }
        "#;
        let rewritten = operator_template(
            template,
            &[(176, 192), (8, 44), (238, 231), (32, 93), (183, 28)],
        );
        assert!(rewritten.contains("var untouched = 176"));
        assert!(rewritten.contains("operator==192"));
        assert!(rewritten.contains("44===operator"));
        assert!(rewritten.contains("case 231"));
        assert!(rewritten.contains("case 93"));
        assert!(rewritten.contains("case 28"));
        let plus = rewritten.find("case 231").expect("the unary-plus case");
        let negation = rewritten.find("case 93").expect("the negation case");
        let not = rewritten.find("case 28").expect("the bitwise-not case");
        assert!(plus < negation && negation < not);
    }
}
