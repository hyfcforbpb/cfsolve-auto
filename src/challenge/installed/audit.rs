//! Audit-only recovery includes initialization's timer callbacks. It does not change the
//! options, key material, or globals used by the payload encoder.

use std::collections::BTreeMap;
use std::rc::Rc;

use oxc::syntax::operator::BinaryOperator;

use super::{Held, Installed};
use crate::challenge;
use crate::js::{JsValue, json};
use crate::listing::fold::{Frame, Known};
use crate::vm::{Effect, Listing, Term};

pub(super) fn factory_sources(listing: &Listing) -> BTreeMap<String, String> {
    let mut sources = BTreeMap::new();
    let mut frame = Frame::<Held>::default();
    for (&pc, instruction) in &listing.instructions {
        for path in &instruction.paths {
            frame.begin();
            let at_pc = |frame: &Frame<Held>, value: &Term| evaluate(pc, frame, value);
            frame.follow(pc, &path.effects, at_pc, |frame, effect| {
                for argument in effect.call().map_or(&[][..], |(_, arguments)| arguments) {
                    if let Some((name, source)) = frame
                        .resolve(argument)
                        .as_ref()
                        .and_then(|known| known.text())
                        .and_then(factory_source)
                    {
                        sources.insert(name.to_owned(), source.to_owned());
                    }
                }
            });
        }
    }
    sources
}

fn factory_source(source: &str) -> Option<(&str, &str)> {
    let function = source.strip_prefix("function ")?;
    let (name, _) = function.split_once('(')?;
    challenge::is_hex_name(name).then_some((name, source))
}

pub(super) fn read(listing: &Listing, installed: &mut Installed) {
    let mut frame = Frame::<Held>::default();
    for (&pc, instruction) in &listing.instructions {
        for path in &instruction.paths {
            frame.begin();
            let at_pc = |frame: &Frame<Held>, value: &Term| evaluate(pc, frame, value);
            frame.follow(pc, &path.effects, at_pc, |frame, effect| {
                // The key factory is declared by evaluating a literal function definition,
                // after a Trusted Types wrapper has returned that same source string.
                for argument in effect.call().map_or(&[][..], |(_, arguments)| arguments) {
                    if let Some(known) = frame.resolve(argument)
                        && let Some((name, _)) = known.text().and_then(factory_source)
                    {
                        installed.audit.insert(name.into(), "N".into());
                        installed
                            .audit_roles
                            .insert(name.into(), "function-factory".into());
                    }
                }
                let Effect::SetProperty { object, key, value } = effect else {
                    return;
                };
                let (Some(object), Some(key)) = (frame.resolve(object), frame.resolve(key)) else {
                    return;
                };
                let value = frame.resolve(value);
                if let Known::Ext(Held::AuditArray(array)) = &object
                    && let Known::Literal(JsValue::Number(index)) = &key
                    && *index >= 0.0
                    && index.fract() == 0.0
                {
                    let native = match &value {
                        Some(Known::Ext(Held::NativeFunction(name))) => {
                            Some(format!("function {name}() {{ [native code] }}"))
                        }
                        _ => None,
                    };
                    array.borrow_mut().insert(*index as usize, native);
                }
                if !matches!(object, Known::Ext(Held::Window)) {
                    return;
                }
                let Some(name) = key.text().filter(|name| challenge::is_hex_name(name)) else {
                    return;
                };
                let (role, audit) = match value {
                    Some(Known::Ext(Held::AuditArray(array))) => {
                        let members: Option<Vec<String>> =
                            array.borrow().values().cloned().collect();
                        let Some(members) = members else {
                            return;
                        };
                        let role = if members.is_empty() {
                            "empty-array"
                        } else {
                            "native-array"
                        };
                        (role, members.join(","))
                    }
                    Some(Known::Ext(Held::GpuPromise)) => ("gpu-adapter", "o".into()),
                    Some(Known::Ext(Held::ClockDelta)) => ("clock-delta", String::new()),
                    _ => return,
                };
                installed.audit.insert(name.into(), audit);
                installed.audit_roles.insert(name.into(), role.into());
            });
        }
    }
}

fn evaluate(pc: u32, frame: &Frame<Held>, value: &Term) -> Option<Known<Held>> {
    let string = |term: &Term| match frame.resolve(term) {
        Some(Known::Literal(JsValue::String(text))) => Some(text),
        _ => None,
    };
    match value {
        Term::Array(elements) if elements.is_empty() => {
            return Some(Known::Ext(Held::AuditArray(Rc::default())));
        }
        Term::Get(_, key) => {
            if let Some(name @ ("querySelector" | "querySelectorAll")) =
                frame.resolve(key).as_ref().and_then(Known::text)
            {
                return Some(Known::Ext(Held::NativeFunction(name.into())));
            }
        }
        Term::Call {
            callee, arguments, ..
        } => {
            if let Term::Get(_, method) = &**callee {
                match frame.resolve(method).as_ref().and_then(Known::text) {
                    Some("now") => return Some(Known::Ext(Held::Clock)),
                    Some("requestAdapter") => return Some(Known::Ext(Held::GpuPromise)),
                    _ => {}
                }
            }
            if let [argument] = arguments.as_slice()
                && let Some(text) = string(argument)
                && text.starts_with("function ")
            {
                return Some(Known::Literal(json!(text)));
            }
        }
        Term::Binary(BinaryOperator::Subtraction, _, right)
            if matches!(frame.resolve(right), Some(Known::Ext(Held::Clock))) =>
        {
            return Some(Known::Ext(Held::ClockDelta));
        }
        Term::Binary(BinaryOperator::Addition, left, right) => {
            if let (Some(left), Some(right)) = (string(left), string(right)) {
                return Some(Known::Literal(json!(format!("{left}{right}"))));
            }
        }
        _ => {}
    }
    super::evaluate(pc, frame, value)
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use super::*;
    use crate::vm::{Constant, Exit, Instruction, Path, Position};

    #[test]
    fn factory_sources_keep_the_existing_named_function_audit_mapping() {
        let name = "_0123456789abcdef01234567";
        let source = format!("function {name}(seed) {{ return function(input) {{}}; }}");
        let listing = Listing {
            instructions: BTreeMap::from([(
                0,
                Instruction {
                    pc: 0,
                    key: 0,
                    opcode: 0,
                    paths: vec![Path {
                        conditions: Vec::new(),
                        effects: vec![Effect::Let(
                            0,
                            Term::Call {
                                callee: Box::new(Term::Global("eval".into())),
                                this: None,
                                arguments: vec![Term::Const(Constant::String(source.clone()))],
                            },
                        )],
                        exit: Exit::Return,
                    }],
                },
            )]),
            functions: vec![Position::new(0, 0)],
            ..Listing::default()
        };
        assert_eq!(factory_sources(&listing), BTreeMap::from([(name.into(), source)]));
    }
}
