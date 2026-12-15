//! Recovers the stack probe's output field and the VM calls leading to `new Error()`. Sessions
//! pass those calls to [`crate::stage2::call_stack::recover_probe`] to rebuild the frames.

use std::collections::BTreeSet;

use anyhow::Result;
use serde::{Deserialize, Serialize};

use crate::candidates;
use crate::js::{JsObject, Window, json};
use crate::listing::Index;
use crate::stage2::analysis::recognize::ProbeView;
use crate::stage2::call_stack::ProbeCalls;
use crate::stage2::vocabulary;
use crate::vm::{Effect, Term};

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct Fields {
    pub result: String,
    /// Absent when the probe's calls have another shape.
    pub calls: Option<ProbeCalls>,
    /// A second field copying a window global the iframe script assigns, in builds whose probe
    /// stores `globalThis.window[global]` after the stack.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub echo: Option<Echo>,
}

/// `record[field] = globalThis.window[global]`. The probe's strings do not place `global`
/// reliably, so the candidates are its names that are neither header names nor outputs; the one
/// the iframe script assigns is chosen when collecting.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
pub struct Echo {
    pub field: String,
    pub candidates: BTreeSet<String>,
}

impl Fields {
    /// The record holding the rebuilt `stack` and, if the probe echoes one, the window global
    /// among `script_globals`, the globals the iframe script assigns.
    pub fn collect(&self, stack: &str, script_globals: &Window) -> Result<JsObject> {
        let mut record = JsObject::from_iter([(self.result.clone(), json!(stack))]);
        if let Some(echo) = &self.echo {
            let assigned = echo
                .candidates
                .iter()
                .filter_map(|name| script_globals.get(name));
            let value = candidates::exactly_one(assigned, "echoed window global")?;
            record.insert(echo.field.clone(), value.clone());
        }
        Ok(record)
    }
}

/// Recognizes a probe that writes two outputs besides the header's, in execution order: the
/// stack, then a window global copied from the iframe script. Returns the stack's field and the
/// echo; the global's name is among the probe's other names (see [`Echo`]).
fn echo(
    features: &[String],
    writes: &[String],
    header: &BTreeSet<String>,
    dataflow_result: Option<&str>,
) -> Option<(String, Echo)> {
    if !features.iter().any(|feature| feature == "stack")
        || !features
            .windows(2)
            .any(|pair| pair == ["globalThis", "window"])
    {
        return None;
    }
    let is_output = |name: &String| vocabulary::is_hex_name(name) && !header.contains(name);
    let outputs: Vec<&String> = writes.iter().filter(|name| is_output(name)).collect();
    let [result, field] = outputs[..] else {
        return None;
    };
    if dataflow_result.is_some_and(|dataflow| dataflow != result.as_str()) {
        return None;
    }
    let candidates = features
        .iter()
        .filter(|name| is_output(name) && !outputs.contains(name))
        .cloned()
        .collect();
    let echo = Echo {
        field: field.clone(),
        candidates,
    };
    Some((result.clone(), echo))
}

/// Finds the closure called by the probe function at `entry` to construct `new Error()`.
fn calls(index: &Index<'_>, entry: u32) -> Option<ProbeCalls> {
    index
        .effects_in(index.function_range(entry)?)
        .find_map(|(pc, effect)| {
            let (callee, _) = effect.call()?;
            let (_, Term::Closure { pc: closure, .. }) = index.dereference(pc, callee)? else {
                return None;
            };
            construction(index, closure)
        })
        .map(|construct| ProbeCalls { construct })
}

/// The opcode with which the function at `entry` constructs `new Error()`.
fn construction(index: &Index<'_>, entry: u32) -> Option<u8> {
    let instructions = &index.listing().instructions;
    index
        .effects_in(index.function_range(entry)?)
        .find_map(|(pc, effect)| {
            let mut constructs = false;
            effect.visit_terms(&mut |term| {
                if let Term::New { callee, arguments } = term
                    && arguments.is_empty()
                    && index.method(pc, callee).as_deref() == Some("Error")
                {
                    constructs = true;
                }
            });
            constructs.then(|| instructions[&pc].opcode)
        })
}

/// Finds the record field assigned an `Error` object's `stack`. Following the constructed value
/// distinguishes it from unrelated fields in builds that also report a global object.
fn dataflow_result_field(index: &Index<'_>, entry: u32) -> Option<String> {
    let code = index.reachable(entry);
    let errors: Vec<u32> = code
        .iter()
        .flat_map(|&pc| index.effects_in(pc..=pc))
        .filter_map(|(pc, effect)| {
            let mut error = false;
            effect.visit_terms(&mut |term| {
                if let Term::New { callee, arguments } = term
                    && arguments.is_empty()
                    && index.method(pc, callee).as_deref() == Some("Error")
                {
                    error = true;
                }
            });
            error.then_some(pc)
        })
        .collect();
    let results = code
        .iter()
        .flat_map(|&pc| index.effects_in(pc..=pc))
        .filter_map(|(pc, effect)| {
            let Effect::SetProperty { key, value, .. } = effect else {
                return None;
            };
            let (at, value) = index.dereference(pc, value)?;
            let mut found = None;
            value.visit(&mut |term| {
                let Term::Get(object, property) = term else {
                    return;
                };
                if index.text(at, property).as_deref() == Some("stack") {
                    found = Some(object.clone());
                }
            });
            let object = found?;
            let constructed = match *object {
                Term::Reg(_) => errors.contains(&index.dereference(at, &object)?.0),
                Term::New { callee, arguments } => {
                    arguments.is_empty() && index.method(at, &callee).as_deref() == Some("Error")
                }
                _ => false,
            };
            constructed.then(|| index.text(pc, key))?
        });
    candidates::exactly_one(results, "stack result field").ok()
}

/// Finds the output field hidden by base64 encoding and a two-byte XOR key. A name that decodes to
/// `stack` identifies the key. The output field is the remaining name after excluding `stack` and
/// the record counter from the header. Builds with hex names encode only `stack`.
fn encoded_result_field(features: &[String], header: &BTreeSet<String>) -> Option<String> {
    use base64::Engine;
    use base64::engine::general_purpose::STANDARD;

    let decoded: Vec<Vec<u8>> = features
        .iter()
        .filter_map(|text| STANDARD.decode(text).ok())
        .filter(|bytes| (3..=12).contains(&bytes.len()))
        .collect();
    let plain: BTreeSet<String> = features
        .iter()
        .filter(|name| vocabulary::is_hex_name(name))
        .cloned()
        .collect();
    for candidate in decoded.iter().filter(|bytes| bytes.len() == "stack".len()) {
        let key = [candidate[0] ^ b's', candidate[1] ^ b't'];
        let reveal = |bytes: &Vec<u8>| {
            let revealed = bytes
                .iter()
                .zip(key.iter().cycle())
                .map(|(byte, mask)| byte ^ mask);
            String::from_utf8(revealed.collect()).ok()
        };
        if reveal(candidate).as_deref() != Some("stack") {
            continue;
        }
        // Plain strings such as `this` can also be valid base64. Restrict candidates to the
        // four-to-nine-character program names.
        let revealed = decoded.iter().filter_map(reveal).filter(|name| {
            (4..=9).contains(&name.len())
                && name.starts_with(|first: char| first.is_ascii_alphabetic())
                && name
                    .chars()
                    .all(|character| character.is_ascii_alphanumeric())
        });
        let names = revealed
            .chain(plain.iter().cloned())
            .filter(|name| name != "stack" && !header.contains(name));
        if let Ok(result) = candidates::exactly_one(names, "stack result field") {
            return Some(result);
        }
    }
    None
}

/// Finds the output field in the string table by excluding the header's record-counter name,
/// `stack`, and checksum numbers. Supports reversed entries.
fn result_field(features: &[String], header: &BTreeSet<String>) -> Option<String> {
    for table in features {
        // The separator is the character that splits out `stack`.
        let separators: BTreeSet<char> = table.chars().collect();
        for separator in separators {
            let parts: Vec<&str> = table.split(separator).collect();
            let reversed = parts.contains(&"kcats");
            if parts.len() < 8 || !reversed && !parts.contains(&"stack") {
                continue;
            }
            let names = parts.iter().map(|part| {
                if reversed {
                    part.chars().rev().collect()
                } else {
                    part.to_string()
                }
            });
            let results = names.filter(|name| {
                name.starts_with(|first: char| first.is_ascii_alphabetic())
                    && name != "stack"
                    && !header.contains(name)
            });
            if let Ok(result) = candidates::exactly_one(results, "stack result field") {
                return Some(result);
            }
        }
    }
    None
}

/// Finds the output field of a build with hex names whose `stack` the listing shows decoded (see
/// `vm::encoded_strings`): the one hex name besides the header's.
fn decoded_result_field(features: &[String], header: &BTreeSet<String>) -> Option<String> {
    if !features.iter().any(|text| text == "stack") {
        return None;
    }
    let names: BTreeSet<&String> = features
        .iter()
        .filter(|name| vocabulary::is_hex_name(name) && !header.contains(*name))
        .collect();
    candidates::exactly_one(names, "stack result field")
        .ok()
        .cloned()
}

pub(crate) fn recognize(probe: &ProbeView<'_>) -> Option<Fields> {
    let (features, header) = (probe.session_features, probe.header);
    let (result, echo) = match echo(features, &probe.writes.fields, header, None) {
        Some((result, echo)) => (result, Some(echo)),
        None => {
            let result = result_field(features, header)
                .or_else(|| encoded_result_field(features, header))
                .or_else(|| decoded_result_field(features, header))
                .or_else(|| dataflow_result_field(probe.index, probe.entry))?;
            (result, None)
        }
    };
    Some(Fields {
        result,
        calls: calls(probe.index, probe.entry),
        echo,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_second_output_echoes_a_global_the_script_assigns() {
        let features = [
            "_716678e2ffe5ded90c4cafd9",
            "atob",
            "__proto__",
            "globalThis",
            "_c572254fc71e2215f01fb640",
            "_07ae124c70feb1bef6c175de",
            "stack",
            "_1f14172608f70efa6644fba9",
            "globalThis",
            "window",
            "_7ba6d5ae23fed832fb2c3ae7",
            "_716678e2ffe5ded90c4cafd9",
            "eval",
            "this",
        ]
        .map(str::to_owned);
        let header = BTreeSet::from([
            "_716678e2ffe5ded90c4cafd9".to_owned(),
            "_c572254fc71e2215f01fb640".to_owned(),
        ]);
        let writes = [
            "_c572254fc71e2215f01fb640",
            "__proto__",
            "_07ae124c70feb1bef6c175de",
            "_1f14172608f70efa6644fba9",
        ]
        .map(str::to_owned);
        let (result, found) = echo(
            &features,
            &writes,
            &header,
            Some("_07ae124c70feb1bef6c175de"),
        )
        .unwrap();
        assert_eq!(result, "_07ae124c70feb1bef6c175de");
        assert_eq!(
            found,
            Echo {
                field: "_1f14172608f70efa6644fba9".into(),
                candidates: BTreeSet::from(["_7ba6d5ae23fed832fb2c3ae7".into()]),
            }
        );
        assert!(
            echo(&features, &writes[..3], &header, Some(result.as_str())).is_none(),
            "one output"
        );
        assert!(
            echo(
                &features,
                &writes,
                &header,
                Some("_1f14172608f70efa6644fba9")
            )
            .is_none(),
            "two outputs whose first is not the Error stack are not a stack echo"
        );
        assert!(
            echo(&features, &writes, &header, None).is_some(),
            "nested stack construction may not have direct dataflow; string evidence remains required"
        );
        let fields = Fields {
            result,
            calls: None,
            echo: Some(found),
        };
        let globals: Window = [("_7ba6d5ae23fed832fb2c3ae7".to_owned(), json!("token"))]
            .into_iter()
            .collect();
        let record = fields.collect("Error\n    at x", &globals).unwrap();
        assert_eq!(
            record.get("_1f14172608f70efa6644fba9"),
            Some(&json!("token"))
        );
        assert!(fields.collect("", &Window::default()).is_err());
    }

    /// String-table fixtures from `oct07` and `auto07`, with reversed entries, different
    /// separators, record counter `MpnR7`, and output `KtSk9` among checksums.
    const TABLES: [&str; 2] = [
        "jofSiE30008083BkkWNuT7448403BdopMzg44061BNGFZaZ261BkcatsB9kStKBfLtcHj96832BgaTDbY4BpXQttP25B7RnpMBmUhSIX36BDVzmUR5929603BYmhrYo9141BEaIFAp045194BjnyEXu464181BUJSbfj21",
        "9kStKdcbIlPD41905061dwyaOcj8d7RnpMdYyBnCs01dXDFpnl1dkcatsdkqJgKK4841dsslBLo4138912dnxktDj04102605dumXLnH6dNwsxWl1479dFzWAcA5127017dMcaZve4139676dAWAbss1932682",
    ];

    /// Both string orders identify the output field. Without header names, the record counter
    /// remains a competing candidate and recovery must fail.
    #[test]
    fn reads_the_one_name_besides_the_header() {
        let in_order: String = TABLES[0].chars().rev().collect();
        for table in [TABLES[0], TABLES[1], in_order.as_str()] {
            let features = ["stack".to_owned(), table.to_owned()];
            let result = result_field(&features, &BTreeSet::from(["MpnR7".to_owned()]));
            assert_eq!(result.as_deref(), Some("KtSk9"), "{table}");
        }
        assert!(result_field(&[TABLES[0].to_owned()], &BTreeSet::new()).is_none());
    }

    /// Decoded `stack` leaves the probe's own hex name as the only one besides the header's.
    #[test]
    fn reads_the_one_hex_name_beside_a_decoded_stack() {
        let [wrapper, result, other] = [
            "_04618571d62ea5518191ecc1",
            "_0221887f312736bd3f6fc9f6",
            "_23ca6c19266245a3e5b8a4c5",
        ]
        .map(str::to_owned);
        let features = [
            wrapper.clone(),
            "atob".into(),
            "stack".into(),
            result.clone(),
            other.clone(),
        ];
        let header = BTreeSet::from([wrapper.clone(), other.clone()]);
        assert_eq!(decoded_result_field(&features, &header), Some(result));
        assert!(decoded_result_field(&features, &BTreeSet::from([wrapper])).is_none());
        assert!(
            decoded_result_field(&features[3..], &header).is_none(),
            "no `stack`"
        );
    }

    /// Selects the record field fed by an Error's stack, not an unrelated output beside it.
    #[test]
    fn follows_error_stack_to_its_record_field() {
        use std::collections::BTreeMap;

        use crate::vm::{Constant, Effect, Exit, Instruction, Listing, Path};

        let instruction = |pc, opcode, effects| {
            (
                pc,
                Instruction {
                    pc,
                    key: 0,
                    opcode,
                    paths: vec![Path {
                        conditions: Vec::new(),
                        effects,
                        exit: Exit::Next { pc: pc + 1, key: 0 },
                    }],
                },
            )
        };
        let text = |text: &str| Term::Const(Constant::String(text.to_owned()));
        let listing = Listing {
            instructions: BTreeMap::from([
                instruction(
                    0,
                    69,
                    vec![Effect::Set(
                        1,
                        Term::New {
                            callee: Box::new(text("Error")),
                            arguments: Vec::new(),
                        },
                    )],
                ),
                instruction(
                    1,
                    1,
                    vec![Effect::Set(
                        2,
                        Term::Get(Box::new(Term::Reg(1)), Box::new(text("stack"))),
                    )],
                ),
                instruction(
                    2,
                    2,
                    vec![Effect::SetProperty {
                        object: Box::new(Term::Reg(9)),
                        key: Box::new(text("_0221887f312736bd3f6fc9f6")),
                        value: Box::new(Term::Reg(2)),
                    }],
                ),
                instruction(
                    3,
                    3,
                    vec![Effect::SetProperty {
                        object: Box::new(Term::Reg(9)),
                        key: Box::new(text("_23ca6c19266245a3e5b8a4c5")),
                        value: Box::new(Term::Get(
                            Box::new(Term::Reg(8)),
                            Box::new(text("window")),
                        )),
                    }],
                ),
            ]),
            functions: vec![
                crate::vm::Position::new(0, 0),
                crate::vm::Position::new(4, 0),
            ],
            ..Listing::default()
        };
        let index = Index::new(&listing);
        assert_eq!(construction(&index, 0), Some(69));
        assert_eq!(
            dataflow_result_field(&index, 0).as_deref(),
            Some("_0221887f312736bd3f6fc9f6")
        );
        let mut folded = listing.clone();
        folded.instructions.get_mut(&1).unwrap().paths[0]
            .effects
            .clear();
        folded.instructions.get_mut(&2).unwrap().paths[0].effects[0] = Effect::SetProperty {
            object: Box::new(Term::Reg(9)),
            key: Box::new(text("_0221887f312736bd3f6fc9f6")),
            value: Box::new(Term::Get(Box::new(Term::Reg(1)), Box::new(text("stack")))),
        };
        assert_eq!(
            dataflow_result_field(&Index::new(&folded), 0).as_deref(),
            Some("_0221887f312736bd3f6fc9f6")
        );
        let mut ambiguous = listing.clone();
        ambiguous.instructions.get_mut(&3).unwrap().paths[0].effects[0] = Effect::SetProperty {
            object: Box::new(Term::Reg(9)),
            key: Box::new(text("_23ca6c19266245a3e5b8a4c5")),
            value: Box::new(Term::Reg(2)),
        };
        assert!(dataflow_result_field(&Index::new(&ambiguous), 0).is_none());

        let mut nested = Listing {
            functions: vec![
                crate::vm::Position::new(0, 0),
                crate::vm::Position::new(10, 0),
                crate::vm::Position::new(20, 0),
                crate::vm::Position::new(30, 0),
                crate::vm::Position::new(40, 0),
            ],
            ..Listing::default()
        };
        let mut add = |pc, opcode, effects| {
            nested
                .instructions
                .insert(pc, instruction(pc, opcode, effects).1);
        };
        add(
            0,
            0,
            vec![Effect::Set(
                1,
                Term::Closure {
                    pc: 10,
                    key: 0,
                    parameters: vec![16],
                    arity: 1,
                },
            )],
        );
        add(
            1,
            1,
            vec![Effect::Set(
                2,
                Term::Call {
                    callee: Box::new(Term::Reg(1)),
                    this: None,
                    arguments: vec![Term::Reg(9)],
                },
            )],
        );
        add(
            10,
            69,
            vec![Effect::Set(
                1,
                Term::New {
                    callee: Box::new(text("Error")),
                    arguments: Vec::new(),
                },
            )],
        );
        add(
            11,
            1,
            vec![Effect::Set(
                2,
                Term::Get(Box::new(Term::Reg(1)), Box::new(text("stack"))),
            )],
        );
        add(
            12,
            2,
            vec![Effect::SetProperty {
                object: Box::new(Term::Reg(9)),
                key: Box::new(text("_0221887f312736bd3f6fc9f6")),
                value: Box::new(Term::Reg(2)),
            }],
        );
        add(
            20,
            0,
            vec![Effect::SetProperty {
                object: Box::new(Term::Reg(9)),
                key: Box::new(text("_23ca6c19266245a3e5b8a4c5")),
                value: Box::new(Term::Get(Box::new(Term::Reg(8)), Box::new(text("window")))),
            }],
        );
        assert_eq!(
            dataflow_result_field(&Index::new(&nested), 0).as_deref(),
            Some("_0221887f312736bd3f6fc9f6")
        );
    }

    /// Names captured from c787ce48cf6b sessions with XOR keys 0x91 0xa2 and 0xff 0x75. The second
    /// key also decodes the plain string `this` to `ImS`, which must be excluded.
    #[test]
    fn reveals_encoded_names_with_the_key_that_spells_stack() {
        let header = BTreeSet::from(["XNWt6".to_owned()]);
        for features in [
            [
                "atob", "yezG1qc=", "0uj6w/Wb", "4tbwwfo=", "jROwcoLu", "this",
            ],
            [
                "atob", "jAGeFpQ=", "pzuoAck=", "vD+UFJtM", "KKExCrEv", "this",
            ],
        ] {
            let features = features.map(str::to_owned);
            assert_eq!(
                encoded_result_field(&features, &header).as_deref(),
                Some("CJkad9"),
                "{features:?}"
            );
            assert!(encoded_result_field(&features, &BTreeSet::new()).is_none());
        }
    }
}
