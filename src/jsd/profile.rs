use anyhow::{Result, bail};
use indexmap::IndexMap;
use serde::{Deserialize, Serialize};

use crate::{JsObject, JsValue};

const VALUE_LIMIT: usize = 4096;
const ARRAY_DEPTH_LIMIT: usize = 64;

/// A JavaScript value's type tag, or its string/array representation.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PropertyValue {
    Undefined,
    Null,
    Promise,
    Array(Vec<FrameValue>),
    ArrayConstructor,
    Boolean(bool),
    NativeFunction,
    Function,
    Object,
    String(String),
    Symbol,
    Number(String),
    BigInt,
    ReadError,
}

/// Profile array elements retain JavaScript's `String` conversion inputs.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum FrameValue {
    Null,
    Undefined,
    String(String),
    Number(String),
    Boolean(bool),
    Array(Vec<FrameValue>),
    Symbol,
}

/// Ordered property paths and values from a clean frame.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct CleanFrame {
    properties: IndexMap<String, PropertyValue>,
}

impl CleanFrame {
    #[must_use]
    pub fn new(properties: IndexMap<String, PropertyValue>) -> Self {
        Self { properties }
    }

    /// Reverses `path -> value` into the insertion-ordered `value -> paths` object JSD sends.
    #[must_use]
    pub fn inverse_properties(&self) -> JsObject {
        let mut inverse = InverseProperties::default();
        for (path, value) in &self.properties {
            let key = if path == "d.cookie" {
                "s".to_owned()
            } else {
                match value_key(value) {
                    Ok(Some(key)) => key,
                    Ok(None) => continue,
                    Err(_) => "i".to_owned(),
                }
            };
            inverse.insert(key, path.clone());
        }
        inverse.0
    }
}

/// Mutable inverse map for callers constructing a profile incrementally.
#[derive(Default)]
pub struct InverseProperties(JsObject);

impl InverseProperties {
    pub fn insert(&mut self, value: String, path: String) {
        let paths = self
            .0
            .entry(value)
            .or_insert_with(|| JsValue::Array(Vec::new()));
        paths
            .as_array_mut()
            .expect("inverse entries are arrays")
            .push(JsValue::String(path));
    }

    #[must_use]
    pub fn into_object(self) -> JsObject {
        self.0
    }
}

fn type_tag(value: &PropertyValue) -> &'static str {
    match value {
        PropertyValue::Undefined => "u",
        PropertyValue::Null => "x",
        PropertyValue::Promise => "p",
        PropertyValue::Array(_) => "a",
        PropertyValue::ArrayConstructor => "q0",
        PropertyValue::Boolean(true) => "T",
        PropertyValue::Boolean(false) => "F",
        PropertyValue::NativeFunction => "N",
        PropertyValue::Function => "f",
        PropertyValue::Object => "o",
        PropertyValue::String(_) => "s",
        PropertyValue::Symbol => "z",
        PropertyValue::Number(_) => "n",
        PropertyValue::BigInt => "I",
        PropertyValue::ReadError => "i",
    }
}

/// Returns `None` for numeric-looking strings, which JSD deliberately omits.
fn value_key(value: &PropertyValue) -> Result<Option<String>> {
    match value {
        PropertyValue::String(text) => {
            if crate::js::string_number(text).is_nan() {
                Ok(Some(truncate(text, VALUE_LIMIT)))
            } else {
                Ok(None)
            }
        }
        PropertyValue::Number(number) => Ok(Some(number.clone())),
        PropertyValue::Array(values) => array_key(values, VALUE_LIMIT, 0).map(Some),
        _ => Ok(Some(type_tag(value).to_owned())),
    }
}

fn array_key(values: &[FrameValue], limit: usize, depth: usize) -> Result<String> {
    if depth > ARRAY_DEPTH_LIMIT {
        bail!("array nesting exceeds the JSD limit");
    }
    let mut result = String::new();
    for (index, value) in values.iter().enumerate() {
        let element = match value {
            FrameValue::Null | FrameValue::Undefined => String::new(),
            FrameValue::String(text) | FrameValue::Number(text) => text.clone(),
            FrameValue::Boolean(value) => value.to_string(),
            FrameValue::Array(values) => {
                array_key(values, limit - result.encode_utf16().count(), depth + 1)?
            }
            FrameValue::Symbol => bail!("array contains a symbol"),
        };
        let element = if index == 0 {
            element
        } else {
            format!(",{element}")
        };
        let length = result.encode_utf16().count() + element.encode_utf16().count();
        if length > limit {
            let remaining = limit + 1 - result.encode_utf16().count();
            result.push_str(&truncate(&element, remaining));
            return Ok(result);
        }
        result.push_str(&element);
    }
    Ok(result)
}

/// JavaScript's UTF-16 slicing helper, including its split-surrogate behavior.
fn truncate(text: &str, limit: usize) -> String {
    let units: Vec<u16> = text.encode_utf16().collect();
    let mut end = limit.min(units.len());
    if end > 0
        && end < units.len()
        && (0xd800..=0xdbff).contains(&units[end - 1])
        && (0xdc00..=0xdfff).contains(&units[end])
    {
        end += 1;
    }
    String::from_utf16_lossy(&units[..end])
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::js::json;

    fn frame(properties: &[(&str, PropertyValue)]) -> CleanFrame {
        CleanFrame::new(
            properties
                .iter()
                .map(|(path, value)| ((*path).to_owned(), value.clone()))
                .collect(),
        )
    }

    #[test]
    fn reverses_values_to_ordered_property_paths() {
        let frame = frame(&[
            ("window", PropertyValue::Object),
            ("document", PropertyValue::Object),
            ("navigator", PropertyValue::Object),
            ("undefinedValue", PropertyValue::Undefined),
            ("native", PropertyValue::NativeFunction),
            ("enabled", PropertyValue::Boolean(true)),
        ]);
        assert_eq!(frame.inverse_properties(), json!({
            "o": ["window", "document", "navigator"], "u": ["undefinedValue"], "N": ["native"], "T": ["enabled"]
        }).as_object().unwrap().clone());
    }

    #[test]
    fn omits_numeric_strings_and_never_serializes_cookie_values() {
        let frame = frame(&[
            ("n.numeric", PropertyValue::String("42".into())),
            ("n.text", PropertyValue::String("hello".into())),
            ("d.cookie", PropertyValue::String("session=secret".into())),
        ]);
        assert_eq!(
            frame.inverse_properties(),
            json!({"hello": ["n.text"], "s": ["d.cookie"]})
                .as_object()
                .unwrap()
                .clone()
        );
    }

    #[test]
    fn joins_nested_arrays_and_limits_utf16_output() {
        let frame = frame(&[
            (
                "a",
                PropertyValue::Array(vec![
                    FrameValue::String("one".into()),
                    FrameValue::Null,
                    FrameValue::Array(vec![
                        FrameValue::Number("2".into()),
                        FrameValue::Boolean(true),
                    ]),
                ]),
            ),
            ("long", PropertyValue::String("x".repeat(5000))),
            (
                "pair",
                PropertyValue::String(format!("{}😀", "x".repeat(4095))),
            ),
        ]);
        let inverse = frame.inverse_properties();
        assert_eq!(inverse["one,,2,true"], json!(["a"]));
        assert_eq!(inverse["x".repeat(4096).as_str()], json!(["long"]));
        assert_eq!(
            inverse[format!("{}😀", "x".repeat(4095)).as_str()],
            json!(["pair"])
        );
    }

    #[test]
    fn converts_array_conversion_failures_to_read_errors() {
        let nested = (0..66).fold(FrameValue::String("end".into()), |value, _| {
            FrameValue::Array(vec![value])
        });
        let frame = frame(&[
            ("symbol", PropertyValue::Array(vec![FrameValue::Symbol])),
            ("deep", PropertyValue::Array(vec![nested])),
            ("next", PropertyValue::Null),
        ]);
        assert_eq!(
            frame.inverse_properties(),
            json!({"i": ["symbol", "deep"], "x": ["next"]})
                .as_object()
                .unwrap()
                .clone()
        );
    }
}
