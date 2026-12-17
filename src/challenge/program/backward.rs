//! Demand-driven backward data-flow recovery for payload templates.
//!
//! The initial implementation is deliberately a no-op so comprehensive fixtures prove RED by
//! behavior. Production code traces only values proven to reach `send`.

use anyhow::Result;

use crate::challenge::payload::Field;
use crate::js::ast::Script;
use crate::js::Options;

/// Fixed integer counters describing backward-flow outcomes. No source names are exposed.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct FlowDiagnostics {
    pub send_anchors: usize,
    pub complete: usize,
    pub ambiguous: usize,
    pub unsupported: usize,
}

/// No-op backward extractor used by the test-first contract.
pub struct BackwardTemplates<'a> {
    #[allow(dead_code)]
    script: Script<'a>,
    #[allow(dead_code)]
    options: &'a Options,
}

impl<'a> BackwardTemplates<'a> {
    #[must_use]
    pub fn new(script: Script<'a>, options: &'a Options) -> Self {
        Self { script, options }
    }

    pub fn finish(&mut self) -> (Vec<Result<Vec<Field>>>, FlowDiagnostics) {
        (Vec::new(), FlowDiagnostics::default())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::candidates;
    use crate::js::ast::ParsedScript;
    use crate::js::JsValue;

    fn extract(source: &str) -> (Vec<Result<Vec<Field>>>, FlowDiagnostics) {
        let parsed = ParsedScript::parse("test.js", source).unwrap();
        let options = Options::from_iter([(
            "challenge_type".to_owned(),
            JsValue::from("interactive"),
        )]);
        let mut backward = BackwardTemplates::new(parsed.script(), &options);
        backward.finish()
    }

    /// A complete 24-field flow. The callback appears first in source to prove that field order
    /// follows creation-to-send data flow rather than source position or visitor order.
    fn complete_source() -> String {
        let mut fields = String::new();
        for index in 0..22 {
            let value = match index {
                0 => "opts.challenge_type".to_owned(),
                10 => "opts.timestamp".to_owned(),
                17 => "''".to_owned(),
                18 => "vm.factory[2]()".to_owned(),
                19 => "undefined".to_owned(),
                _ => format!("{index}"),
            };
            if index % 2 == 0 {
                fields.push_str(&format!("    put(o, 'f{index}', {value});\n"));
            } else {
                fields.push_str(&format!("    vm.factory[6](o, 'f{index}', {value});\n"));
            }
        }
        format!(
            r#"(function() {{
    var vm = {{ factory: {{}} }};
    vm.factory[1] = function() {{ return {{}}; }};
    vm.factory[6] = function(o, k, v) {{ o[k] = v; }};
    function put(o, k, v) {{ return vm.factory[6](o, k, v); }}
    function callback(url, payload, p3, p4, p5, p6, p7, p8) {{
        put(payload, 'f22', Date.now() - opts.started);
        put(payload, 'f23', opts.opaque);
        var encoded = namespace._encode(payload);
        var local = wrap(encoded);
        xhr.send(local);
    }}
    var opts = {{ challenge_type: 'interactive' }};
    var xhr = {{ send: function(body) {{ return body; }} }};
    var namespace = {{ _encode: function(x) {{ return x; }} }};
    function encode(x) {{ return x; }}
    function wrap(x) {{ return x; }}
    var o = vm.factory[1]();
{fields}    setTimeout(callback, 100, 'url', o);
}})();"#
        )
    }

    #[test]
    fn comprehensive_fixture_returns_one_ordered_24_field_template() {
        let (candidates, diag) = extract(&complete_source());
        assert_eq!(candidates.len(), 1);
        let fields = candidates.into_iter().next().unwrap().unwrap();
        let names: Vec<&str> = fields.iter().map(|field| field.name.as_str()).collect();
        let expected: Vec<String> = (0..24).map(|index| format!("f{index}")).collect();
        assert_eq!(names, expected.iter().map(String::as_str).collect::<Vec<_>>());
        assert_eq!(diag.send_anchors, 1);
        assert_eq!(diag.complete, 1);
        assert_eq!(diag.ambiguous, 0);
        assert_eq!(diag.unsupported, 0);
    }

    #[test]
    fn direct_send_encode_payload_remains_valid() {
        let source = complete_source().replace(
            "var encoded = namespace._encode(payload);\n        var local = wrap(encoded);\n        xhr.send(local);",
            "xhr.send(encode(payload));",
        );
        let (candidates, diag) = extract(&source);
        assert_eq!(candidates.len(), 1);
        assert_eq!(candidates.into_iter().next().unwrap().unwrap().len(), 24);
        assert_eq!(diag.send_anchors, 1);
        assert_eq!(diag.complete, 1);
    }

    #[test]
    fn inline_arrow_callback_binds_only_supplied_positions() {
        let source = complete_source()
            .replace(
                "function callback(url, payload, p3, p4, p5, p6, p7, p8) {",
                "var callback = (url, payload, unused) => {",
            )
            .replace("    }\n    var opts", "    };\n    var opts");
        let (candidates, diag) = extract(&source);
        assert_eq!(candidates.len(), 1);
        assert_eq!(candidates.into_iter().next().unwrap().unwrap().len(), 24);
        assert_eq!(diag.complete, 1);
    }

    #[test]
    fn two_complete_origins_remain_ambiguous() {
        let source = complete_source().repeat(2);
        let (candidates, diag) = extract(&source);
        assert!(candidates::exactly_one(candidates, "first payload template").is_err());
        assert_eq!(diag.ambiguous, 1);
    }

    #[test]
    fn missing_timer_payload_produces_no_candidate() {
        let source = complete_source().replace("setTimeout(callback, 100, 'url', o);", "setTimeout(callback, 100, 'url');");
        let (candidates, diag) = extract(&source);
        assert!(candidates.is_empty());
        assert_eq!(diag.unsupported, 1);
    }

    #[test]
    fn dynamic_setter_keys_produce_no_candidate() {
        let source = complete_source().replace(
            "put(o, 'f0', opts.challenge_type);",
            "put(o, dynamicKey, opts.challenge_type);",
        );
        let (candidates, diag) = extract(&source);
        assert!(candidates.is_empty());
        assert_eq!(diag.unsupported, 1);
    }

    #[test]
    fn unrelated_member_calls_without_send_produce_no_candidate() {
        let (candidates, diag) = extract("o.foo(); o.bar(1, 2);");
        assert!(candidates.is_empty());
        assert_eq!(diag.send_anchors, 0);
    }

    #[test]
    fn nontransparent_wrapper_produces_no_candidate() {
        let source = complete_source().replace(
            "function wrap(x) { return x; }",
            "function wrap(x) { return other; }",
        );
        let (candidates, diag) = extract(&source);
        assert!(candidates.is_empty());
        assert_eq!(diag.unsupported, 1);
    }

    #[test]
    fn factory_mismatch_produces_no_candidate() {
        let source = complete_source().replace("vm.factory[6]", "other.factory[6]");
        let (candidates, diag) = extract(&source);
        assert!(candidates.is_empty());
        assert_eq!(diag.unsupported, 1);
    }

    #[test]
    fn overwritten_encoded_local_does_not_trace_to_payload() {
        let source = complete_source().replace(
            "var local = wrap(encoded);",
            "var local = wrap(encoded); local = 'overwritten';",
        );
        let (candidates, diag) = extract(&source);
        assert!(candidates.is_empty());
        assert_eq!(diag.unsupported, 1);
    }

    #[test]
    fn diagnostics_contain_no_raw_names_or_source_output() {
        let diag = FlowDiagnostics {
            send_anchors: 3,
            complete: 1,
            ambiguous: 1,
            unsupported: 2,
        };
        let text = format!("{diag:?}");
        assert!(text.contains("send_anchors: 3"));
        assert!(text.contains("complete: 1"));
        assert!(text.contains("ambiguous: 1"));
        assert!(text.contains("unsupported: 2"));
        assert!(!text.contains("payload"));
        assert!(!text.contains("encode"));
        assert!(!text.contains("send("));
    }
}
