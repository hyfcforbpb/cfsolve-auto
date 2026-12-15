//! Offline-tested building blocks for Cloudflare's JSD-only protocol.
//!
//! The transport uses the script's analyzed alphabet and a caller-supplied clean-frame profile;
//! it does not execute JavaScript or select a build or alphabet.

mod analysis;
mod codec;
mod profile;

pub use analysis::{CollectionConfig, MainAnalysis};
pub use codec::Codec;
pub use profile::{CleanFrame, FrameValue, InverseProperties, PropertyValue};

use std::sync::Arc;

use crate::http::{self, BrowserClient, PageDocument};
use crate::js::JsValue;
use crate::session::{Clearance, Sink};

/// The one-shot response is opaque and normally tiny; never persist an unbounded body.
const MAX_JSD_RESPONSE_BODY_BYTES: usize = 1024 * 1024;

async fn read_jsd_response(response: wreq::Response) -> Result<Vec<u8>> {
    BrowserClient::read_response_bounded(response, MAX_JSD_RESPONSE_BODY_BYTES).await
}

/// Runs JSD with a caller-supplied clean-frame profile. No JavaScript or remote site is needed
/// to test this entry point: the loader, POST, and clearance GET can all be local HTTPS fixtures.
pub async fn solve_with_profile(
    client: &Arc<BrowserClient>,
    sink: &dyn Sink,
    document: PageDocument,
    frame: &CleanFrame,
) -> Result<Clearance> {
    let bootstrap = Bootstrap::parse(&document.html, &document.url, SystemTime::now())?;
    let source = http::fetch_jsd_script(client, &bootstrap.script_url, &document.url).await?;
    let analysis = MainAnalysis::parse(&source)?;
    bootstrap.check_freshness(SystemTime::now(), analysis.collection.freshness_seconds)?;
    ensure!(
        analysis.collection.enumerates_prototypes
            && analysis.collection.includes_own_property_names
            && analysis.collection.removes_iframe,
        "JSD collector capabilities are incomplete for this clean-frame profile"
    );
    let post_url = oneshot_url(&document.url, &bootstrap, &analysis)?;
    let json = outer_json(&bootstrap, &document.url, frame)?;
    sink.save("jsd-payload.json", json.as_bytes())?;
    let body = Codec::new(&analysis.alphabet)?.encode(&json);
    let response = http::post_jsd(client, &document.url, &post_url, body).await?;
    let status = response.status();
    ensure!(
        status.is_success(),
        "JSD one-shot POST returned HTTP {status}"
    );
    // Consume the opaque response before reusing the session. An empty 2xx is not clearance:
    // only the subsequent same-origin GET with this client's cookie jar can establish that.
    let body = read_jsd_response(response).await?;
    sink.save("jsd-response.bin", &body)?;
    let cleared = http::get(client, &document.url).await?;
    ensure!(
        cleared.url.origin() == document.url.origin(),
        "JSD clearance GET left the page origin"
    );
    let html = String::from_utf8(cleared.body).context("JSD cleared page is not UTF-8")?;
    ensure!(
        !html.contains("__CF$cv$params"),
        "JSD clearance GET returned another challenge"
    );
    let page = PageDocument::new(cleared.url.clone(), cleared.status, html, None);
    let cookies = client.cookies(&cleared.url);
    let clearance = cookies
        .iter()
        .find(|cookie| cookie.name() == "cf_clearance")
        .map(|cookie| cookie.value().to_owned())
        .context("JSD clearance GET left no `cf_clearance` cookie in the shared jar")?;
    sink.save("cleared.html", page.html.as_bytes())?;
    sink.progress("JSD one-shot succeeded; verified cf_clearance with a same-client GET");
    Ok(Clearance::new(clearance, cookies, page, Arc::clone(client)))
}

fn outer_json(bootstrap: &Bootstrap, page: &Url, frame: &CleanFrame) -> Result<String> {
    let payload = crate::js::json!({"r": frame.inverse_properties(), "e": null});
    let mut outer = crate::js::JsObject::new();
    outer.insert("t".into(), JsValue::from(bootstrap.timestamp as f64));
    outer.insert("lhr".into(), JsValue::from(page.as_str()));
    outer.insert("api".into(), JsValue::from(bootstrap.api));
    outer.insert("c".into(), JsValue::from(bootstrap.collects_periodically()));
    outer.insert("payload".into(), payload);
    if let Some(update) = bootstrap.update.as_ref().filter(|value| !value.is_empty()) {
        outer.insert("u".into(), JsValue::from(update.clone()));
    }
    if let Some(token) = bootstrap
        .update_token
        .as_ref()
        .filter(|value| !value.is_empty())
    {
        outer.insert("ut".into(), JsValue::from(token.clone()));
    }
    JsValue::Object(outer)
        .stringify()
        .context("serializing the JSD outer JSON")
}

fn oneshot_url(page: &Url, bootstrap: &Bootstrap, analysis: &MainAnalysis) -> Result<Url> {
    ensure!(
        analysis
            .collection
            .request_fields
            .iter()
            .map(String::as_str)
            .eq(["t", "lhr", "api", "c", "payload", "u", "ut"]),
        "unsupported JSD outer JSON fields"
    );
    for (name, value) in [
        ("variant", &analysis.variant),
        ("build", &analysis.build),
        ("version", &analysis.version),
        ("ray", &bootstrap.ray),
    ] {
        ensure!(
            !value.is_empty()
                && value.bytes().all(|byte| {
                    byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b':')
                }),
            "JSD {name} is not safe for a one-shot path segment"
        );
    }
    let path = analysis
        .oneshot_path
        .replace("{variant}", &analysis.variant)
        .replace("{build}", &analysis.build)
        .replace("{version}", &analysis.version)
        .replace("{ray}", &bootstrap.ray);
    ensure!(
        !path.contains(['{', '}']),
        "unresolved JSD one-shot placeholder"
    );
    let url = page.join(&path).context("resolving the JSD one-shot URL")?;
    ensure!(
        url.path().contains("/jsd/oneshot/"),
        "JSD one-shot URL has an unexpected path"
    );
    ensure!(url.scheme() == "https", "JSD one-shot URL must use HTTPS");
    ensure!(
        url.username().is_empty() && url.password().is_none(),
        "JSD one-shot URL must not contain userinfo"
    );
    ensure!(
        same_origin(page, &url),
        "JSD one-shot URL must be same-origin"
    );
    Ok(url)
}

use std::time::{Duration, SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result, ensure};
use base64::Engine;
use base64::engine::{DecodePaddingMode, GeneralPurpose, GeneralPurposeConfig};
use oxc::allocator::Allocator;
use oxc::ast::ast::{AssignmentTarget, Expression, ObjectPropertyKind, PropertyKey};
use oxc::ast_visit::{Visit, walk};
use oxc::parser::Parser;
use oxc::span::SourceType;
use oxc::syntax::operator::UnaryOperator;
use scraper::{Html, Selector};
use serde_json::{Map, Number, Value};
use url::Url;

/// Parsed JSD bootstrap data. This is not a Turnstile configuration.
#[derive(Clone, Debug, PartialEq)]
pub struct Bootstrap {
    pub ray: String,
    pub timestamp: i64,
    pub api: bool,
    pub interval_seconds: Option<f64>,
    pub update: Option<String>,
    pub update_token: Option<String>,
    pub script_url: Url,
}

impl Bootstrap {
    /// Reads `__CF$cv$params` and the same-origin JSD loader from `html`.
    ///
    /// Rejects non-HTTPS pages, cross-origin loaders, stale timestamps, and Turnstile markup.
    /// `now` is explicit so freshness checks are deterministic and do not require a clock or IO.
    pub fn parse(html: &str, page_url: &Url, now: SystemTime) -> Result<Self> {
        ensure!(page_url.scheme() == "https", "JSD page URL must use HTTPS");
        ensure!(
            !html.contains("cf-turnstile"),
            "mixed Turnstile/JSD page is not JSD-only"
        );
        let document = Html::parse_document(html);
        let inline = Selector::parse("script:not([src])").expect("static selector");
        let mut params = None;
        let inline_sources = document
            .select(&inline)
            .map(|script| script.text().collect::<String>())
            .collect::<Vec<_>>();
        for source in &inline_sources {
            if let Some(value) = parse_params(source)? {
                ensure!(params.is_none(), "multiple JSD parameter objects");
                params = Some(value);
            }
        }
        let external = Selector::parse("script[src]").expect("static selector");
        let mut loader = None;
        let mut consider_loader = |src: &str| -> Result<()> {
            let url = page_url.join(src).context("resolving the JSD loader URL")?;
            if is_jsd_loader(&url) {
                ensure!(loader.is_none(), "multiple JSD loader scripts");
                loader = Some(url);
            }
            Ok(())
        };
        for script in document.select(&external) {
            consider_loader(
                script
                    .value()
                    .attr("src")
                    .context("selected script has no src")?,
            )?;
        }
        for inline in &inline_sources {
            for source in embedded_script_sources(inline)? {
                if let Some(value) = parse_params(&source)? {
                    ensure!(params.is_none(), "multiple JSD parameter objects");
                    params = Some(value);
                }
                if let Some(src) = embedded_loader(&source) {
                    consider_loader(&src)?;
                }
            }
        }
        let script_url = loader.context("JSD page has no JSD loader")?;
        ensure!(script_url.scheme() == "https", "JSD loader must use HTTPS");
        ensure!(
            same_origin(page_url, &script_url),
            "JSD loader must be same-origin"
        );
        let timestamp = {
            let object = params
                .as_ref()
                .context("JSD page has no __CF$cv$params object")?
                .as_object()
                .context("JSD parameters are not an object")?;
            let encoded = object
                .get("t")
                .and_then(Value::as_str)
                .context("JSD parameter t is not a string")?;
            atob_timestamp(encoded)?
        };
        let now = now
            .duration_since(UNIX_EPOCH)
            .context("JSD freshness clock is before the Unix epoch")?;
        ensure!(
            now <= Duration::from_secs(timestamp.max(0) as u64 + 3600),
            "JSD bootstrap timestamp is more than one hour old"
        );
        let params = params.context("JSD page has no __CF$cv$params object")?;
        let object = params
            .as_object()
            .context("JSD parameters are not an object")?;
        let required = |name: &str| -> Result<&str> {
            object
                .get(name)
                .and_then(Value::as_str)
                .with_context(|| format!("JSD parameter {name} is not a string"))
        };
        Ok(Self {
            ray: required("r")?.to_owned(),
            timestamp,
            api: object.get("api").and_then(Value::as_bool).unwrap_or(false),
            interval_seconds: object.get("i").and_then(Value::as_f64),
            update: optional_string(object, "u")?,
            update_token: optional_string(object, "ut")?,
            script_url,
        })
    }

    /// Applies the current script's freshness bound to this bootstrap.
    pub fn check_freshness(&self, now: SystemTime, freshness_seconds: u32) -> Result<()> {
        let now = now
            .duration_since(UNIX_EPOCH)
            .context("JSD freshness clock is before the Unix epoch")?;
        ensure!(
            now <= Duration::from_secs(self.timestamp.max(0) as u64 + u64::from(freshness_seconds)),
            "JSD bootstrap timestamp is outside the script freshness window"
        );
        Ok(())
    }

    /// Matches the script's periodic-collection gate without enabling a periodic runtime here.
    #[must_use]
    pub fn collects_periodically(&self) -> bool {
        !self.api && self.interval_seconds.is_some_and(|interval| interval > 0.0)
    }
}

fn optional_string(object: &Map<String, Value>, name: &str) -> Result<Option<String>> {
    object
        .get(name)
        .map(|value| {
            value
                .as_str()
                .map(str::to_owned)
                .with_context(|| format!("JSD parameter {name} is not a string"))
        })
        .transpose()
}

fn same_origin(a: &Url, b: &Url) -> bool {
    a.scheme() == b.scheme()
        && a.host_str() == b.host_str()
        && a.port_or_known_default() == b.port_or_known_default()
}

fn is_jsd_loader(url: &Url) -> bool {
    let segments: Vec<_> = url
        .path_segments()
        .map(Iterator::collect)
        .unwrap_or_default();
    let Some(jsd) = segments.iter().position(|&segment| segment == "jsd") else {
        return false;
    };
    if jsd < 1
        || segments[jsd - 1] != "scripts"
        || segments.last() != Some(&"main.js")
        || !matches!(segments.len() - jsd, 2 | 3)
    {
        return false;
    }
    let prefix = &segments[..jsd - 1];
    prefix.starts_with(&["cdn-cgi", "challenge-platform"])
        || (prefix.len() == 4
            && prefix.starts_with(&["cdn-cgi", "challenge-platform", "h"])
            && !prefix[3].is_empty())
}

fn atob_timestamp(encoded: &str) -> Result<i64> {
    let decoded = GeneralPurpose::new(
        &base64::alphabet::STANDARD,
        GeneralPurposeConfig::new().with_decode_padding_mode(DecodePaddingMode::Indifferent),
    )
    .decode(encoded)
    .context("decoding the JSD timestamp")?;
    let text = std::str::from_utf8(&decoded).context("JSD timestamp is not ASCII")?;
    ensure!(
        text.bytes().all(|byte| byte.is_ascii_digit()),
        "JSD timestamp is not an unsigned integer"
    );
    text.parse().context("JSD timestamp does not fit in i64")
}

/// Extracts JavaScript source assigned to an iframe script's `innerHTML`, without executing it.
fn embedded_script_sources(source: &str) -> Result<Vec<String>> {
    struct Scripts(Vec<String>);
    impl<'a> Visit<'a> for Scripts {
        fn visit_assignment_expression(
            &mut self,
            assignment: &oxc::ast::ast::AssignmentExpression<'a>,
        ) {
            let inner_html = match &assignment.left {
                AssignmentTarget::StaticMemberExpression(member) => {
                    member.property.name == "innerHTML"
                }
                AssignmentTarget::ComputedMemberExpression(member) => {
                    matches!(&member.expression, Expression::StringLiteral(name) if name.value == "innerHTML")
                }
                _ => false,
            };
            if assignment.operator == oxc::syntax::operator::AssignmentOperator::Assign
                && inner_html
                && let Expression::StringLiteral(script) = &assignment.right
                && let Some(script) = script.value.as_str()
            {
                self.0.push(script.to_owned());
            }
            walk::walk_assignment_expression(self, assignment);
        }
    }
    let allocator = Allocator::default();
    let parsed = Parser::new(&allocator, source, SourceType::default()).parse();
    if std::env::var_os("CFSOLVE_JSD_DEBUG").is_some() {
        eprintln!(
            "outer diagnostics={} source_len={}",
            parsed.diagnostics.len(),
            source.len()
        );
    }
    ensure!(
        parsed.diagnostics.is_empty(),
        "parsing the JSD iframe bootstrap"
    );
    let mut scripts = Scripts(Vec::new());
    scripts.visit_program(&parsed.program);
    if std::env::var_os("CFSOLVE_JSD_DEBUG").is_some() {
        eprintln!("embedded script count: {}", scripts.0.len());
        for script in &scripts.0 {
            eprintln!("embedded script length: {}", script.len());
        }
    }
    Ok(scripts.0)
}

fn embedded_loader(source: &str) -> Option<String> {
    let allocator = Allocator::default();
    let parsed = Parser::new(&allocator, source, SourceType::default()).parse();
    if !parsed.diagnostics.is_empty() {
        return None;
    }
    struct Loader<'s>(&'s mut Option<String>);
    impl<'a> Visit<'a> for Loader<'_> {
        fn visit_variable_declarator(
            &mut self,
            declaration: &oxc::ast::ast::VariableDeclarator<'a>,
        ) {
            if declaration
                .id
                .get_identifier_name()
                .is_some_and(|name| name == "u")
                && let Some(Expression::StringLiteral(value)) = &declaration.init
            {
                *self.0 = value.value.as_str().map(str::to_owned);
            }
            walk::walk_variable_declarator(self, declaration);
        }
    }
    let mut loader = None;
    Loader(&mut loader).visit_program(&parsed.program);
    loader
}

/// Extracts one JavaScript object literal without executing page script.
fn parse_params(source: &str) -> Result<Option<Value>> {
    if !source.contains("__CF$cv$params") {
        return Ok(None);
    }
    let allocator = Allocator::default();
    let parsed = Parser::new(&allocator, source, SourceType::default()).parse();
    ensure!(
        parsed.diagnostics.is_empty(),
        "parsing the JSD bootstrap script: {:?}",
        parsed
            .diagnostics
            .iter()
            .map(|diagnostic| diagnostic.to_string())
            .collect::<Vec<_>>()
    );
    struct Params<'s> {
        found: &'s mut Option<Value>,
        error: Option<anyhow::Error>,
    }
    impl<'a> Visit<'a> for Params<'_> {
        fn visit_assignment_expression(
            &mut self,
            assignment: &oxc::ast::ast::AssignmentExpression<'a>,
        ) {
            let target = match &assignment.left {
                AssignmentTarget::AssignmentTargetIdentifier(identifier) => {
                    Some(identifier.name.as_str())
                }
                AssignmentTarget::StaticMemberExpression(member) => {
                    Some(member.property.name.as_str())
                }
                AssignmentTarget::ComputedMemberExpression(member) => match &member.expression {
                    Expression::StringLiteral(name) => name.value.as_str(),
                    _ => None,
                },
                _ => None,
            };
            if target == Some("__CF$cv$params") {
                if self.found.is_some() {
                    self.error = Some(anyhow::anyhow!("multiple JSD parameter assignments"));
                } else {
                    match literal(&assignment.right) {
                        Ok(value) => *self.found = Some(value),
                        Err(error) => self.error = Some(error),
                    }
                }
            }
            walk::walk_assignment_expression(self, assignment);
        }
    }
    let mut found = None;
    let mut params = Params {
        found: &mut found,
        error: None,
    };
    params.visit_program(&parsed.program);
    if let Some(error) = params.error {
        return Err(error);
    }
    Ok(found)
}

fn literal(expression: &Expression<'_>) -> Result<Value> {
    Ok(match expression {
        Expression::ObjectExpression(object) => {
            let mut result = Map::new();
            for property in &object.properties {
                let ObjectPropertyKind::ObjectProperty(property) = property else {
                    anyhow::bail!("JSD parameters cannot contain spread properties");
                };
                ensure!(
                    !property.computed && property.kind == oxc::ast::ast::PropertyKind::Init,
                    "JSD parameter properties must be plain literals"
                );
                let name = match &property.key {
                    PropertyKey::StaticIdentifier(identifier) => identifier.name.to_string(),
                    PropertyKey::StringLiteral(string) => string
                        .value
                        .as_str()
                        .context("JSD parameter name has a lone surrogate")?
                        .to_owned(),
                    _ => anyhow::bail!("JSD parameter name is not static"),
                };
                result.insert(name, literal(&property.value)?);
            }
            Value::Object(result)
        }
        Expression::StringLiteral(value) => Value::String(
            value
                .value
                .as_str()
                .context("JSD string parameter has a lone surrogate")?
                .to_owned(),
        ),
        Expression::BooleanLiteral(value) => Value::Bool(value.value),
        Expression::NullLiteral(_) => Value::Null,
        Expression::NumericLiteral(value) => Value::Number(
            Number::from_f64(value.value).context("JSD numeric parameter is not finite")?,
        ),
        Expression::UnaryExpression(unary) if unary.operator == UnaryOperator::UnaryNegation => {
            let Expression::NumericLiteral(value) = &unary.argument else {
                anyhow::bail!("JSD unary parameter is not numeric");
            };
            Value::Number(
                Number::from_f64(-value.value).context("JSD numeric parameter is not finite")?,
            )
        }
        _ => anyhow::bail!("JSD parameters must contain only literal values"),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const PAGE: &str = r#"<script>window.__CF$cv$params = {"r":"ray-id","t":"MTcwMDAwMDAwMA==","api":false,"i":30,"u":"update","ut":"token"};</script>
        <script src="/cdn-cgi/challenge-platform/h/b/scripts/jsd/session-build/main.js?x=1"></script>"#;

    fn url() -> Url {
        "https://example.test/path/page".parse().unwrap()
    }

    fn now() -> SystemTime {
        UNIX_EPOCH + Duration::from_secs(1_700_000_100)
    }

    #[test]
    fn builds_the_ordered_outer_json_and_optional_update_fields() {
        let bootstrap = Bootstrap::parse(PAGE, &url(), now()).unwrap();
        let frame = CleanFrame::new(indexmap::IndexMap::from_iter([(
            "navigator".to_owned(),
            PropertyValue::Object,
        )]));
        let request = outer_json(&bootstrap, &url(), &frame).unwrap();
        assert_eq!(
            request,
            r#"{"t":1700000000,"lhr":"https://example.test/path/page","api":false,"c":true,"payload":{"r":{"o":["navigator"]},"e":null},"u":"update","ut":"token"}"#
        );
        let without_update = Bootstrap {
            update: Some(String::new()),
            update_token: None,
            ..bootstrap
        };
        let request = outer_json(&without_update, &url(), &frame).unwrap();
        assert!(!request.contains("\"u\""));
        assert!(!request.contains("\"ut\""));
    }

    #[test]
    fn validates_oneshot_urls_and_substitutes_analysis_placeholders() {
        let analysis = MainAnalysis {
            alphabet: "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/".into(),
            variant: "b".into(),
            build: "build".into(),
            version: "version".into(),
            oneshot_path:
                "/cdn-cgi/challenge-platform/h/{variant}/jsd/oneshot/{build}/{version}/{ray}".into(),
            collection: CollectionConfig {
                encoder: "encoder".into(),
                collector: "collector".into(),
                roots: vec![String::new(), "n.".into(), "d.".into()],
                enumerates_prototypes: true,
                includes_own_property_names: true,
                removes_iframe: true,
                request_fields: ["t", "lhr", "api", "c", "payload", "u", "ut"]
                    .map(str::to_owned)
                    .to_vec(),
                minimum_interval_seconds: 30,
                freshness_seconds: 3600,
                timeout_ms: 5000,
            },
        };
        let bootstrap = Bootstrap::parse(PAGE, &url(), now()).unwrap();
        let post = oneshot_url(&url(), &bootstrap, &analysis).unwrap();
        assert_eq!(
            post.path(),
            "/cdn-cgi/challenge-platform/h/b/jsd/oneshot/build/version/ray-id"
        );
        let cross_origin = MainAnalysis {
            oneshot_path: "https://other.test/cdn-cgi/challenge-platform/h/{variant}/jsd/oneshot/{build}/{version}/{ray}".into(),
            ..analysis.clone()
        };
        assert!(oneshot_url(&url(), &bootstrap, &cross_origin).is_err());
        let downgrade = MainAnalysis {
            oneshot_path: "http://example.test/cdn-cgi/challenge-platform/h/{variant}/jsd/oneshot/{build}/{version}/{ray}".into(),
            ..analysis.clone()
        };
        assert!(oneshot_url(&url(), &bootstrap, &downgrade).is_err());
        let traversal = MainAnalysis {
            build: "../other".into(),
            ..analysis
        };
        assert!(oneshot_url(&url(), &bootstrap, &traversal).is_err());
    }

    #[test]
    fn deserializes_the_captured_edge_clean_frame() {
        let profile: CleanFrame =
            serde_json::from_str(include_str!("../tests/fixtures/jsd/edge-clean-frame.json"))
                .unwrap();
        let inverse = profile.inverse_properties();
        assert!(inverse.len() > 20);
        assert!(inverse.values().all(|value| value.as_array().is_some()));
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn loopback_https_posts_profile_then_regets_with_the_same_cookie_jar() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt, BufReader};
        use tokio::net::TcpListener;

        use rcgen::{CertificateParams, KeyPair};
        use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
        use tokio_rustls::TlsAcceptor;

        let key = KeyPair::generate().unwrap();
        let cert = CertificateParams::new(vec!["localhost".into()])
            .unwrap()
            .self_signed(&key)
            .unwrap();
        let mut tls = rustls::ServerConfig::builder()
            .with_no_client_auth()
            .with_single_cert(
                vec![CertificateDer::from(cert.der().to_vec())],
                PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.serialize_der())),
            )
            .unwrap();
        // wreq offers HTTP/2 by default. This fixture deliberately speaks bounded HTTP/1.1.
        tls.alpn_protocols = vec![b"http/1.1".to_vec()];
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let source = include_str!("../tests/fixtures/jsd/main.js").to_owned();
        let server = tokio::spawn(async move {
            let acceptor = TlsAcceptor::from(Arc::new(tls));
            let mut received = Vec::new();
            for index in 0..3 {
                let (stream, _) = tokio::time::timeout(Duration::from_secs(10), listener.accept())
                    .await
                    .expect("fixture accept timed out")
                    .unwrap();
                let mut stream =
                    tokio::time::timeout(Duration::from_secs(10), acceptor.accept(stream))
                        .await
                        .expect("fixture TLS accept timed out")
                        .unwrap();
                let mut reader = BufReader::new(&mut stream);
                let mut head = Vec::new();
                while !head.ends_with(b"\r\n\r\n") {
                    let byte = tokio::time::timeout(Duration::from_secs(10), reader.read_u8())
                        .await
                        .expect("fixture header read timed out")
                        .unwrap();
                    head.push(byte);
                    assert!(head.len() <= 64 * 1024, "unbounded fixture header");
                }
                let head = String::from_utf8(head).unwrap();
                let length = head
                    .lines()
                    .filter_map(|line| line.split_once(':'))
                    .find(|(name, _)| name.eq_ignore_ascii_case("content-length"))
                    .map_or(0, |(_, value)| value.trim().parse().unwrap());
                let mut body = vec![0; length];
                reader.read_exact(&mut body).await.unwrap();
                received.push((head, body));
                let response = match index {
                        0 => format!(
                            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                            source.len(), source
                        ),
                        1 => "HTTP/1.1 200 OK\r\nSet-Cookie: cf_clearance=fixture-token; Path=/; Secure; SameSite=None\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".into(),
                        _ => "HTTP/1.1 200 OK\r\nContent-Length: 7\r\nConnection: close\r\n\r\ncleared".into(),
                    };
                stream.write_all(response.as_bytes()).await.unwrap();
            }
            received
        });
        let jar = Arc::new(wreq::cookie::Jar::default());
        let http = wreq::Client::builder()
            .cookie_provider(Arc::clone(&jar))
            .tls_cert_store(
                wreq::tls::trust::CertStore::from_pem_certs([cert.pem().as_bytes()]).unwrap(),
            )
            .build()
            .unwrap();
        let client = Arc::new(BrowserClient::from_http_with_jar(http, jar));
        let timestamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let timestamp = base64::engine::general_purpose::STANDARD.encode(timestamp.to_string());
        let page = Url::parse(&format!("https://localhost:{port}/protected?q=1")).unwrap();
        let html = format!(
            "<script>window.__CF$cv$params={{r:'fixture-ray',t:'{timestamp}',api:false,i:30,u:'update',ut:'token'}};</script><script src='/cdn-cgi/challenge-platform/h/b/scripts/jsd/fixture-build/main.js'></script>"
        );
        let document = PageDocument::new(page.clone(), wreq::StatusCode::FORBIDDEN, html, None);
        let frame = CleanFrame::new(indexmap::IndexMap::from_iter([(
            "navigator".into(),
            PropertyValue::Object,
        )]));
        let clearance = tokio::time::timeout(
            Duration::from_secs(15),
            solve_with_profile(&client, &crate::session::Discard, document, &frame),
        )
        .await
        .expect("JSD loopback timed out")
        .unwrap();
        assert_eq!(clearance.clearance, "fixture-token");
        assert_eq!(clearance.page.html, "cleared");
        let received = tokio::time::timeout(Duration::from_secs(5), server)
            .await
            .expect("fixture server did not stop")
            .unwrap();
        assert!(
            received[0]
                .0
                .starts_with("GET /cdn-cgi/challenge-platform/")
        );
        assert!(
            received[1]
                .0
                .starts_with("POST /cdn-cgi/challenge-platform/h/b/jsd/oneshot/fixture-build/")
        );
        assert!(received[2].0.starts_with("GET /protected?q=1 "));
        assert!(
            received[2]
                .0
                .to_ascii_lowercase()
                .contains("cookie: cf_clearance=fixture-token")
        );
        assert_eq!(
            received[1]
                .0
                .to_ascii_lowercase()
                .matches("content-type:")
                .count(),
            1
        );
        let analysis = MainAnalysis::parse(include_str!("../tests/fixtures/jsd/main.js")).unwrap();
        let decoded = Codec::new(&analysis.alphabet)
            .unwrap()
            .decode(std::str::from_utf8(&received[1].1).unwrap())
            .unwrap();
        let outer: Value = serde_json::from_slice(&decoded).unwrap();
        assert_eq!(
            outer
                .as_object()
                .unwrap()
                .keys()
                .map(String::as_str)
                .collect::<Vec<_>>(),
            ["t", "lhr", "api", "c", "payload", "u", "ut"]
        );
        assert_eq!(outer["lhr"], page.as_str());
        assert_eq!(outer["payload"]["r"]["o"], serde_json::json!(["navigator"]));
        assert_eq!(outer["payload"]["e"], Value::Null);
    }

    #[test]
    fn parses_params_and_resolves_same_origin_loader() {
        let parsed = Bootstrap::parse(PAGE, &url(), now()).unwrap();
        assert_eq!(parsed.ray, "ray-id");
        assert_eq!(parsed.timestamp, 1_700_000_000);
        assert_eq!(parsed.interval_seconds, Some(30.0));
        assert_eq!(parsed.update.as_deref(), Some("update"));
        assert_eq!(parsed.update_token.as_deref(), Some("token"));
        assert_eq!(
            parsed.script_url.path(),
            "/cdn-cgi/challenge-platform/h/b/scripts/jsd/session-build/main.js"
        );
        assert!(parsed.collects_periodically());
    }

    #[test]
    fn parses_bootstrap_inside_the_hidden_iframe_script_string() {
        let inner = "window.__CF$cv$params={r:'ray-id',t:'MTcwMDAwMDAwMA==',api:false,i:30,u:'update',ut:'token'};var u='/cdn-cgi/challenge-platform/scripts/jsd/main.js?ray=ray-id';";
        let page = format!(r#"<script>var d={{}};d.innerHTML={inner:?};</script>"#);
        let parsed = Bootstrap::parse(&page, &url(), now()).unwrap();
        assert_eq!(parsed.ray, "ray-id");
        assert_eq!(parsed.timestamp, 1_700_000_000);
        assert_eq!(
            parsed.script_url.path(),
            "/cdn-cgi/challenge-platform/scripts/jsd/main.js"
        );
    }

    fn parsed_timestamp(page: &str) -> u64 {
        let start = page.find("t:'").unwrap() + 3;
        let end = page[start..].find('\'').unwrap() + start;
        let encoded = &page[start..end];
        let decoded = base64::engine::general_purpose::STANDARD
            .decode(encoded)
            .unwrap();
        String::from_utf8(decoded).unwrap().parse().unwrap()
    }

    #[test]
    fn parses_the_synthetic_iframe_bootstrap_offline() {
        let page = include_str!("../tests/fixtures/jsd/buytea-iframe.html");
        let parsed = Bootstrap::parse(
            page,
            &url(),
            UNIX_EPOCH + Duration::from_secs(parsed_timestamp(page)),
        )
        .unwrap();
        assert_eq!(parsed.ray, "fixture-ray");
        assert_eq!(parsed.timestamp, 1_700_000_000);
        assert_eq!(parsed.update_token.as_deref(), Some("FIXTURE_UPDATE_TOKEN"));
        assert_eq!(
            parsed.script_url.path(),
            "/cdn-cgi/challenge-platform/scripts/jsd/main.js"
        );
    }

    #[test]
    fn accepts_unpadded_timestamp_and_loader_without_build_segment() {
        let page = PAGE.replace("MTcwMDAwMDAwMA==", "MTcwMDAwMDAwMA").replace(
            "/h/b/scripts/jsd/session-build/main.js",
            "/scripts/jsd/main.js",
        );
        assert!(Bootstrap::parse(&page, &url(), now()).is_ok());
    }

    #[test]
    fn rejects_loader_lookalike_paths() {
        let lookalike = PAGE.replace(
            "/cdn-cgi/challenge-platform/h/b/scripts/jsd/session-build/main.js",
            "/assets/cdn-cgi/challenge-platform/h/b/scripts/jsd/session-build/main.js",
        );
        assert!(Bootstrap::parse(&lookalike, &url(), now()).is_err());
    }

    #[test]
    fn parses_single_quoted_unquoted_bootstrap_literals() {
        let page = PAGE.replace(
            "{\"r\":\"ray-id\",\"t\":\"MTcwMDAwMDAwMA==\",\"api\":false,\"i\":30,\"u\":\"update\",\"ut\":\"token\"}",
            "{r:'ray-id',t:'MTcwMDAwMDAwMA==',api:false,i:30,u:'update',ut:'token'}",
        );
        assert!(Bootstrap::parse(&page, &url(), now()).is_ok());
    }

    #[test]
    fn rejects_stale_cross_origin_and_mixed_pages() {
        let stale = UNIX_EPOCH + Duration::from_secs(1_700_003_601);
        assert!(Bootstrap::parse(PAGE, &url(), stale).is_err());
        let cross_origin = PAGE.replace("src=\"/", "src=\"https://other.test/");
        assert!(Bootstrap::parse(&cross_origin, &url(), now()).is_err());
        let downgrade = PAGE.replace("src=\"/", "src=\"http://example.test/");
        assert!(Bootstrap::parse(&downgrade, &url(), now()).is_err());
        assert!(
            Bootstrap::parse(&format!("{PAGE}<div class=cf-turnstile>"), &url(), now()).is_err()
        );
        assert!(Bootstrap::parse(PAGE, &"http://example.test/".parse().unwrap(), now()).is_err());
    }

    #[test]
    fn rejects_malformed_or_duplicate_bootstrap_data() {
        assert!(
            Bootstrap::parse(
                "<script src=/cdn-cgi/challenge-platform/scripts/jsd/main.js></script>",
                &url(),
                now()
            )
            .is_err()
        );
        assert!(
            Bootstrap::parse(
                &PAGE.replace("MTcwMDAwMDAwMA==", "not base64!"),
                &url(),
                now()
            )
            .is_err()
        );
        assert!(Bootstrap::parse(&PAGE.replace("main.js", "other.js"), &url(), now()).is_err());
        assert!(Bootstrap::parse(&PAGE.repeat(2), &url(), now()).is_err());
    }

    #[tokio::test]
    async fn small_oneshot_response_is_bounded_before_it_is_saved() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut request = vec![0; 4096];
            let _ = stream.read(&mut request).await.unwrap();
            let body = vec![b'x'; MAX_JSD_RESPONSE_BODY_BYTES + 1];
            let head = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                body.len()
            );
            stream.write_all(head.as_bytes()).await.unwrap();
            stream.write_all(&body).await.unwrap();
        });
        let client = BrowserClient::from_http(wreq::Client::new());
        let page = Url::parse(&format!("http://{address}/page")).unwrap();
        let response = http::post_jsd(&client, &page, &page, "abc".into())
            .await
            .unwrap();
        let error = read_jsd_response(response).await.unwrap_err();
        assert!(error.to_string().contains("1 MiB"), "{error:#}");
        server.await.unwrap();
    }
}
