//! Browser HTTP transport, ordered request headers, and stream weights.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result, ensure};
#[cfg(feature = "internals")]
use bytes::Bytes;
use serde::Deserialize;
use url::Url;
#[cfg(feature = "internals")]
use wreq::StatusCode;
use wreq::cookie::{Cookie, Jar};
use wreq::header::HeaderMap;
use wreq::http2::{StreamDependency, StreamId};
use wreq::redirect::Policy;
use wreq::tls::trust::CertStore;
use wreq::ws::{WebSocket, WebSocketRequestBuilder};
use wreq::{Client, Method, Proxy, RequestBuilder, Response};
use wreq_util::{Emulation, Platform, Profile};

/// A named browser transport. Capture-derived Chromium versions are explicit: wreq-util's
/// presets are only an implementation base, never a substitute for the captured identity.
#[derive(Clone, Copy, Debug)]
pub enum TransportProfile {
    Preset(Profile),
    CaptureChromium { name: &'static str, major: u16 },
}

impl<'de> Deserialize<'de> for TransportProfile {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let name = String::deserialize(deserializer)?;
        if name == "edge_158" {
            return Ok(Self::CaptureChromium {
                name: "edge",
                major: 158,
            });
        }
        if name == "chrome_capture_160" {
            return Ok(Self::CaptureChromium {
                name: "chrome",
                major: 160,
            });
        }
        serde_json::from_value::<Profile>(serde_json::Value::String(name.clone()))
            .map(Self::Preset)
            .map_err(|_| {
                serde::de::Error::custom(format!(
                    "unknown transport profile {name:?}; no exact capture transport is available"
                ))
            })
    }
}

/// The HTTP/2 connection preface observed in a capture. Optional fields retain the preset's
/// behavior only for older profiles; capture-derived Chromium transports require every field below.
#[derive(Clone, Debug, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Http2 {
    pub header_table_size: Option<u32>,
    pub enable_push: Option<bool>,
    pub initial_window_size: Option<u32>,
    pub max_header_list_size: Option<u32>,
    pub initial_connection_window_size: Option<u32>,
    pub settings_order: Option<Vec<u16>>,
}

use super::decode;
use super::header_order::{HeaderOrder, RequestKind, Slot};
use crate::engine::Engine;

/// HTTP client configured from the browser fingerprint. Shared by all session requests to
/// preserve cookies and transport settings.
pub struct BrowserClient {
    #[cfg_attr(test, allow(dead_code))]
    pub(crate) http: Client,
    /// The cookies the browser holds, `cf_clearance` among them once a challenge page clears.
    pub(crate) jar: Arc<Jar>,
    /// User agent and client hints from the profile, overridden by `transport.headers`.
    pub(super) own: HeaderMap,
    pub(super) requests: Requests,
    pub(super) engine: Engine,
}

/// Browser request settings beyond the transport profile, which vary by browser version.
#[derive(Clone, Debug, Deserialize)]
pub struct Requests {
    /// HTTP/2 stream weights, from 1 to 256, indexed by RFC 9218 urgency. Missing `priority`
    /// implies urgency 3. Unspecified urgencies, or an absent map, use the transport profile's
    /// weight.
    #[serde(default)]
    pub weights: BTreeMap<u8, u16>,
    /// The headers each kind of request carries, in the browser's order.
    pub headers: HeaderOrder,
}

impl Requests {
    /// Reads request settings from tracked profile text.
    #[cfg(test)]
    pub(crate) fn from_profile(profile: &str) -> Self {
        let profile: serde_json::Value =
            serde_json::from_str(profile).expect("a tracked profile is JSON");
        let requests = profile
            .pointer("/transport/requests")
            .expect("a tracked profile describes its requests");
        Self::deserialize(requests).expect("a tracked profile's requests are valid")
    }
}

impl BrowserClient {
    /// Creates a client from a wreq-util transport profile. `headers` replace the profile's
    /// user agent and client hints, `hello` adds ClientHello fields for newer browsers, and
    /// `proxy` is an `http://`, `https://`, `socks5://`, or `socks5h://` URL. `trusted_root` is
    /// PEM certificate text to trust instead of the built-in roots.
    #[expect(clippy::too_many_arguments)]
    pub fn try_new(
        profile: TransportProfile,
        platform: Platform,
        http2: &Http2,
        headers: HeaderMap,
        hello: &ClientHello,
        requests: Requests,
        engine: Engine,
        proxy: Option<&str>,
        trusted_root: Option<&[u8]>,
    ) -> Result<Self> {
        let emulation = emulation(profile, platform, hello, http2)?;
        for weight in requests.weights.values() {
            ensure!(
                (1..=256).contains(weight),
                "HTTP/2 weight {weight} is not from 1 to 256"
            );
        }
        let mut own = emulation.headers.clone();
        for (name, value) in &headers {
            own.insert(name, value.clone());
        }
        requests.headers.check_own(&own)?;
        let jar = Arc::new(Jar::default());
        let mut builder = Client::builder()
            .emulation(emulation)
            .default_headers(headers)
            .cookie_provider(Arc::clone(&jar))
            .redirect(Policy::limited(5))
            .timeout(Duration::from_secs(30));
        if let Some(proxy) = proxy {
            builder = builder.proxy(Proxy::all(proxy)?);
        } else {
            builder = builder.no_proxy();
        }
        if let Some(pem) = trusted_root {
            let store = CertStore::from_pem_certs([pem]).context("reading the trusted root")?;
            builder = builder.tls_cert_store(store);
        }
        Ok(Self {
            http: builder.build()?,
            jar,
            own,
            requests,
            engine,
        })
    }

    #[must_use]
    pub fn engine(&self) -> Engine {
        self.engine
    }

    /// The actual User-Agent configured by the native transport profile.
    #[must_use]
    pub fn user_agent(&self) -> Option<&str> {
        self.own
            .get(wreq::header::USER_AGENT)
            .and_then(|value| value.to_str().ok())
    }

    /// The cookies the browser would send to `url`.
    #[must_use]
    pub fn cookies(&self, url: &Url) -> Vec<Cookie<'static>> {
        self.jar.matches(url.as_str()).collect()
    }

    /// Stores the cookie a `Set-Cookie` header from `url` sets.
    pub fn add_cookie(&self, set_cookie: &str, url: &Url) {
        self.jar.add(set_cookie, url.as_str());
    }

    /// Creates a test browser with an explicitly shared cookie jar and the tracked request profile.
    #[cfg(test)]
    pub(crate) fn from_http_with_jar(http: Client, jar: Arc<Jar>) -> Self {
        Self {
            http,
            jar,
            own: HeaderMap::new(),
            requests: Requests::from_profile(include_str!("../../profiles/safari-26-ios.json")),
            engine: Engine::WebKit,
        }
    }

    /// Creates a test browser using HTTP and the tracked iOS Safari 26 request profile.
    #[cfg(test)]
    pub(crate) fn from_http(http: Client) -> Self {
        Self {
            http,
            jar: Arc::default(),
            own: HeaderMap::new(),
            requests: Requests::from_profile(include_str!("../../profiles/safari-26-ios.json")),
            engine: Engine::WebKit,
        }
    }

    /// Creates a test browser with explicit request settings and engine, for tests that need
    /// a custom Profile (e.g., binary Content-Type).
    #[cfg(test)]
    pub(crate) fn from_http_and_requests(http: Client, requests: Requests, engine: Engine) -> Self {
        Self {
            http,
            jar: Arc::default(),
            own: HeaderMap::new(),
            requests,
            engine,
        }
    }

    /// Checks whether the profile defines a header order for `kind`. Required request kinds
    /// must have one.
    #[must_use]
    pub(super) fn orders(&self, kind: RequestKind) -> bool {
        self.requests.headers.get(kind).is_some()
            || matches!(kind, RequestKind::JsdScript | RequestKind::JsdPost)
    }

    /// Reads a small response with independent encoded and decoded bounds. This associated
    /// function lets protocol modules outside `http` reuse the same protected decoder without
    /// widening the public HTTP exports.
    pub(crate) async fn read_response_bounded(
        response: Response,
        max_bytes: usize,
    ) -> Result<Vec<u8>> {
        let (body, _) = decode::read_encoded_bounded(response, max_bytes).await?;
        Ok(body)
    }

    /// Sends a request with the profile's header order and stream weight for `kind`, replacing
    /// client defaults. `supplied` provides header values; `None` omits a header.
    ///
    /// # Panics
    ///
    /// Panics if the profile has no header order for `kind` or its JSD fallback. Only optional
    /// kinds may be absent. JSD uses orchestrator orders when an older profile omits its own.
    pub(super) async fn send(
        &self,
        request: RequestBuilder,
        kind: RequestKind,
        supplied: &[(&str, Option<&str>)],
    ) -> Result<Response, wreq::Error> {
        let (http, request) = self.ordered(request, kind, supplied).build_split();
        let mut request = request?;
        if kind == RequestKind::Form && request.method() == Method::GET {
            for name in [
                "content-encoding",
                "content-length",
                "content-type",
                "transfer-encoding",
            ] {
                request.headers_mut().remove(name);
            }
        }
        let urgency = request
            .headers()
            .get("priority")
            .and_then(|priority| priority.to_str().ok())
            .map_or(3, urgency);
        if let Some(&weight) = self.requests.weights.get(&urgency) {
            // The wire weight is one less than the configured weight. The stream exclusively
            // depends on the connection while no other stream is open.
            let dependency = StreamDependency::new(StreamId::zero(), (weight - 1) as u8, true);
            request.extensions_mut().insert(dependency);
        }
        http.execute(request).await
    }

    /// Opens a WebSocket to `url` using the profile's handshake headers. The client appends the
    /// handshake key.
    ///
    /// # Panics
    ///
    /// Panics if the profile has no `websocket` header order.
    pub(super) async fn websocket(
        &self,
        url: &Url,
        supplied: &[(&str, Option<&str>)],
    ) -> Result<WebSocket, wreq::Error> {
        let request = self.ordered(
            self.http.get(url.as_str()),
            RequestKind::WebSocket,
            supplied,
        );
        WebSocketRequestBuilder::new(request)
            .send()
            .await?
            .into_websocket()
            .await
    }

    /// Replaces default headers with the profile's order for `kind`. Takes values from `supplied`,
    /// omitting headers whose value is `None`.
    fn ordered(
        &self,
        request: RequestBuilder,
        kind: RequestKind,
        supplied: &[(&str, Option<&str>)],
    ) -> RequestBuilder {
        debug_assert!(
            supplied.len() == kind.supplied().len()
                && supplied
                    .iter()
                    .all(|(name, _)| kind.supplied().contains(name)),
            "a `{kind}` request supplies {:?}, not {supplied:?}",
            kind.supplied()
        );
        let order = self.requests.headers.get(kind);
        let mut request = request.default_headers(false);
        if order.is_none() {
            let names: &[&str] = match kind {
                RequestKind::JsdScript => &[
                    "sec-ch-ua",
                    "sec-ch-ua-mobile",
                    "sec-ch-ua-platform",
                    "user-agent",
                    "accept",
                    "referer",
                    "accept-language",
                    "accept-encoding",
                ],
                RequestKind::JsdPost => &[
                    "sec-ch-ua",
                    "sec-ch-ua-mobile",
                    "sec-ch-ua-platform",
                    "user-agent",
                    "content-type",
                    "origin",
                    "referer",
                    "accept",
                    "accept-language",
                    "content-length",
                    "accept-encoding",
                ],
                _ => &[],
            };
            for name in names {
                if let Some((_, Some(value))) = supplied
                    .iter()
                    .find(|(given, _)| given.eq_ignore_ascii_case(name))
                {
                    request = request.header(*name, *value);
                } else if let Some(value) = self.own.get(*name) {
                    request = request.header(*name, value);
                }
            }
            return request;
        }
        let order = order.unwrap_or_else(|| panic!("the profile orders no `{kind}` requests"));
        for slot in order {
            request = match slot {
                Slot::Fixed(name, value) => {
                    // Live13's orchestrator sends Uint8Array, not the legacy text profile.
                    if kind == RequestKind::OrchestratorRawPost && name == "content-type" {
                        request.header(name, "application/octet-stream")
                    } else {
                        request.header(name, value)
                    }
                }
                // Request-supplied values override browser defaults, including an explicit
                // omission.
                Slot::Named(name) => match supplied.iter().find(|(given, _)| name == given) {
                    Some((_, Some(value))) => request.header(name, *value),
                    Some((_, None)) => request,
                    None => match self.own.get(name) {
                        Some(value) => request.header(name, value),
                        None => request,
                    },
                },
            };
        }
        request
    }

    /// Forwards a capture-proxy request without following redirects or decoding the response.
    /// Keeps the response's wire bytes. Uses an empty cookie jar so earlier sessions cannot add
    /// cookies.
    ///
    /// Sends only the browser's headers. Client defaults include high-entropy client hints that
    /// Cloudflare incorporates into challenge options and tokens.
    #[cfg(feature = "internals")]
    pub(crate) async fn proxy_fetch(
        &self,
        method: Method,
        url: &str,
        headers: HeaderMap,
        body: Bytes,
    ) -> Result<Proxied> {
        let response = decode::preserve_encoding(self.http.request(method, url))
            .default_headers(false)
            .redirect(Policy::none())
            .cookie_provider(Jar::default())
            .headers(headers)
            .body(body)
            .send()
            .await?;
        let status = response.status();
        let headers = response.headers().clone();
        let body = decode::read_wire_bounded(response, decode::MAX_BODY_BYTES)
            .await
            .context("reading the capture upstream response")?;
        Ok(Proxied {
            status,
            headers,
            body: Bytes::from(body),
        })
    }
}

/// A response fetched for the capture proxy, with its wire bytes intact.
#[cfg(feature = "internals")]
pub(crate) struct Proxied {
    pub status: StatusCode,
    pub headers: HeaderMap,
    pub body: Bytes,
}

/// Builds a named transport, applying only capture-derived overrides. Edge 158 uses the
/// Chromium TLS base solely as an implementation base and requires all measured fields.
fn emulation(
    profile: TransportProfile,
    platform: Platform,
    hello: &ClientHello,
    http2: &Http2,
) -> Result<wreq::Emulation> {
    use wreq::IntoEmulation;

    let preset = match profile {
        TransportProfile::Preset(profile) => profile,
        TransportProfile::CaptureChromium { .. } => Profile::Chrome149,
    };
    let mut emulation = Emulation::builder()
        .profile(preset)
        .platform(platform)
        .build()
        .into_emulation();
    if let TransportProfile::CaptureChromium { name, major } = profile {
        ensure!(
            platform == Platform::Windows,
            "capture-derived Chromium transport requires the captured windows platform"
        );
        ensure!(
            !hello.advertised_sigalgs_prefix.is_empty() && hello.grease_sigalgs,
            "capture-derived Chromium transport requires captured signature algorithms"
        );
        ensure!(
            http2.header_table_size.is_some()
                && http2.enable_push.is_some()
                && http2.initial_window_size.is_some()
                && http2.max_header_list_size.is_some()
                && http2.initial_connection_window_size.is_some()
                && http2.settings_order.is_some(),
            "capture-derived Chromium transport requires the complete captured HTTP/2 preface"
        );
        let _ = (name, major);
    }
    if let Some(tls) = &mut emulation.tls_options {
        if !hello.advertised_sigalgs_prefix.is_empty() {
            tls.advertised_sigalgs_prefix = Some(hello.advertised_sigalgs_prefix.clone().into());
        }
        tls.grease_sigalgs = hello.grease_sigalgs;
        if let Some(ids) = &hello.requested_trust_anchors {
            let ids = decode_hex(ids).context("trust anchor IDs must be hex")?;
            tls.requested_trust_anchors = Some(ids.into());
        }
    }
    if matches!(profile, TransportProfile::CaptureChromium { .. }) {
        ensure!(
            emulation.tls_options.is_some() && emulation.http2_options.is_some(),
            "capture-derived Chromium transport cannot construct its captured TLS and HTTP/2 transport"
        );
    }
    if let Some(options) = &mut emulation.http2_options {
        if let Some(size) = http2.header_table_size {
            options.header_table_size = Some(size);
        }
        if let Some(enable) = http2.enable_push {
            options.enable_push = Some(enable);
        }
        if let Some(size) = http2.initial_window_size {
            options.initial_window_size = size;
            options.adaptive_window = false;
        }
        if let Some(size) = http2.max_header_list_size {
            options.max_header_list_size = Some(size);
        }
        if let Some(size) = http2.initial_connection_window_size {
            options.initial_conn_window_size = size;
            options.adaptive_window = false;
        }
        if let Some(order) = &http2.settings_order {
            use wreq::http2::{SettingId, SettingsOrder};
            let ids = order
                .iter()
                .map(|id| match id {
                    1 => Ok(SettingId::HeaderTableSize),
                    2 => Ok(SettingId::EnablePush),
                    4 => Ok(SettingId::InitialWindowSize),
                    6 => Ok(SettingId::MaxHeaderListSize),
                    _ => Err(anyhow::anyhow!("unsupported captured HTTP/2 setting {id}")),
                })
                .collect::<Result<Vec<_>>>()?;
            options.settings_order = Some(SettingsOrder::builder().extend(ids).build());
        }
    }
    Ok(emulation)
}

/// Reads RFC 9218 urgency from `priority`, defaulting to 3.
fn urgency(priority: &str) -> u8 {
    priority
        .split(',')
        .find_map(|item| item.trim().strip_prefix("u=")?.parse().ok())
        .unwrap_or(3)
}

/// Additional ClientHello fields from the fingerprint's browser, beyond the installed wreq-util
/// profiles.
#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub struct ClientHello {
    /// Signature algorithm code points prepended to the profile's list, such as Chrome's ML-DSA
    /// values. They are advertised but never accepted.
    pub advertised_sigalgs_prefix: Vec<u16>,
    /// Whether `signature_algorithms` starts with a GREASE value.
    pub grease_sigalgs: bool,
    /// Hex-encoded, length-prefixed list of IDs for the `trust_anchors` extension.
    pub requested_trust_anchors: Option<String>,
}

/// Bytes written as pairs of hexadecimal digits.
fn decode_hex(text: &str) -> Result<Vec<u8>> {
    ensure!(
        text.len().is_multiple_of(2) && text.bytes().all(|byte| byte.is_ascii_hexdigit()),
        "{text:?} is not pairs of hex digits"
    );
    let byte = |start: usize| u8::from_str_radix(&text[start..start + 2], 16).expect("hex digits");
    Ok((0..text.len()).step_by(2).map(byte).collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn missing_jsd_orders_fall_back_without_panicking() {
        let client = BrowserClient::from_http(Client::new());
        assert!(client.orders(RequestKind::JsdScript));
        assert!(client.orders(RequestKind::JsdPost));
        let request = client.ordered(
            client.http.get("https://example.test/main.js"),
            RequestKind::JsdScript,
            &[("referer", Some("https://example.test/"))],
        );
        assert!(request.build().is_ok());
        let request = client.ordered(
            client.http.post("https://example.test/oneshot"),
            RequestKind::JsdPost,
            &[
                ("content-type", Some("text/plain;charset=UTF-8")),
                ("content-length", Some("3")),
                ("origin", Some("https://example.test")),
                ("referer", Some("https://example.test/")),
            ],
        );
        assert!(request.build().is_ok());
    }

    #[test]
    fn urgency_reads_the_priority_dictionary_and_defaults_to_three() {
        assert_eq!(urgency("u=0, i"), 0);
        assert_eq!(urgency("i, u=4"), 4);
        assert_eq!(urgency("u=1"), 1);
        assert_eq!(urgency("i"), 3);
        assert_eq!(urgency(""), 3);
    }

    #[test]
    fn edge_158_is_an_explicit_capture_transport_not_a_chrome_fallback() {
        let profile: TransportProfile = serde_json::from_str("\"edge_158\"").unwrap();
        assert!(matches!(
            profile,
            TransportProfile::CaptureChromium {
                name: "edge",
                major: 158
            }
        ));
        let error = serde_json::from_str::<TransportProfile>("\"edge_149\"")
            .unwrap_err()
            .to_string();
        assert!(error.contains("no exact capture transport"), "{error}");
        let chrome: TransportProfile = serde_json::from_str("\"chrome_capture_160\"").unwrap();
        assert!(matches!(
            chrome,
            TransportProfile::CaptureChromium {
                name: "chrome",
                major: 160
            }
        ));
        assert!(serde_json::from_str::<TransportProfile>("\"chrome_capture_159\"").is_err());
    }

    #[test]
    fn captured_tls_and_h2_overrides_apply_to_edge_158() {
        let hello: ClientHello = serde_json::from_value(serde_json::json!({
            "advertised_sigalgs_prefix": [0x0904, 0x0905, 0x0906],
            "grease_sigalgs": true,
            "requested_trust_anchors": "01020300"
        }))
        .unwrap();
        let h2: Http2 = serde_json::from_value(serde_json::json!({
            "header_table_size": 65536,
            "enable_push": false,
            "initial_window_size": 6291456,
            "max_header_list_size": 262144,
            "initial_connection_window_size": 15728640,
            "settings_order": [1, 2, 4, 6]
        }))
        .unwrap();
        let emulation = emulation(
            TransportProfile::CaptureChromium {
                name: "edge",
                major: 158,
            },
            Platform::Windows,
            &hello,
            &h2,
        )
        .unwrap();
        let tls = emulation.tls_options.unwrap();
        assert_eq!(
            tls.advertised_sigalgs_prefix.as_deref(),
            Some(&[0x0904, 0x0905, 0x0906][..])
        );
        assert!(tls.grease_sigalgs);
        assert_eq!(
            tls.requested_trust_anchors.as_deref(),
            Some(&[1, 2, 3, 0][..])
        );
        let h2 = emulation.http2_options.unwrap();
        assert_eq!(h2.header_table_size, Some(65536));
        assert_eq!(h2.enable_push, Some(false));
        assert_eq!(h2.initial_window_size, 6291456);
        assert_eq!(h2.max_header_list_size, Some(262144));
        assert_eq!(h2.initial_conn_window_size, 15728640);
    }
}
