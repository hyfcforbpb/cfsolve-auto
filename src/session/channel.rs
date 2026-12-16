//! Sends session POSTs through a shared client and encoder to one challenge URL, and saves
//! responses.

use anyhow::{Context, Result, bail};
use base64::engine::general_purpose::STANDARD;
use serde::Serialize;
use url::Url;

use super::Sink;
use super::timing::{self, Timer};
use crate::challenge::codec;
use crate::challenge::program::{EncodedBody, SessionEncoder};
use crate::challenge::source::InitialRequest;
use crate::error::Refused;
use crate::http::{self, BrowserClient, Iframe};
use crate::js::Payload;
use crate::performance_clock;
use crate::resource_timing::LoadTiming;

/// A response's status and headers, saved before its body is read.
#[derive(Serialize)]
struct ResponseJson<'response> {
    status: u16,
    headers: Vec<HeaderJson<'response>>,
}

#[derive(Serialize)]
struct HeaderJson<'response> {
    name: &'response str,
    value: String,
}

/// A payload and its scheduled send time.
pub(crate) struct Submission {
    pub plaintext: Payload,
    /// When to send it, in epoch milliseconds.
    pub send_at: i64,
}

/// The session POST associated with a response.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Stage {
    /// The first payload assembled from page parameters and iframe state.
    Initial,
    /// The returned program's probe records.
    Probes,
    /// The checkbox program's record.
    Interaction,
    /// The orchestrator's first payload, whose response renders a widget.
    Orchestrator,
    /// The orchestrator's widget-completion report, whose response submits the clearance form.
    Clearance,
}

impl Stage {
    /// Artifact filename prefix, such as `second-` in `second-payload.json`.
    #[must_use]
    pub(crate) fn prefix(self) -> &'static str {
        match self {
            Self::Initial => "",
            Self::Probes => "second-",
            Self::Interaction => "third-",
            Self::Orchestrator => "orchestrator-",
            Self::Clearance => "orchestrator-second-",
        }
    }

    /// Response label used in progress messages and errors.
    #[must_use]
    pub(crate) fn response(self) -> &'static str {
        match self {
            Self::Initial => "First response",
            Self::Probes => "Second response",
            Self::Interaction => "Third response",
            Self::Orchestrator => "Orchestrator's first response",
            Self::Clearance => "Orchestrator's second response",
        }
    }
}

/// Returned program and request metadata for a challenge POST.
pub(crate) struct PostResult {
    /// The returned VM program's bytecode.
    pub program: Vec<u8>,
    /// When the response had been read and unmasked, in epoch milliseconds.
    pub received_ms: i64,
    pub fetch: LoadTiming,
}

/// Document origin used in POST headers.
pub(super) enum Origin<'document> {
    Iframe(&'document Iframe),
    /// A challenge page, whose orchestrator posts on the page's own origin.
    Page(&'document Url),
}

pub(super) struct Channel<'session> {
    pub(super) client: &'session std::sync::Arc<BrowserClient>,
    pub(super) sink: &'session dyn Sink,
    pub(super) origin: Origin<'session>,
    pub(super) request: &'session InitialRequest,
    pub(super) encoder: &'session SessionEncoder,
}

impl Channel<'_> {
    /// Saves the payload, waits until its scheduled time, and sends it.
    pub(super) async fn submit(&self, submission: &Submission, stage: Stage) -> Result<PostResult> {
        let name = format!("{}payload.json", stage.prefix());
        self.sink.json(&name, &submission.plaintext)?;
        let body = self.encoder.encode(&submission.plaintext);
        timing::sleep_until(submission.send_at).await;
        self.post(body, stage).await
    }

    /// Selects the byte representation for the given origin and profile.
    fn select_bytes(client: &BrowserClient, origin: &Origin<'_>, body: &EncodedBody) -> Vec<u8> {
        let orchestrator = matches!(origin, Origin::Page(_));
        let binary = http::challenge_body_uses_binary(client, orchestrator);
        body.bytes(binary).to_vec()
    }

    /// Posts encoded `body` and decodes the returned program. Saves each part of the response
    /// before checking it, so failures leave diagnostics.
    pub(super) async fn post(&self, body: EncodedBody, stage: Stage) -> Result<PostResult> {
        use base64::Engine as _;

        let (client, sink, request) = (self.client, self.sink, self.request);
        let (url, cf_chl) = (&request.url, &request.cf_chl);
        let name = format!("{}response", stage.prefix());
        let timer = Timer::start();
        let bytes = Self::select_bytes(client, &self.origin, &body);
        let response = match self.origin {
            Origin::Iframe(iframe) => {
                http::post_challenge(client, iframe, url, cf_chl, bytes).await?
            }
            Origin::Page(page) => http::post_orchestrator(client, page, url, cf_chl, bytes).await?,
        };
        let waiting_ms = timer.elapsed_ms();
        let status = response.status();
        let headers = http::text_headers(response.headers());
        let saved = ResponseJson {
            status: status.as_u16(),
            headers: headers
                .map(|(name, value)| HeaderJson { name, value })
                .collect(),
        };
        sink.json(&format!("{name}.json"), &saved)?;
        let (body, network) = http::read_encoded(response)
            .await
            .context("reading challenge POST response")?;
        sink.json(&format!("{name}-network.json"), &network)?;
        let fetch = timer.phased(url.as_str(), waiting_ms, network.encoded_bytes);
        sink.save(&format!("{name}.bin"), &body)?;
        sink.progress(&format!(
            "POST returned HTTP {status}; saved {} bytes",
            body.len()
        ));
        if !status.is_success() {
            bail!(Refused::new(
                stage,
                format!("POST returned HTTP {status}; response saved")
            ));
        }
        let text = codec::decode_response(&body, request.ray()?)?;
        sink.save(&format!("{name}.decoded.txt"), &text)?;
        let received_ms = performance_clock::epoch_ms();
        let program = STANDARD.decode(text).with_context(|| {
            format!(
                "decoding the VM program in the {}",
                stage.response().to_lowercase()
            )
        })?;
        Ok(PostResult {
            program,
            received_ms,
            fetch,
        })
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use wreq::Client;
    use wreq::header::HeaderMap;

    use super::*;
    use crate::challenge::program::EncodedBody;
    use crate::engine::Engine;
    use crate::http::{BrowserClient, Requests};

    /// Creates a `BrowserClient` whose Profile uses `application/octet-stream` for both
    /// `ChallengePost` and `OrchestratorPost`.
    fn binary_client() -> Arc<BrowserClient> {
        let mut profile: serde_json::Value =
            serde_json::from_str(include_str!("../../profiles/safari-26-ios.json")).unwrap();
        let requests = profile
            .pointer_mut("/transport/requests/headers")
            .unwrap()
            .as_object_mut()
            .unwrap();
        for kind in ["challenge_post", "orchestrator_post"] {
            let entries = requests.get_mut(kind).unwrap().as_array_mut().unwrap();
            for entry in entries.iter_mut() {
                if entry.as_str().unwrap().starts_with("content-type:") {
                    *entry = serde_json::Value::String(
                        "content-type: application/octet-stream".to_owned(),
                    );
                }
            }
        }
        let requests: Requests = serde_json::from_value(profile["transport"]["requests"].clone())
            .expect("binary profile requests are valid");
        Arc::new(BrowserClient {
            http: Client::new(),
            jar: Arc::default(),
            own: HeaderMap::new(),
            requests,
            engine: Engine::WebKit,
        })
    }

    fn text_client() -> Arc<BrowserClient> {
        Arc::new(BrowserClient::from_http(Client::new()))
    }

    fn test_body() -> EncodedBody {
        EncodedBody::from_parts(
            "base64text".to_owned(),
            vec![0x00, 0xFF, 0x80, 0x01],
        )
    }

    #[test]
    fn channel_select_bytes_uses_raw_for_binary_iframe_origin() {
        let client = binary_client();
        let body = test_body();
        let iframe = Iframe {
            url: Url::parse("https://example.com/iframe").unwrap(),
            html: String::new(),
            navigation: crate::http::ResponseMetrics::default(),
        };
        let origin = Origin::Iframe(&iframe);
        let bytes = Channel::select_bytes(&client, &origin, &body);
        assert_eq!(bytes, body.bytes(true));
        assert_ne!(bytes, body.bytes(false));
    }

    #[test]
    fn channel_select_bytes_uses_raw_for_binary_orchestrator_origin() {
        let client = binary_client();
        let body = test_body();
        let page = Url::parse("https://example.com/page").unwrap();
        let origin = Origin::Page(&page);
        let bytes = Channel::select_bytes(&client, &origin, &body);
        assert_eq!(bytes, body.bytes(true));
        assert_ne!(bytes, body.bytes(false));
    }

    #[test]
    fn channel_select_bytes_uses_text_for_text_iframe_origin() {
        let client = text_client();
        let body = test_body();
        let iframe = Iframe {
            url: Url::parse("https://example.com/iframe").unwrap(),
            html: String::new(),
            navigation: crate::http::ResponseMetrics::default(),
        };
        let origin = Origin::Iframe(&iframe);
        let bytes = Channel::select_bytes(&client, &origin, &body);
        assert_eq!(bytes, body.bytes(false));
        assert_ne!(bytes, body.bytes(true));
    }

    #[test]
    fn channel_select_bytes_uses_text_for_text_orchestrator_origin() {
        let client = text_client();
        let body = test_body();
        let page = Url::parse("https://example.com/page").unwrap();
        let origin = Origin::Page(&page);
        let bytes = Channel::select_bytes(&client, &origin, &body);
        assert_eq!(bytes, body.bytes(false));
        assert_ne!(bytes, body.bytes(true));
    }
}
