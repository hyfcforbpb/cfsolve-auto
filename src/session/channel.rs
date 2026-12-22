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
pub(crate) enum Origin<'document> {
    Iframe(&'document Iframe),
    /// A challenge page, whose orchestrator posts on the page's own origin.
    Page(&'document Url),
}

pub(crate) struct Channel<'session> {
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

    /// Only the orchestrator stage sends raw page bytes. Other page stages use Base64 text;
    /// iframe POSTs retain their profile selection.
    pub(crate) fn select_bytes(
        client: &BrowserClient,
        origin: &Origin<'_>,
        stage: Stage,
        body: &EncodedBody,
    ) -> Vec<u8> {
        let binary = match origin {
            Origin::Page(_) => stage == Stage::Orchestrator,
            Origin::Iframe(_) => http::challenge_body_uses_binary(client, false),
        };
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
        let bytes = Self::select_bytes(client, &self.origin, stage, &body);
        let response = match self.origin {
            Origin::Iframe(iframe) => {
                http::post_challenge(client, iframe, url, cf_chl, bytes).await?
            }
            Origin::Page(page) if stage == Stage::Orchestrator => {
                http::post_orchestrator_raw(client, page, url, cf_chl, bytes).await?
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
    use std::io::{BufRead, BufReader, Read, Write};
    use std::net::{SocketAddr, TcpListener, TcpStream};
    use std::sync::Arc;
    use std::thread::{self, JoinHandle};
    use std::time::Duration;

    use num_bigint::BigUint;
    use wreq::Client;

    use super::*;
    use crate::challenge::codec::{Codec, KEY_LENGTH, SEED_LENGTH};
    use crate::challenge::program::EncodedBody;
    use crate::engine::Engine;
    use crate::http::{BrowserClient, Requests, ResponseMetrics};
    use crate::js::Options;
    use crate::session::Discard;

    const ALPHABET: &str = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

    struct Received {
        head: String,
        body: Vec<u8>,
    }

    fn read_request(stream: &mut TcpStream) -> Received {
        let mut reader = BufReader::new(stream);
        let mut head = String::new();
        while !head.ends_with("\r\n\r\n") {
            let read = reader.read_line(&mut head).unwrap();
            assert_ne!(read, 0, "the client closed the connection mid-request");
        }
        head.truncate(head.len() - 2);
        let length: usize = head
            .lines()
            .filter_map(|line| line.split_once(':'))
            .find(|(name, _)| name.eq_ignore_ascii_case("content-length"))
            .map_or(0, |(_, value)| value.trim().parse().unwrap());
        let mut body = vec![0; length];
        reader.read_exact(&mut body).unwrap();
        Received { head, body }
    }

    fn serve_rejection() -> (SocketAddr, JoinHandle<Received>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let server = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            stream
                .set_read_timeout(Some(Duration::from_secs(5)))
                .unwrap();
            let received = read_request(&mut stream);
            stream
                .write_all(
                    b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                )
                .unwrap();
            received
        });
        (address, server)
    }

    fn encoder() -> SessionEncoder {
        let modulus = BigUint::from(1u8) << (SEED_LENGTH * 8 - 1);
        let codec = Codec::try_new(ALPHABET, modulus, [7; KEY_LENGTH], 2).unwrap();
        SessionEncoder::new_for_test(codec, [0x42; SEED_LENGTH])
    }

    fn request(address: SocketAddr) -> InitialRequest {
        InitialRequest {
            url: Url::parse(&format!(
                "http://{address}/cdn-cgi/challenge-platform/h/g/fo/build/ray/token"
            ))
            .unwrap(),
            cf_chl: "token".to_owned(),
            options: Options::new(),
        }
    }

    async fn post_stage(
        client: Arc<BrowserClient>,
        origin: Origin<'_>,
        address: SocketAddr,
        stage: Stage,
        server: JoinHandle<Received>,
    ) -> Received {
        let sink = Discard;
        let request = request(address);
        let encoder = encoder();
        let channel = Channel {
            client: &client,
            sink: &sink,
            origin,
            request: &request,
            encoder: &encoder,
        };
        let result = channel.post(test_body(), stage).await;
        let received = server.join().unwrap();
        assert!(result.is_err(), "HTTP 400 stops response decoding");
        received
    }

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
        Arc::new(BrowserClient::from_http_and_requests(
            Client::new(),
            requests,
            Engine::WebKit,
        ))
    }

    fn text_client() -> Arc<BrowserClient> {
        Arc::new(BrowserClient::from_http(Client::new()))
    }

    fn test_body() -> EncodedBody {
        EncodedBody::from_parts("base64text".to_owned(), vec![0x00, 0xFF, 0x80, 0x01])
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
        let bytes = Channel::select_bytes(&client, &origin, Stage::Initial, &body);
        assert_eq!(bytes, body.bytes(true));
        assert_ne!(bytes, body.bytes(false));
    }

    #[test]
    fn channel_select_bytes_uses_raw_for_binary_orchestrator_origin() {
        let client = binary_client();
        let body = test_body();
        let page = Url::parse("https://example.com/page").unwrap();
        let origin = Origin::Page(&page);
        let bytes = Channel::select_bytes(&client, &origin, Stage::Orchestrator, &body);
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
        let bytes = Channel::select_bytes(&client, &origin, Stage::Initial, &body);
        assert_eq!(bytes, body.bytes(false));
        assert_ne!(bytes, body.bytes(true));
    }

    #[test]
    fn channel_select_bytes_uses_raw_for_text_profile_orchestrator_origin() {
        let client = text_client();
        let body = test_body();
        let page = Url::parse("https://example.com/page").unwrap();
        let origin = Origin::Page(&page);
        let bytes = Channel::select_bytes(&client, &origin, Stage::Orchestrator, &body);
        assert_eq!(bytes, body.bytes(true));
        assert_ne!(bytes, body.bytes(false));
    }

    #[tokio::test]
    async fn orchestrator_stage_posts_raw_bytes_with_exact_octet_stream() {
        let (address, server) = serve_rejection();
        let page = Url::parse(&format!("http://{address}/page")).unwrap();
        let received = post_stage(
            text_client(),
            Origin::Page(&page),
            address,
            Stage::Orchestrator,
            server,
        )
        .await;
        assert_eq!(received.body, [0x00, 0xFF, 0x80, 0x01]);
        let headers = received.head.to_ascii_lowercase();
        assert!(
            headers.contains("content-type: application/octet-stream\r\n"),
            "{headers}"
        );
        assert!(headers.contains("content-length: 4\r\n"), "{headers}");
    }

    #[tokio::test]
    async fn clearance_stage_posts_base64_text_instead_of_raw_bytes() {
        let (address, server) = serve_rejection();
        let page = Url::parse(&format!("http://{address}/page")).unwrap();
        let received = post_stage(
            text_client(),
            Origin::Page(&page),
            address,
            Stage::Clearance,
            server,
        )
        .await;
        assert_eq!(received.body, b"base64text");
        assert_ne!(received.body, [0x00, 0xFF, 0x80, 0x01]);
        let headers = received.head.to_ascii_lowercase();
        assert!(
            headers.contains("content-type: text/plain;charset=utf-8\r\n"),
            "{headers}"
        );
        assert!(headers.contains("content-length: 10\r\n"), "{headers}");
    }

    #[tokio::test]
    async fn initial_iframe_stage_posts_base64_text() {
        let (address, server) = serve_rejection();
        let iframe = Iframe {
            url: Url::parse(&format!("http://{address}/iframe?lang=auto")).unwrap(),
            html: String::new(),
            navigation: ResponseMetrics::default(),
        };
        let received = post_stage(
            text_client(),
            Origin::Iframe(&iframe),
            address,
            Stage::Initial,
            server,
        )
        .await;
        assert_eq!(received.body, b"base64text");
        let headers = received.head.to_ascii_lowercase();
        assert!(
            headers.contains("content-type: text/plain;charset=utf-8\r\n"),
            "{headers}"
        );
        assert!(headers.contains("content-length: 10\r\n"), "{headers}");
    }

    #[tokio::test]
    async fn initial_iframe_stage_retains_profile_raw_bytes() {
        let (address, server) = serve_rejection();
        let iframe = Iframe {
            url: Url::parse(&format!("http://{address}/iframe?lang=auto")).unwrap(),
            html: String::new(),
            navigation: ResponseMetrics::default(),
        };
        let received = post_stage(
            binary_client(),
            Origin::Iframe(&iframe),
            address,
            Stage::Initial,
            server,
        )
        .await;
        assert_eq!(received.body, [0x00, 0xFF, 0x80, 0x01]);
        let headers = received.head.to_ascii_lowercase();
        assert!(
            headers.contains("content-type: application/octet-stream\r\n"),
            "{headers}"
        );
        assert!(headers.contains("content-length: 4\r\n"), "{headers}");
    }
}
