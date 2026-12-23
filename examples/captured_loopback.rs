//! Native `Channel::submit` loopback proof with synthetic data only.
//!
//! Run with `cargo run --example captured_loopback`. The optional `--scenario` modes are
//! negative controls used by `tests/profile_lab/test_captured_loopback.py`. No mode accepts an
//! external address, loads a capture, persists artifacts, or prints request/response bodies.

#![allow(dead_code)]
#![allow(unused_imports)]

use std::collections::BTreeMap;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::process::ExitCode;
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail, ensure};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use cfsolve::challenge::program;
use cfsolve::js::{JsValue, Payload};
use num_bigint::BigUint;
use serde::Serialize;
use url::Url;

#[path = "../src/deflate.rs"]
mod deflate;
#[path = "../src/performance_clock.rs"]
mod performance_clock;
#[path = "../src/resource_timing.rs"]
mod resource_timing;
#[path = "../src/challenge/codec.rs"]
mod native_codec;
#[path = "../src/session/sink.rs"]
mod sink;
#[path = "../src/session/timing.rs"]
mod timing;
#[path = "../src/session/channel.rs"]
mod session;

use sink::Sink;

mod error {
    use std::{error::Error as StdError, fmt};

    use crate::session::Stage;

    #[derive(Debug)]
    pub(crate) struct Refused {
        stage: Stage,
        message: String,
    }

    impl Refused {
        pub(crate) fn new(stage: Stage, message: impl Into<String>) -> Self {
            Self {
                stage,
                message: message.into(),
            }
        }
    }

    impl fmt::Display for Refused {
        fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
            formatter.write_str(&self.message)
        }
    }

    impl StdError for Refused {}
}

mod js {
    pub use cfsolve::js::{JsObject, JsValue, Options, Payload};

    pub(crate) fn stringify_object(properties: &JsObject) -> String {
        JsValue::Object(properties.clone())
            .stringify()
            .expect("objects always stringify")
    }
}

mod challenge {
    pub(crate) use crate::native_codec as codec;

    pub(crate) mod source {
        use anyhow::Result;
        use url::Url;

        use crate::js::Options;

        /// Example-local construction adapter for the crate-private request type.
        #[derive(Debug, Clone)]
        pub struct InitialRequest {
            pub url: Url,
            pub cf_chl: String,
            pub options: Options,
        }

        impl InitialRequest {
            pub fn ray(&self) -> Result<&str> {
                cfsolve::challenge::ray(&self.url)
            }
        }
    }

    pub(crate) mod program {
        use crate::challenge::codec::{Codec, SEED_LENGTH};
        use crate::js::Payload;

        /// The same two representations produced by the native session encoder.
        pub struct EncodedBody {
            text: String,
            raw: Vec<u8>,
        }

        impl EncodedBody {
            #[must_use]
            pub fn bytes(&self, binary: bool) -> &[u8] {
                if binary { &self.raw } else { self.text.as_bytes() }
            }
        }

        /// Deterministic example adapter; production sessions obtain this from extraction.
        pub struct SessionEncoder {
            codec: Codec,
            seed: [u8; SEED_LENGTH],
        }

        impl SessionEncoder {
            pub(crate) fn new(codec: Codec, seed: [u8; SEED_LENGTH]) -> Self {
                Self { codec, seed }
            }

            #[must_use]
            pub fn encode(&self, payload: &Payload) -> EncodedBody {
                let (text, raw) = self.codec.formats(payload, self.seed);
                EncodedBody { text, raw }
            }
        }
    }
}

mod http {
    pub use cfsolve::http::*;

    /// The fixed Safari profile's challenge POST is textual. The proof takes the Page /
    /// Orchestrator branch, which does not call this crate-private iframe selector.
    pub(crate) fn challenge_body_uses_binary(_: &BrowserClient, _: bool) -> bool {
        false
    }
}

/// Calls the actual crate-private method inside its native module visibility boundary.
async fn submit(
    client: &Arc<http::BrowserClient>,
    sink: &dyn Sink,
    page: Url,
    request: challenge::source::InitialRequest,
    encoder: challenge::program::SessionEncoder,
    plaintext: Payload,
    stage: session::Stage,
) -> Result<Vec<u8>> {
    let channel = session::Channel {
        client,
        sink,
        origin: session::Origin::Page(&page),
        request: &request,
        encoder: &encoder,
    };
    let submission = session::Submission {
        plaintext,
        send_at: 0,
    };
    Ok(channel.submit(&submission, stage).await?.program)
}

const ALPHABET: &str = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
const RAY: &str = "loopback-ray";
const CHL: &str = "loopback-chl";
const PATH: &str = "/cdn-cgi/challenge-platform/h/g/fo/build/loopback-ray/loopback-chl";
const PROGRAM: [u8; 4] = [0x00, 0x2b, 0xff, 0x7c];
const SUBMIT_TIMEOUT: Duration = Duration::from_millis(500);
const STALL_TIME: Duration = Duration::from_secs(3);
const MAX_REQUEST_BYTES: usize = 1024 * 1024;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Scenario {
    Success,
    WrongWire,
    WrongLength,
    WrongBody,
    BadDecode,
    Timeout,
}

impl Scenario {
    fn parse(arguments: &[String]) -> Result<Self> {
        match arguments {
            [] => Ok(Self::Success),
            [flag, scenario] if flag == "--scenario" => match scenario.as_str() {
                "success" => Ok(Self::Success),
                "wrong-wire" => Ok(Self::WrongWire),
                "wrong-length" => Ok(Self::WrongLength),
                "wrong-body" => Ok(Self::WrongBody),
                "bad-decode" => Ok(Self::BadDecode),
                "timeout" => Ok(Self::Timeout),
                _ => bail!("unknown scenario"),
            },
            _ => bail!("usage: captured_loopback [--scenario SCENARIO]"),
        }
    }

    fn name(self) -> &'static str {
        match self {
            Self::Success => "success",
            Self::WrongWire => "wrong-wire",
            Self::WrongLength => "wrong-length",
            Self::WrongBody => "wrong-body",
            Self::BadDecode => "bad-decode",
            Self::Timeout => "timeout",
        }
    }

    fn expected_failure(self) -> Option<&'static str> {
        match self {
            Self::Success => None,
            Self::WrongWire => Some("wrong-wire"),
            Self::WrongLength => Some("wrong-length"),
            Self::WrongBody => Some("wrong-body"),
            Self::BadDecode => Some("response-decode"),
            Self::Timeout => Some("timeout"),
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum RequestFailure {
    Wire,
    Length,
    Body,
}

impl RequestFailure {
    fn name(self) -> &'static str {
        match self {
            Self::Wire => "wrong-wire",
            Self::Length => "wrong-length",
            Self::Body => "wrong-body",
        }
    }
}

#[derive(Clone, Debug, Default)]
struct Observation {
    posts: usize,
    method: Option<String>,
    content_type: Option<String>,
    content_length: Option<usize>,
    body_matches: bool,
    failure: Option<RequestFailure>,
}

#[derive(Clone)]
struct ServerConfig {
    expected_body: Vec<u8>,
    expected_length: usize,
    response: ResponseMode,
    observation: Arc<Mutex<Observation>>,
}

#[derive(Clone, Copy, Eq, PartialEq)]
enum ResponseMode {
    Valid,
    InvalidDecode,
    Stall,
}

struct DiscardArtifacts;

impl Sink for DiscardArtifacts {
    fn artifact(&self, _: &str, _: &[u8]) -> Result<()> {
        Ok(())
    }

    fn progress(&self, _: &str) {}
}

#[derive(Serialize)]
struct Report {
    schema: &'static str,
    scenario: &'static str,
    outcome: &'static str,
    native_call: &'static str,
    posts: usize,
    method: Option<String>,
    content_type: Option<String>,
    content_length: Option<usize>,
    body_matches: bool,
    bounded_response_decode: bool,
    program_bytes: Option<usize>,
    failure: Option<&'static str>,
}

#[tokio::main]
async fn main() -> ExitCode {
    let scenario = match Scenario::parse(&std::env::args().skip(1).collect::<Vec<_>>()) {
        Ok(scenario) => scenario,
        Err(_) => return ExitCode::FAILURE,
    };
    let mut report = run(scenario).await;
    let passed = report.posts == 1
        && report.failure == scenario.expected_failure()
        && (scenario != Scenario::Success || report.bounded_response_decode);
    report.outcome = if passed { "pass" } else { "fail" };
    match serde_json::to_string(&report) {
        Ok(json) => println!("{json}"),
        Err(_) => return ExitCode::FAILURE,
    }
    if passed { ExitCode::SUCCESS } else { ExitCode::FAILURE }
}

async fn run(scenario: Scenario) -> Report {
    let mut report = Report {
        schema: "captured-loopback-proof-v1",
        scenario: scenario.name(),
        outcome: "fail",
        native_call: "Channel::submit",
        posts: 0,
        method: None,
        content_type: None,
        content_length: None,
        body_matches: false,
        bounded_response_decode: false,
        program_bytes: None,
        failure: Some("setup"),
    };

    let encoder = match encoder() {
        Ok(encoder) => encoder,
        Err(_) => return report,
    };
    let plaintext = Payload::from_iter([(
        "proof".to_owned(),
        JsValue::from("synthetic-payload"),
    )]);
    let expected_body = encoder.encode(&plaintext).bytes(true).to_vec();
    let mut server_body = expected_body.clone();
    if scenario == Scenario::WrongBody {
        server_body[0] ^= 0xff;
    }
    let expected_length = if scenario == Scenario::WrongLength {
        expected_body.len() + 1
    } else {
        expected_body.len()
    };
    let response = match scenario {
        Scenario::BadDecode => ResponseMode::InvalidDecode,
        Scenario::Timeout => ResponseMode::Stall,
        _ => ResponseMode::Valid,
    };
    let observation = Arc::new(Mutex::new(Observation::default()));
    let shared_observation = Arc::clone(&observation);
    let listener = match TcpListener::bind("127.0.0.1:0") {
        Ok(listener) => listener,
        Err(_) => return report,
    };
    let address = match listener.local_addr() {
        Ok(address) if address.ip().is_loopback() => address,
        _ => return report,
    };
    let server = thread::spawn(move || {
        serve(
            listener,
            ServerConfig {
                expected_body: server_body,
                expected_length,
                response,
                observation: Arc::clone(&observation),
            },
        );
        observation
    });

    let result = submit_native(address, plaintext, encoder, scenario).await;
    let observation = if scenario == Scenario::Timeout {
        // The stalled server is deliberately detached; process exit does not wait for it.
        shared_observation
    } else {
        match server.join() {
            Ok(observation) => observation,
            Err(_) => return report,
        }
    };
    let observed = observation.lock().expect("observation lock").clone();
    report.posts = observed.posts;
    report.method = observed.method;
    report.content_type = observed.content_type;
    report.content_length = observed.content_length;
    report.body_matches = observed.body_matches;

    match scenario {
        Scenario::Success => match result {
            Ok(Ok(program)) if program == PROGRAM && observed.failure.is_none() => {
                report.bounded_response_decode = true;
                report.program_bytes = Some(program.len());
                report.failure = None;
            }
            _ => report.failure = Some("native-submit"),
        },
        Scenario::WrongWire | Scenario::WrongLength | Scenario::WrongBody => {
            let expected = scenario.expected_failure();
            if matches!(result, Ok(Err(_)))
                && observed.failure.map(RequestFailure::name) == expected
            {
                report.failure = expected;
            } else {
                report.failure = Some("unexpected-native-result");
            }
        }
        Scenario::BadDecode => {
            if matches!(result, Ok(Err(_))) && observed.failure.is_none() {
                report.failure = Some("response-decode");
            } else {
                report.failure = Some("unexpected-native-result");
            }
        }
        Scenario::Timeout => {
            if result.is_err() && observed.failure.is_none() {
                report.failure = Some("timeout");
            } else {
                report.failure = Some("unexpected-native-result");
            }
        }
    }
    report
}

async fn submit_native(
    address: SocketAddr,
    plaintext: Payload,
    encoder: challenge::program::SessionEncoder,
    scenario: Scenario,
) -> Result<Result<Vec<u8>>, tokio::time::error::Elapsed> {
    let submit = async {
        let browser = cfsolve::Browser::read(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/profiles/safari-26-ios.json"
        ))?;
        let client = Arc::new(browser.inspection_client()?);
        let origin = format!("http://{address}");
        let page = Url::parse(&format!("{origin}/page"))?;
        let request = challenge::source::InitialRequest {
            url: Url::parse(&format!("{origin}{PATH}"))?,
            cf_chl: CHL.to_owned(),
            options: cfsolve::js::Options::new(),
        };
        let stage = if scenario == Scenario::WrongWire {
            session::Stage::Clearance
        } else {
            session::Stage::Orchestrator
        };
        submit(
            &client,
            &DiscardArtifacts,
            page,
            request,
            encoder,
            plaintext,
            stage,
        )
        .await
    };
    tokio::time::timeout(SUBMIT_TIMEOUT, submit).await
}

fn encoder() -> Result<challenge::program::SessionEncoder> {
    use native_codec::{KEY_LENGTH, SEED_LENGTH};

    let modulus = BigUint::from(1u8) << (SEED_LENGTH * 8 - 1);
    let codec = native_codec::Codec::try_new(ALPHABET, modulus, [7; KEY_LENGTH], 2)?;
    Ok(challenge::program::SessionEncoder::new(
        codec,
        [0x42; SEED_LENGTH],
    ))
}

fn serve(listener: TcpListener, config: ServerConfig) {
    listener
        .set_nonblocking(false)
        .expect("blocking listener");
    let (mut stream, _) = match listener.accept() {
        Ok(connection) => connection,
        Err(_) => return,
    };
    stream
        .set_read_timeout(Some(Duration::from_secs(2)))
        .expect("read timeout");
    stream
        .set_write_timeout(Some(Duration::from_secs(2)))
        .expect("write timeout");
    let failure = read_and_validate(&mut stream, &config);
    if failure == Some(RequestFailure::Wire) && config.response == ResponseMode::Stall {
        return;
    }
    {
        let mut observed = config.observation.lock().expect("observation lock");
        observed.failure = failure;
    }
    if failure.is_some() {
        write_response(&mut stream, 400, b"");
        return;
    }
    match config.response {
        ResponseMode::Stall => thread::sleep(STALL_TIME),
        ResponseMode::InvalidDecode => write_response(&mut stream, 200, b"notb64!!"),
        ResponseMode::Valid => write_response(&mut stream, 200, &masked_response()),
    }
    if config.response == ResponseMode::Valid {
        drop(stream);
        thread::sleep(Duration::from_millis(100));
        listener
            .set_nonblocking(true)
            .expect("nonblocking one-request check");
        if let Ok((mut extra, _)) = listener.accept() {
            let _ = extra.set_read_timeout(Some(Duration::from_millis(100)));
            let mut line = String::new();
            if BufReader::new(&mut extra).read_line(&mut line).is_ok()
                && line.starts_with("POST ")
            {
                config.observation.lock().expect("observation lock").posts += 1;
            }
        }
    }
}

fn read_and_validate(stream: &mut TcpStream, config: &ServerConfig) -> Option<RequestFailure> {
    let mut reader = BufReader::new(stream);
    let mut head = String::new();
    while !head.ends_with("\r\n\r\n") {
        if head.len() > 16 * 1024 {
            return Some(RequestFailure::Wire);
        }
        match reader.read_line(&mut head) {
            Ok(0) | Err(_) => return Some(RequestFailure::Wire),
            Ok(_) => {}
        }
    }
    let request_line = head.lines().next().unwrap_or_default();
    let mut headers = BTreeMap::<String, Vec<String>>::new();
    for line in head.lines().skip(1) {
        let Some((name, value)) = line.split_once(':') else {
            continue;
        };
        headers
            .entry(name.trim().to_ascii_lowercase())
            .or_default()
            .push(value.trim().to_owned());
    }
    let one = |name: &str| {
        headers
            .get(name)
            .filter(|values| values.len() == 1)
            .map(|values| values[0].clone())
    };
    let method = request_line
        .split_whitespace()
        .next()
        .unwrap_or_default()
        .to_owned();
    let content_type = one("content-type");
    let declared_length = one("content-length").and_then(|value| value.parse::<usize>().ok());
    let read_length = declared_length.unwrap_or(0).min(MAX_REQUEST_BYTES + 1);
    let mut body = vec![0; read_length];
    if reader.read_exact(&mut body).is_err() || body.len() > MAX_REQUEST_BYTES {
        return Some(RequestFailure::Length);
    }
    {
        let mut observed = config.observation.lock().expect("observation lock");
        observed.posts += 1;
        observed.method = Some(method.clone());
        observed.content_type = content_type.clone();
        observed.content_length = declared_length;
        observed.body_matches = body == config.expected_body;
    }
    let correct_path = request_line
        .split_whitespace()
        .nth(1)
        .is_some_and(|path| path == PATH);
    if method != "POST"
        || !correct_path
        || content_type.as_deref() != Some("application/octet-stream")
        || headers.contains_key("cookie")
        || headers.contains_key("transfer-encoding")
    {
        return Some(RequestFailure::Wire);
    }
    if declared_length != Some(body.len()) || declared_length != Some(config.expected_length) {
        return Some(RequestFailure::Length);
    }
    if body != config.expected_body {
        return Some(RequestFailure::Body);
    }
    None
}

fn write_response(stream: &mut TcpStream, status: u16, body: &[u8]) {
    let reason = if status == 200 { "OK" } else { "Bad Request" };
    let head = format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    let _ = stream.write_all(head.as_bytes());
    let _ = stream.write_all(body);
    let _ = stream.flush();
}

fn masked_response() -> Vec<u8> {
    let text = STANDARD.encode(PROGRAM);
    let mask = RAY
        .bytes()
        .chain(b"_0".iter().copied())
        .fold(32_u8, |mask, byte| mask ^ byte);
    let masked: Vec<u8> = text
        .bytes()
        .enumerate()
        .map(|(index, byte)| {
            (i64::from(byte) + i64::from(mask) + (index % 65_535) as i64).rem_euclid(255) as u8
        })
        .collect();
    STANDARD.encode(masked).into_bytes()
}
