//! Session entry points, and the widget session's shared protocol state.

use std::sync::Arc;

use anyhow::{Context, Result, bail};
use serde::Serialize;
use url::Url;
use wreq::cookie::Cookie;

use super::challenge_page::{self, ChallengeFlow, ClearanceOutcome, OrchestratorSession};
use super::channel::{Channel, Origin, PostResult, Stage};
use super::initial::{self, EmbeddingPage, Fetched, Merged};
use super::timing::Timer;
use super::{Sink, interaction, probes};
use crate::browser::{Page, Solve};
use crate::challenge::orchestrator::ChallengePage;
use crate::challenge::program::{EncodedBody, ExtractedProgram, PreparedSession, SessionEncoder};
use crate::challenge::source::InitialRequest;
use crate::embedding_page::extra_params;
use crate::embedding_page::page::Widget;
use crate::engine::Engine;
use crate::error::{Error, Refused};
use crate::http::{self, BrowserClient, PageDocument};
use crate::js::Options;
use crate::performance_clock::Resolution;
use crate::resource_timing::LoadTiming;
use crate::script::Source;
use crate::stage2::analysis::{self, Analysis, ProgramOutcome};
use crate::vm::Listing;

/// The result of a completed session.
#[derive(Clone)]
pub enum Outcome {
    /// A widget completed on the site's page. Submit its token with the form.
    Token(String),
    /// The challenge page cleared.
    Cleared(Clearance),
}

impl std::fmt::Debug for Outcome {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Token(token) => write!(formatter, "Token({} bytes)", token.len()),
            Self::Cleared(clearance) => formatter.debug_tuple("Cleared").field(clearance).finish(),
        }
    }
}

/// A cleared challenge page. Requests that use its cookies need the browser's IP address and
/// user agent.
#[derive(Clone)]
pub struct Clearance {
    /// The `cf_clearance` cookie the browser was given.
    pub clearance: String,
    /// Every cookie the browser would send to the page, `cf_clearance` among them.
    pub cookies: Vec<Cookie<'static>>,
    /// The page the challenge protected.
    pub page: PageDocument,
    /// The exact native session that received the clearance, including its cookie jar,
    /// TLS client, connection pool and proxy route.
    pub(crate) client: Arc<BrowserClient>,
}

impl Clearance {
    /// Constructs a clearance around its originating native session.
    #[must_use]
    pub fn new(
        clearance: String,
        cookies: Vec<Cookie<'static>>,
        page: PageDocument,
        client: Arc<BrowserClient>,
    ) -> Self {
        Self {
            clearance,
            cookies,
            page,
            client,
        }
    }

    /// The actual User-Agent from the native transport profile used for this session.
    #[must_use]
    pub fn user_agent(&self) -> Option<&str> {
        self.client.user_agent()
    }
}

impl std::fmt::Debug for Clearance {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("Clearance")
            .field("clearance", &"[REDACTED]")
            .field("cookies", &self.cookies.len())
            .field("page_url", &self.page.url.origin().ascii_serialization())
            .field("page_status", &self.page.status)
            .field("page_html_bytes", &self.page.html.len())
            .finish_non_exhaustive()
    }
}

/// What a solve expects its page to be.
#[derive(Clone, Copy, Debug)]
pub(crate) enum Expect<'widget> {
    /// A page with a Turnstile widget. Uses the supplied widget or the page's first widget.
    Widget(Option<&'widget Widget>),
    ChallengePage,
    /// Accepts either page type. Clears a challenge page or solves the page's first widget.
    Either,
}

/// Fetches `iframe` and saves its encoder and payload field map without sending anything.
pub(crate) async fn prepare(client: &BrowserClient, sink: &dyn Sink, iframe: Url) -> Result<()> {
    // Opened on its own, the iframe has no page to name as its referrer.
    let fetched = initial::fetch(client, sink, iframe, None).await?;
    let program = PreparedSession::try_new(&fetched.source, &fetched.iframe.url)?.into_program();
    save_encoder(sink, &program)?;
    save_request(sink, client, &program.request, &fetched.iframe.url, None)?;
    sink.progress(
        "Prepared the session encoder and payload field map; no payload was built, so no POST was sent",
    );
    Ok(())
}

/// Navigates to `url` as if the user typed it, timing the navigation.
pub(crate) async fn navigate(
    client: &BrowserClient,
    url: &Url,
) -> Result<(PageDocument, LoadTiming)> {
    let timer = Timer::start();
    let document = http::navigate(client, url).await?;
    let navigation = timer.overall(document.url.as_str(), document.html.len() as u64);
    Ok((document, navigation))
}

/// Fetches one page for maintenance diagnostics without solving it.
#[cfg(feature = "internals")]
#[doc(hidden)]
pub async fn inspect_page(client: &BrowserClient, url: &Url) -> Result<PageDocument> {
    http::navigate(client, url).await
}

/// Maximum number of chained challenge pages solved in one session.
const MAX_CHALLENGE_CHAIN: usize = 4;

/// Runs the named widget through completion, or uses the page's first widget if `expect` names
/// none. For challenge pages, also runs the orchestrator and submits the clearance form,
/// chaining into follow-up challenge pages up to [`MAX_CHALLENGE_CHAIN`] attempts.
/// Rejects unexpected page types before sending.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn native(
    client: &Arc<BrowserClient>,
    sink: &dyn Sink,
    mut document: PageDocument,
    mut navigation: LoadTiming,
    page: &Page,
    expect: Expect<'_>,
    solve: &Solve,
    jsd_clean_frame: Option<&crate::jsd::CleanFrame>,
) -> Result<Outcome> {
    for depth in 0..MAX_CHALLENGE_CHAIN {
        let landing = land(
            client,
            sink,
            document,
            navigation,
            page,
            jsd_clean_frame,
            expect,
        )
        .await?;
        let outcome = match landing {
            Landing::Cleared(outcome) => outcome,
            Landing::Site(embedding_page) => {
                let session = start_widget(client, sink, page, &embedding_page).await?;
                let completion = session.solve(&embedding_page, solve).await?;
                return Ok(Outcome::Token(completion.token));
            }
            Landing::ChallengePage(orchestrator, embedding_page) => {
                let session = start_widget(client, sink, page, &embedding_page).await?;
                let completion = session.solve(&embedding_page, solve).await?;
                orchestrator.clear(&session, completion).await?
            }
        };
        match outcome {
            ClearanceOutcome::Cleared(clearance) => return Ok(Outcome::Cleared(clearance)),
            ClearanceOutcome::Challenged {
                document: next_doc,
                navigation: next_nav,
            } => {
                if depth + 1 >= MAX_CHALLENGE_CHAIN {
                    bail!(Refused::new(
                        Stage::Clearance,
                        format!(
                            "the clearance form returned HTTP {} without the page",
                            next_doc.status
                        ),
                    ));
                }
                document = next_doc;
                navigation = next_nav;
            }
        }
    }
    unreachable!("loop exits via return or bail")
}

/// Sends the first payload for the named widget, or the page's first widget if `expect` names
/// none. Returns without answering the response program. Rejects unexpected page types before
/// sending.
pub(crate) async fn send_first_payload(
    client: &Arc<BrowserClient>,
    sink: &dyn Sink,
    document: PageDocument,
    navigation: LoadTiming,
    page: &Page,
    expect: Expect<'_>,
) -> Result<()> {
    let landing = land(client, sink, document, navigation, page, None, expect).await?;
    let Some(embedding_page) = landing.embedding_page() else {
        return Ok(());
    };
    start_widget(client, sink, page, embedding_page).await?;
    Ok(())
}

/// The page a navigation reached, with the widget's embedding page rebuilt.
enum Landing {
    /// A site's page with a Turnstile widget.
    Site(EmbeddingPage),
    /// A challenge page, whose orchestrator has rendered its widget.
    ChallengePage(Box<OrchestratorSession>, EmbeddingPage),
    /// A precursor interstitial challenge page that cleared directly without a widget, or
    /// returned a follow-up challenge page.
    Cleared(ClearanceOutcome),
}

impl Landing {
    fn embedding_page(&self) -> Option<&EmbeddingPage> {
        match self {
            Self::Site(embedding_page) | Self::ChallengePage(_, embedding_page) => {
                Some(embedding_page)
            }
            Self::Cleared(_) => None,
        }
    }
}

fn is_jsd_document(html: &str) -> bool {
    html.contains("__CF$cv$params") && html.contains("/cdn-cgi/challenge-platform/scripts/jsd/")
}

fn is_unsupported_jsd_only(html: &str) -> bool {
    is_jsd_document(html) && !html.contains("cf-turnstile")
}

/// Checks the page against `expect` and rebuilds the embedding page of the widget it names. On
/// a challenge page, first runs the orchestrator through widget creation.
async fn land(
    client: &Arc<BrowserClient>,
    sink: &dyn Sink,
    document: PageDocument,
    navigation: LoadTiming,
    page: &Page,
    jsd_clean_frame: Option<&crate::jsd::CleanFrame>,
    expect: Expect<'_>,
) -> Result<Landing> {
    let status = document.status;
    if matches!(expect, Expect::Widget(_)) && is_unsupported_jsd_only(&document.html) {
        bail!(Error::Challenged { status });
    }
    let Some(challenge) = ChallengePage::parse(&document.html, &document.url)? else {
        if !status.is_success() {
            bail!(Error::Blocked { status });
        }
        let widget = match expect {
            Expect::Widget(widget) => widget,
            Expect::ChallengePage => bail!(Error::NotChallenged),
            Expect::Either => None,
        };
        if is_unsupported_jsd_only(&document.html) {
            let frame = jsd_clean_frame
                .context("JSD requires an explicit `jsd_clean_frame` profile for this browser")?;
            return Ok(Landing::Cleared(ClearanceOutcome::Cleared(
                crate::jsd::solve_with_profile(client, sink, document, frame).await?,
            )));
        }
        let embedding_page = initial::render_page(client, sink, page, document, widget).await?;
        return Ok(Landing::Site(embedding_page));
    };
    if let Expect::Widget(_) = expect {
        bail!(Error::Challenged { status });
    }
    sink.progress(&format!(
        "{} answered HTTP {status} with a challenge page; running its orchestrator",
        document.url
    ));
    let flow = challenge_page::begin(
        client,
        sink,
        page,
        navigation,
        challenge,
        document.referrer_policy,
    )
    .await?;
    match flow {
        ChallengeFlow::Widget(orchestrator, embedding_page) => {
            Ok(Landing::ChallengePage(orchestrator, *embedding_page))
        }
        ChallengeFlow::Cleared(clearance) => Ok(Landing::Cleared(clearance)),
    }
}

/// Starts the session of the widget rendered by `embedding_page` by sending its first payload.
async fn start_widget<'caller>(
    client: &'caller Arc<BrowserClient>,
    sink: &'caller dyn Sink,
    page: &Page,
    embedding_page: &EmbeddingPage,
) -> Result<WidgetSession<'caller>> {
    let iframe_url = extra_params::iframe_url(&embedding_page.page, &embedding_page.script)?;
    let referrer = embedding_page
        .referrer_policy
        .referrer(&embedding_page.page.url, &iframe_url);
    let fetched = initial::fetch(client, sink, iframe_url, referrer).await?;
    let prepared = PreparedSession::try_new(&fetched.source, &fetched.iframe.url)?;
    let (program, merged) = initial::merge(
        sink,
        &fetched,
        page,
        embedding_page,
        prepared,
        client.engine(),
    )?;
    save_encoder(sink, &program)?;
    let encoder = program.session_encoder()?;
    let body = encoder.encode(&merged.first);
    save_request(sink, client, &program.request, &fetched.iframe.url, Some(&body))?;
    let channel = Channel {
        client,
        sink,
        origin: Origin::Iframe(&fetched.iframe),
        request: &program.request,
        encoder: &encoder,
    };
    let returned = channel.post(body, Stage::Initial).await?;
    let analysis = analyze_probes(sink, &fetched.source, &returned.program)?;
    Ok(WidgetSession {
        client,
        sink,
        fetched,
        request: program.request,
        encoder,
        embedding: embedding_page.embedding,
        merged,
        analysis,
        first_post: returned.fetch,
        arrived_ms: returned.received_ms,
    })
}

/// Analyzes the probes in the first response's `program`.
fn analyze_probes(sink: &dyn Sink, source: &Source, program: &[u8]) -> Result<Analysis> {
    let analysis =
        analysis::analyze(source, program).context("analyzing the first response's program")?;
    sink.json("stage2.json", &analysis.artifact())?;
    let probes = analysis.plan().probes();
    let implemented = probes
        .iter()
        .filter(|probe| probe.operation.is_some())
        .count();
    sink.progress(&format!(
        "Recovered {} ordered probes; {implemented} have native collection implementations",
        probes.len()
    ));
    for probe in probes {
        if probe.operation.is_none() {
            sink.progress(&format!("Probe {} matches no known collector", probe.index));
        }
    }
    Ok(analysis)
}

/// Saves the program's encoder and payload field map.
fn save_encoder(sink: &dyn Sink, program: &ExtractedProgram) -> Result<()> {
    let encoder_json = program.encoder_json();
    sink.json("encoder.json", &encoder_json)?;
    sink.json("payload-fields.json", &encoder_json.payload_fields)
}

/// Saves the first-payload request for `iframe_url`, including `body` once built.
fn save_request(
    sink: &dyn Sink,
    client: &BrowserClient,
    request: &InitialRequest,
    iframe_url: &Url,
    body: Option<&EncodedBody>,
) -> Result<()> {
    let binary = http::challenge_body_uses_binary(client, false);
    let content_type = if binary {
        "application/octet-stream"
    } else {
        "text/plain;charset=UTF-8"
    };
    let body_text = body.map(|b| {
        if binary {
            // Binary bodies are not emitted as lossy strings; record only the length.
            format!("<{} raw bytes>", b.bytes(true).len())
        } else {
            b.text().to_owned()
        }
    });
    let saved = RequestJson {
        url: request.url.as_str(),
        iframe_url: iframe_url.as_str(),
        headers: RequestHeaders {
            cf_chl: &request.cf_chl,
            cf_chl_ra: "0",
            content_type,
        },
        options: &request.options,
        body: body_text.as_deref(),
    };
    sink.json("request.json", &saved)?;
    sink.progress("Saved fresh iframe and JavaScript");
    Ok(())
}

/// `request.json`: the first-payload request.
#[derive(Serialize)]
struct RequestJson<'request> {
    url: &'request str,
    iframe_url: &'request str,
    headers: RequestHeaders<'request>,
    options: &'request Options,
    /// Absent until the body is built.
    body: Option<&'request str>,
}

#[derive(Serialize)]
struct RequestHeaders<'request> {
    #[serde(rename = "cf-chl")]
    cf_chl: &'request str,
    #[serde(rename = "cf-chl-ra")]
    cf_chl_ra: &'static str,
    #[serde(rename = "content-type")]
    content_type: &'static str,
}

/// `completion.json`.
#[derive(Serialize)]
struct CompletionJson<'token> {
    token: &'token str,
}

/// The program that completed a widget, and the token it reported.
pub(crate) struct Completion {
    pub token: String,
    pub listing: Listing,
    /// When it arrived, in epoch milliseconds.
    pub received_ms: i64,
}

/// A widget session after the server answers its first payload. Later stages borrow this state.
pub(crate) struct WidgetSession<'caller> {
    pub client: &'caller Arc<BrowserClient>,
    pub sink: &'caller dyn Sink,
    pub fetched: Fetched,
    /// POST destination and options reported by the first payload.
    pub request: InitialRequest,
    pub encoder: SessionEncoder,
    pub embedding: Embedding,
    pub merged: Merged,
    /// The first response's program analysis, which `stage2.json` saves.
    pub analysis: Analysis,
    pub first_post: LoadTiming,
    /// When the first response's program arrived, in epoch milliseconds.
    pub arrived_ms: i64,
}

/// Embedding context: a site page or Cloudflare challenge page. Both engines use a finer clock on
/// challenge pages, and stored probe answers may differ.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Embedding {
    Site,
    ChallengePage,
}

impl Embedding {
    /// Clock behavior for the iframe and its workers in `engine`. Cloudflare's challenge page is
    /// cross-origin isolated, so Chromium clamps to 5 µs there; captures measure 0.005 ms.
    #[must_use]
    pub(crate) fn clock_resolution(self, engine: Engine) -> Resolution {
        match (engine, self) {
            (Engine::Chromium, Self::Site) => Resolution::Chromium,
            (Engine::Chromium, Self::ChallengePage) => Resolution::ChromiumIsolated,
            (Engine::WebKit, Self::Site) => Resolution::WebKitMillisecond,
            (Engine::WebKit, Self::ChallengePage) => Resolution::WebKitFine,
        }
    }
}

impl WidgetSession<'_> {
    /// Clock behavior for the iframe and its workers.
    #[must_use]
    pub(crate) fn clock_resolution(&self) -> Resolution {
        self.embedding.clock_resolution(self.client.engine())
    }

    fn channel(&self) -> Channel<'_> {
        Channel {
            client: self.client,
            sink: self.sink,
            origin: Origin::Iframe(&self.fetched.iframe),
            request: &self.request,
            encoder: &self.encoder,
        }
    }

    /// The program's message to the embedding page, and its listing.
    fn outcome(&self, returned: &PostResult, stage: Stage) -> Result<(ProgramOutcome, Listing)> {
        let listing = self.fetched.source.disassemble(&returned.program)?;
        let outcome = ProgramOutcome::of(&listing);
        self.sink
            .progress(&format!("{}: {outcome}", stage.response()));
        Ok((outcome, listing))
    }

    fn complete(
        &self,
        token: String,
        listing: Listing,
        returned: &PostResult,
    ) -> Result<Completion> {
        self.sink
            .json("completion.json", &CompletionJson { token: &token })?;
        Ok(Completion {
            token,
            listing,
            received_ms: returned.received_ms,
        })
    }

    /// Answers probes and any requested checkbox program, through the completion token.
    async fn solve(&self, embedding_page: &EmbeddingPage, solve: &Solve) -> Result<Completion> {
        let mut submission = probes::prepare(self, solve).await?;
        let returned = self
            .channel()
            .submit(&submission.payload, Stage::Probes)
            .await?;
        // The checkbox program builds on the payload object as it stands after the send.
        let environment = self
            .merged
            .environment(&submission.options, &submission.window);
        let layout = &self.analysis.plan().payload;
        layout.after_send(&mut submission.payload.plaintext, environment)?;
        let (outcome, listing) = self.outcome(&returned, Stage::Probes)?;
        let checkbox_program = match outcome {
            ProgramOutcome::Complete { token } => return self.complete(token, listing, &returned),
            ProgramOutcome::Interaction => crate::stage2::interaction::recover(&listing)?,
            ProgramOutcome::Other(_) => bail!(Refused::new(
                Stage::Probes,
                "challenge did not complete after the second POST",
            )),
        };
        self.sink.json("interaction-plan.json", &checkbox_program)?;
        let viewport = solve
            .viewport
            .position_in_embedding_page(&embedding_page.layout, &submission.geometry);
        let result =
            interaction::collect(self, &checkbox_program, &submission, solve, &viewport).await?;
        let final_payload = interaction::payload(
            &checkbox_program,
            &self.merged,
            submission,
            result,
            &returned.fetch,
            &solve.profile.document,
        )?;
        let returned = self
            .channel()
            .submit(&final_payload, Stage::Interaction)
            .await?;
        match self.outcome(&returned, Stage::Interaction)? {
            (ProgramOutcome::Complete { token }, listing) => {
                self.complete(token, listing, &returned)
            }
            _ => bail!(Refused::new(
                Stage::Interaction,
                "challenge did not complete after the interaction POST",
            )),
        }
    }
}

#[cfg(test)]
mod tests {
    use crate::http::BrowserClient;

    #[test]
    fn outcome_token_debug_shows_only_length() {
        let token = "turnstile-token-secret";
        let outcome = super::Outcome::Token(token.to_owned());

        let debug = format!("{outcome:?}");
        assert_eq!(debug, format!("Token({} bytes)", token.len()));
        assert!(!debug.contains(token), "{debug}");
    }

    #[test]
    fn jsd_detection_requires_both_markers() {
        assert!(super::is_jsd_document(
            "<script>window.__CF$cv$params={r:'ray'};</script><script src=\"/cdn-cgi/challenge-platform/scripts/jsd/main.js\"></script>"
        ));
        assert!(!super::is_jsd_document(
            "<div class=\"cf-turnstile\"></div>"
        ));
        assert!(!super::is_jsd_document("window.__CF$cv$params={};"));
        assert!(!super::is_jsd_document(
            "/cdn-cgi/challenge-platform/scripts/jsd/main.js"
        ));
        let mixed = "<div class=\"cf-turnstile\"></div>window.__CF$cv$params={};/cdn-cgi/challenge-platform/scripts/jsd/main.js";
        assert!(super::is_jsd_document(mixed));
        assert!(!super::is_unsupported_jsd_only(mixed));
        assert!(super::is_unsupported_jsd_only(
            "window.__CF$cv$params={};/cdn-cgi/challenge-platform/scripts/jsd/main.js"
        ));
    }

    #[tokio::test]
    async fn widget_expectation_rejects_jsd_only_before_starting_jsd() {
        use wreq::StatusCode;

        use super::{Arc, BrowserClient, Error, LoadTiming, PageDocument, Url};
        use crate::session::Discard;

        let browser = crate::Browser::read(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/profiles/safari-26-ios.json"
        ))
        .unwrap();
        let url = Url::parse("https://example.com/protected").unwrap();
        let document = PageDocument::new(
            url.clone(),
            StatusCode::OK,
            "<script>window.__CF$cv$params={};</script><script src=\"/cdn-cgi/challenge-platform/scripts/jsd/main.js\"></script>".to_owned(),
            None,
        );
        let navigation = LoadTiming {
            url: url.to_string(),
            started_ms: 0,
            started_sub_ms: 0.0,
            duration_ms: 1.0,
            waiting_ms: 0.0,
            receiving_ms: 0.0,
            body_bytes: document.html.len() as u64,
        };
        let client = Arc::new(BrowserClient::from_http(wreq::Client::new()));

        let error = match super::land(
            &client,
            &Discard,
            document,
            navigation,
            &browser.page,
            None,
            super::Expect::Widget(None),
        )
        .await
        {
            Err(error) => error,
            Ok(_) => panic!("JSD-only must not satisfy a widget expectation"),
        };

        assert!(
            matches!(
                error.downcast_ref::<Error>(),
                Some(Error::Challenged {
                    status: StatusCode::OK
                })
            ),
            "{error:#}"
        );
    }

    /// A recording sink that captures saved artifacts for assertion.
    struct RecordingSink {
        artifacts: std::sync::Mutex<Vec<(String, Vec<u8>)>>,
    }

    impl RecordingSink {
        fn new() -> Self {
            Self {
                artifacts: std::sync::Mutex::new(Vec::new()),
            }
        }

        fn get(&self, name: &str) -> Option<Vec<u8>> {
            self.artifacts
                .lock()
                .unwrap()
                .iter()
                .find(|(n, _)| n == name)
                .map(|(_, data)| data.clone())
        }
    }

    impl super::Sink for RecordingSink {
        fn artifact(&self, name: &str, contents: &[u8]) -> anyhow::Result<()> {
            self.artifacts
                .lock()
                .unwrap()
                .push((name.to_owned(), contents.to_vec()));
            Ok(())
        }

        fn progress(&self, _: &str) {}
    }

    /// Creates a `BrowserClient` whose Profile uses `application/octet-stream` for both
    /// `ChallengePost` and `OrchestratorPost`.
    fn binary_client() -> BrowserClient {
        use wreq::header::HeaderMap;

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
        let requests: crate::http::Requests =
            serde_json::from_value(profile["transport"]["requests"].clone())
                .expect("binary profile requests are valid");
        BrowserClient {
            http: wreq::Client::new(),
            jar: std::sync::Arc::default(),
            own: HeaderMap::new(),
            requests,
            engine: crate::engine::Engine::WebKit,
        }
    }

    fn test_initial_request() -> crate::challenge::source::InitialRequest {
        crate::challenge::source::InitialRequest {
            url: url::Url::parse("https://example.com/fo/build/ray/token").unwrap(),
            cf_chl: "test-token".to_owned(),
            options: crate::js::Options::default(),
        }
    }

    #[test]
    fn save_request_binary_diagnostics_emit_content_type_and_byte_count() {
        use crate::challenge::program::EncodedBody;

        let client = binary_client();
        let request = test_initial_request();
        let iframe_url = url::Url::parse("https://example.com/iframe").unwrap();
        let body = EncodedBody::from_parts(
            "base64text".to_owned(),
            vec![0x00, 0xFF, 0x80, 0x01],
        );
        let sink = RecordingSink::new();

        super::save_request(&sink, &client, &request, &iframe_url, Some(&body)).unwrap();

        let json = sink.get("request.json").expect("request.json was saved");
        let parsed: serde_json::Value = serde_json::from_slice(&json).unwrap();
        assert_eq!(
            parsed["headers"]["content-type"],
            "application/octet-stream",
            "binary diagnostics must use application/octet-stream"
        );
        let body_str = parsed["body"].as_str().unwrap();
        assert_eq!(
            body_str, "<4 raw bytes>",
            "binary diagnostics must emit byte count, not lossy string"
        );
        // Must not contain any raw bytes or lossy conversion.
        assert!(!body_str.contains('\u{FFFD}'), "no replacement characters");
        assert!(!body_str.contains("base64text"), "no legacy text in binary mode");
    }

    #[test]
    fn save_request_text_diagnostics_preserve_legacy_body_and_content_type() {
        use crate::challenge::program::EncodedBody;

        let client = BrowserClient::from_http(wreq::Client::new());
        let request = test_initial_request();
        let iframe_url = url::Url::parse("https://example.com/iframe").unwrap();
        let body = EncodedBody::from_parts(
            "base64text".to_owned(),
            vec![0x00, 0xFF, 0x80, 0x01],
        );
        let sink = RecordingSink::new();

        super::save_request(&sink, &client, &request, &iframe_url, Some(&body)).unwrap();

        let json = sink.get("request.json").expect("request.json was saved");
        let parsed: serde_json::Value = serde_json::from_slice(&json).unwrap();
        assert_eq!(
            parsed["headers"]["content-type"],
            "text/plain;charset=UTF-8",
            "text diagnostics must preserve legacy Content-Type"
        );
        assert_eq!(
            parsed["body"], "base64text",
            "text diagnostics must preserve legacy body"
        );
    }

    #[test]
    fn save_request_no_body_emits_null_body() {
        let client = BrowserClient::from_http(wreq::Client::new());
        let request = test_initial_request();
        let iframe_url = url::Url::parse("https://example.com/iframe").unwrap();
        let sink = RecordingSink::new();

        super::save_request(&sink, &client, &request, &iframe_url, None).unwrap();

        let json = sink.get("request.json").expect("request.json was saved");
        let parsed: serde_json::Value = serde_json::from_slice(&json).unwrap();
        assert!(
            parsed["body"].is_null(),
            "prepare path must emit null body, got: {}",
            parsed["body"]
        );
    }
}
