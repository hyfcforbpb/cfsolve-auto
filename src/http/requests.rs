//! Builds requests used by the challenge flow. [`super::HeaderOrder`] supplies headers and
//! ordering; each request supplies values such as its referrer.

use anyhow::{Context, Result, ensure};
use url::Url;
use url::form_urlencoded::Serializer;
use wreq::cookie::Jar;
use wreq::header::LOCATION;
use wreq::redirect::Policy;
use wreq::ws::WebSocket;
use wreq::{Response, StatusCode};

use super::client::BrowserClient;
use super::decode::{self, ResponseMetrics};
use super::header_order::RequestKind;
use super::referrer::{self, ReferrerPolicy};
use crate::engine::Engine;

/// Fetched iframe URL, HTML, and navigation measurements.
#[derive(Debug)]
pub struct Iframe {
    pub url: Url,
    pub html: String,
    pub navigation: ResponseMetrics,
}

/// Fetches the embedding API's iframe URL using the page-policy `referer`. Never caches
/// challenge options because every response creates a separate POST session.
pub async fn fetch_iframe(
    client: &BrowserClient,
    url: Url,
    referer: Option<&str>,
) -> Result<Iframe> {
    let request = decode::preserve_encoding(client.http.get(url.as_str()));
    let response = client
        .send(request, RequestKind::Iframe, &[("referer", referer)])
        .await?
        .error_for_status()?;
    let url = Url::parse(&response.uri().to_string())?;
    let (decoded, navigation) = decode::read_encoded(response).await?;
    let html = String::from_utf8(decoded).context("iframe HTML is not UTF-8")?;
    Ok(Iframe {
        url,
        html,
        navigation,
    })
}

/// A fetched document and response metadata, regardless of status. Challenge pages use 403.
#[derive(Clone)]
pub struct PageDocument {
    /// Final navigation URL, used to resolve relative links.
    pub url: Url,
    pub status: StatusCode,
    pub html: String,
    /// Referrer policy applied to the page's outgoing requests.
    pub(crate) referrer_policy: ReferrerPolicy,
}

impl std::fmt::Debug for PageDocument {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("PageDocument")
            .field("origin", &self.url.origin().ascii_serialization())
            .field("status", &self.status)
            .field("html_bytes", &self.html.len())
            .finish()
    }
}

impl PageDocument {
    /// A document served at `url` with its `Referrer-Policy` header, if any.
    #[must_use]
    pub(crate) fn new(url: Url, status: StatusCode, html: String, policy: Option<&str>) -> Self {
        Self {
            referrer_policy: ReferrerPolicy::of_document(policy, &html),
            url,
            status,
            html,
        }
    }

    async fn read(response: Response) -> Result<Self> {
        let url = Url::parse(&response.uri().to_string())?;
        let status = response.status();
        let header = response
            .headers()
            .get("referrer-policy")
            .map(decode::header_text);
        let (html, _) = decode::read_encoded(response).await?;
        let html = String::from_utf8(html).context("page HTML is not UTF-8")?;
        Ok(Self::new(url, status, html, header.as_deref()))
    }
}

/// Maximum decoded response body accepted by the cleared-page GET API.
const MAX_GET_BODY_BYTES: usize = 16 * 1024 * 1024;

/// A completed GET response. The body contains decoded bytes, not necessarily UTF-8 text.
#[derive(Clone)]
pub struct GetResponse {
    pub url: Url,
    pub status: StatusCode,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

impl std::fmt::Debug for GetResponse {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("GetResponse")
            .field("url", &self.url.origin().ascii_serialization())
            .field("status", &self.status)
            .field("headers", &self.headers.len())
            .field("body_bytes", &self.body.len())
            .finish()
    }
}

pub(crate) fn validate_cleared_origin(page: &Url, target: &Url) -> Result<()> {
    ensure!(
        page.origin() == target.origin(),
        "cleared GET requires the same origin as the clearance page"
    );
    Ok(())
}

/// Performs a navigation GET on the same client, retaining its cookie jar and network route.
/// Only same-origin HTTP(S) redirects are followed, so credentials cannot leak to another
/// origin or an HTTPS-to-HTTP downgrade. The decoded body is bounded.
pub async fn get(client: &BrowserClient, url: &Url) -> Result<GetResponse> {
    ensure!(
        matches!(url.scheme(), "http" | "https")
            && url.username().is_empty()
            && url.password().is_none(),
        "cleared GET requires an HTTP(S) URL without userinfo"
    );
    let mut url = url.clone();
    for _ in 0..=5 {
        let request =
            decode::preserve_encoding(client.http.get(url.as_str())).redirect(Policy::none());
        let response = client
            .send(request, RequestKind::Navigation, &[])
            .await
            .context("getting the cleared page")?;
        if matches!(response.status().as_u16(), 301 | 302 | 303 | 307 | 308)
            && let Some(location) = response.headers().get(LOCATION)
        {
            let next = url.join(location.to_str()?)?;
            ensure!(
                matches!(next.scheme(), "http" | "https")
                    && next.username().is_empty()
                    && next.password().is_none(),
                "cleared GET redirect contains userinfo or a non-HTTP scheme"
            );
            if next.origin() == url.origin() {
                url = next;
                continue;
            }
        }
        let status = response.status();
        let headers = decode::text_headers(response.headers())
            .map(|(name, value)| (name.to_owned(), value))
            .collect();
        let (body, _) = decode::read_encoded_bounded(response, MAX_GET_BODY_BYTES)
            .await
            .context("reading the cleared GET response")?;
        return Ok(GetResponse {
            url,
            status,
            headers,
            body,
        });
    }
    anyhow::bail!("getting the cleared page exceeded 5 redirects")
}

/// Navigates as if the user typed an address. Retries once if `Critical-CH` requires
/// high-entropy client hints and the profile supports that retry.
pub async fn navigate(client: &BrowserClient, url: &Url) -> Result<PageDocument> {
    let navigation = async |kind| {
        let request = decode::preserve_encoding(client.http.get(url.as_str()));
        client
            .send(request, kind, &[])
            .await
            .context("navigating to the page")
    };
    let mut response = navigation(RequestKind::Navigation).await?;
    if response.headers().contains_key("critical-ch")
        && client.orders(RequestKind::NavigationWithHints)
    {
        response = navigation(RequestKind::NavigationWithHints).await?;
    }
    PageDocument::read(response).await
}

/// Loads a same-origin orchestrator script after the page has requested high-entropy hints.
/// `referer` is the page's temporary address during loading.
pub async fn fetch_orchestrator(
    client: &BrowserClient,
    url: &Url,
    referer: &Url,
) -> Result<String> {
    let request = decode::preserve_encoding(client.http.get(url.as_str()))
        .timeout(std::time::Duration::from_secs(180));
    let supplied = [("referer", Some(referer.as_str()))];
    let response = client
        .send(request, RequestKind::Orchestrator, &supplied)
        .await
        .context("loading the orchestrator")?
        .error_for_status()?;
    let (body, _) = decode::read_encoded(response).await?;
    String::from_utf8(body).context("orchestrator script is not UTF-8")
}

/// Loads a same-origin image as the orchestrator would. Reads and discards the body, retaining
/// response timing.
pub async fn fetch_page_image(
    client: &BrowserClient,
    page: &Url,
    url: &Url,
) -> Result<ResponseMetrics> {
    let request = decode::preserve_encoding(client.http.get(url.as_str()));
    let supplied = [("referer", Some(page.as_str()))];
    let response = client
        .send(request, RequestKind::PageImage, &supplied)
        .await
        .context("loading the page's image")?;
    let (_, metrics) = decode::read_encoded(response).await?;
    Ok(metrics)
}

/// Loads the JSD main script from the page origin.
pub async fn fetch_jsd_script(client: &BrowserClient, url: &Url, referer: &Url) -> Result<String> {
    let request = decode::preserve_encoding(client.http.get(url.as_str()));
    let response = client
        .send(
            request,
            RequestKind::JsdScript,
            &[("referer", Some(referer.as_str()))],
        )
        .await
        .context("loading the JSD main script")?
        .error_for_status()?;
    let (body, _) = decode::read_encoded(response).await?;
    String::from_utf8(body).context("JSD main script is not UTF-8")
}

/// Sends one JSD clean-frame report. The response is intentionally opaque; Set-Cookie remains
/// in the shared native jar and the caller verifies clearance with a fresh same-origin GET.
pub async fn post_jsd(
    client: &BrowserClient,
    page: &Url,
    post_url: &Url,
    encoded_body: String,
) -> Result<Response> {
    let length = encoded_body.len().to_string();
    let origin = page.origin().ascii_serialization();
    let request = decode::preserve_encoding(client.http.post(post_url.as_str()))
        .redirect(Policy::none())
        .body(encoded_body);
    let supplied = [
        ("content-type", Some("text/plain;charset=UTF-8")),
        ("content-length", Some(length.as_str())),
        ("origin", Some(origin.as_str())),
        ("referer", Some(page.as_str())),
    ];
    client
        .send(request, RequestKind::JsdPost, &supplied)
        .await
        .context("sending the JSD one-shot POST")
}

/// Returns whether the active Profile's fixed measured Content-Type for the selected request
/// kind has MIME main type `application/octet-stream` (ASCII case-insensitive, parameters
/// after `;` are ignored). Selects `ChallengePost` when `orchestrator` is false,
/// `OrchestratorPost` when true. Missing order or other values default to false for legacy
/// compatibility. Does not override any Profile/default headers.
pub(crate) fn challenge_body_uses_binary(client: &BrowserClient, orchestrator: bool) -> bool {
    let kind = if orchestrator {
        RequestKind::OrchestratorPost
    } else {
        RequestKind::ChallengePost
    };
    client
        .requests
        .headers
        .fixed_content_type(kind)
        .is_some_and(|ct| {
            ct.split(';')
                .next()
                .is_some_and(|main| main.trim().eq_ignore_ascii_case("application/octet-stream"))
        })
}

/// Posts a challenge request body to `post_url` from `document` using `referer`. Does not
/// follow redirects, preserving the response for the caller.
async fn post_body(
    client: &BrowserClient,
    kind: RequestKind,
    document: &Url,
    referer: &str,
    post_url: &Url,
    cf_chl: &str,
    encoded_body: Vec<u8>,
) -> Result<Response, wreq::Error> {
    let length = encoded_body.len().to_string();
    let origin = document.origin().ascii_serialization();
    let request = decode::preserve_encoding(client.http.post(post_url.as_str()))
        .redirect(Policy::none())
        .body(encoded_body);
    let supplied = [
        ("content-length", Some(length.as_str())),
        ("cf-chl", Some(cf_chl)),
        ("origin", Some(origin.as_str())),
        ("referer", Some(referer)),
    ];
    client.send(request, kind, &supplied).await
}

/// The orchestrator's legacy XHR carrying a Base64 challenge body on the page's own origin.
/// Like [`post_challenge`], the response is returned intact.
pub async fn post_orchestrator(
    client: &BrowserClient,
    page: &Url,
    post_url: &Url,
    cf_chl: &str,
    encoded_body: Vec<u8>,
) -> Result<Response> {
    post_body(
        client,
        RequestKind::OrchestratorPost,
        page,
        page.as_str(),
        post_url,
        cf_chl,
        encoded_body,
    )
    .await
    .context("sending the orchestrator POST")
}

/// The orchestrator's XHR carrying a raw binary envelope on the page's own origin.
pub async fn post_orchestrator_raw(
    client: &BrowserClient,
    page: &Url,
    post_url: &Url,
    cf_chl: &str,
    raw_body: Vec<u8>,
) -> Result<Response> {
    if !client.orders(RequestKind::OrchestratorRawPost) {
        anyhow::bail!(
            "the profile has no raw orchestrator POST header order (`orchestrator_raw_post`)"
        );
    }
    post_body(
        client,
        RequestKind::OrchestratorRawPost,
        page,
        page.as_str(),
        post_url,
        cf_chl,
        raw_body,
    )
    .await
    .context("sending the orchestrator raw POST")
}

/// Submits a URL-encoded form as a navigation from `referer` to `action`.
///
/// Redirects are handled here rather than by the transport so a 307/308 can never repost the
/// clearance body to another origin. At most five same-origin, non-downgrade redirects are
/// followed; 301/302/303 use the browser's POST-to-GET behavior and 307/308 retain the body.
pub async fn submit_form(
    client: &BrowserClient,
    referer: &Url,
    action: &Url,
    fields: &[(String, String)],
) -> Result<PageDocument> {
    ensure!(
        matches!(action.scheme(), "http" | "https")
            && action.username().is_empty()
            && action.password().is_none(),
        "clearance form requires an HTTP(S) action URL without userinfo"
    );
    let body = Serializer::new(String::new()).extend_pairs(fields).finish();
    let mut body = Some(body);
    let mut url = action.clone();
    let origin = referer.origin().ascii_serialization();
    let mut redirects = 0;
    loop {
        let length = body.as_ref().map(|body| body.len().to_string());
        let site = if url.origin() == referer.origin() {
            "same-origin"
        } else {
            "cross-site"
        };
        let request = match body.as_ref() {
            Some(body) => client.http.post(url.as_str()).body(body.clone()),
            None => client.http.get(url.as_str()),
        };
        let request = decode::preserve_encoding(request).redirect(Policy::none());
        let supplied = [
            ("content-length", length.as_deref()),
            ("origin", Some(origin.as_str())),
            ("sec-fetch-site", Some(site)),
            ("referer", Some(referer.as_str())),
        ];
        let response = client
            .send(request, RequestKind::Form, &supplied)
            .await
            .context("submitting the form")?;
        let status = response.status();
        if matches!(status.as_u16(), 301..=303 | 307..=308)
            && let Some(location) = response.headers().get(LOCATION)
        {
            ensure!(redirects < 5, "clearance form exceeded 5 redirects");
            let next = form_redirect_url(&url, location.to_str()?)?;
            if matches!(status.as_u16(), 301..=303) {
                body = None;
            }
            url = next;
            redirects += 1;
            continue;
        }
        return PageDocument::read(response).await;
    }
}

fn form_redirect_url(current: &Url, location: &str) -> Result<Url> {
    let next = current
        .join(location)
        .context("resolving the form redirect")?;
    ensure!(
        matches!(next.scheme(), "http" | "https"),
        "clearance form redirect requires an HTTP(S) URL"
    );
    ensure!(
        next.username().is_empty() && next.password().is_none(),
        "clearance form redirect contains userinfo"
    );
    ensure!(
        !(current.scheme() == "https" && next.scheme() == "http"),
        "clearance form redirect is an HTTPS downgrade"
    );
    ensure!(
        next.origin() == current.origin(),
        "clearance form redirect is cross-origin"
    );
    Ok(next)
}

/// How a page loads a script from another site.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ScriptLoad {
    /// A classic `<script src>`.
    Classic,
    /// An anonymous cross-origin script request. Sends no cookies and reports no storage
    /// access.
    Anonymous,
}

/// Loads a cross-origin script into `page`, using the page policy's `referer` as for the widget
/// loader.
pub async fn fetch_script(
    client: &BrowserClient,
    url: &Url,
    load: ScriptLoad,
    page: &Url,
    referer: Option<&str>,
) -> Result<Response> {
    let origin = page.origin().ascii_serialization();
    let (kind, supplied): (RequestKind, &[(&str, Option<&str>)]) = match load {
        ScriptLoad::Classic => (RequestKind::Script, &[("referer", referer)]),
        ScriptLoad::Anonymous => (
            RequestKind::CorsScript,
            &[("origin", Some(origin.as_str())), ("referer", referer)],
        ),
    };
    // Follow the redirect manually when the browser uses a separate header order for redirected
    // scripts.
    let reorders_redirect = client.orders(RequestKind::ScriptRedirect);
    let mut request = decode::preserve_encoding(client.http.get(url.as_str()));
    if matches!(load, ScriptLoad::Anonymous) {
        request = request.cookie_provider(Jar::default());
    }
    if reorders_redirect {
        request = request.redirect(Policy::none());
    }
    let response = client.send(request, kind, supplied).await?;
    if !reorders_redirect || !response.status().is_redirection() {
        return Ok(response.error_for_status()?);
    }
    let location = response
        .headers()
        .get(LOCATION)
        .context("the loader's redirect has no location")?;
    let target = url.join(location.to_str()?)?;
    let redirected = match load {
        ScriptLoad::Classic => RequestKind::ScriptRedirect,
        // No redirected CORS load has been observed, so preserve its original order.
        ScriptLoad::Anonymous => kind,
    };
    let mut request = decode::preserve_encoding(client.http.get(target.as_str()));
    if matches!(load, ScriptLoad::Anonymous) {
        request = request.cookie_provider(Jar::default());
    }
    Ok(client
        .send(request, redirected, supplied)
        .await?
        .error_for_status()?)
}

/// The iframe's XHR of a challenge's encoded body to `post_url`. The response
/// is returned intact, so callers can read Cloudflare's error body too.
pub async fn post_challenge(
    client: &BrowserClient,
    iframe: &Iframe,
    post_url: &Url,
    cf_chl: &str,
    encoded_body: Vec<u8>,
) -> Result<Response> {
    let referer = iframe_referrer(client, iframe);
    post_body(
        client,
        RequestKind::ChallengePost,
        &iframe.url,
        &referer,
        post_url,
        cf_chl,
        encoded_body,
    )
    .await
    .context("sending the challenge POST")
}

/// Loads an image in the iframe document as an `<img>` element would.
pub async fn fetch_image(client: &BrowserClient, iframe: &Iframe, url: &Url) -> Result<Response> {
    let request = decode::preserve_encoding(client.http.get(url.as_str()));
    let referer = iframe_referrer(client, iframe);
    let supplied = [("referer", Some(referer.as_str()))];
    client
        .send(request, RequestKind::Image, &supplied)
        .await
        .context("loading a challenge image")
}

/// Returns the iframe request's referrer. WebKit exposes only the iframe URL's origin.
fn iframe_referrer(client: &BrowserClient, iframe: &Iframe) -> String {
    match client.engine {
        Engine::Chromium => iframe.url.to_string(),
        Engine::WebKit => referrer::origin_referrer(&iframe.url),
    }
}

/// Worker fetch options that affect request headers and cookies.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FetchOptions {
    /// `{cache: "no-cache"}`: revalidate whatever the cache holds.
    NoCache,
    /// `{cache: "no-store", credentials: "omit"}`: bypasses the cache, sends no cookies, and
    /// ignores response cookies.
    NoStoreWithoutCredentials,
}

/// Fetches from an iframe worker using its `fetch` options. Worker requests send neither a
/// referrer nor client hints.
pub async fn fetch_from_worker(
    client: &BrowserClient,
    iframe: &Iframe,
    url: &Url,
    options: FetchOptions,
) -> Result<Response> {
    let site = if url.origin() == iframe.url.origin() {
        "same-origin"
    } else {
        "same-site"
    };
    let mut request = client.http.get(url.as_str());
    let kind = match options {
        FetchOptions::NoCache => RequestKind::WorkerFetch,
        FetchOptions::NoStoreWithoutCredentials => {
            request = request.cookie_provider(Jar::default());
            RequestKind::WorkerFetchWithoutCredentials
        }
    };
    let supplied = [("sec-fetch-site", Some(site))];
    client
        .send(request, kind, &supplied)
        .await
        .context("fetching from the challenge worker")
}

/// Opens the iframe's WebSocket to `url`. Omits extension offers because the client cannot
/// decompress messages.
pub async fn open_websocket(
    client: &BrowserClient,
    iframe: &Iframe,
    url: &Url,
) -> Result<WebSocket> {
    let origin = iframe.url.origin().ascii_serialization();
    client
        .websocket(url, &[("origin", Some(&origin))])
        .await
        .context("opening the iframe's WebSocket")
}

#[cfg(test)]
mod tests {
    use std::io::{BufRead, BufReader, Read, Write};
    use std::net::{SocketAddr, TcpListener, TcpStream};
    use std::sync::Arc;
    use std::thread::{self, JoinHandle};
    use std::time::Duration;

    use wreq::Client;
    use wreq::header::{HeaderMap, HeaderValue, USER_AGENT};

    use super::*;
    use crate::http::Requests;

    /// A request the test server received.
    struct Received {
        /// The request line and headers, each ending in CRLF.
        head: String,
        body: Vec<u8>,
    }

    /// Returns the value of the first header with the given name (case-insensitive), if present.
    fn header_value<'head>(head: &'head str, name: &str) -> Option<&'head str> {
        head.lines()
            .filter_map(|line| line.split_once(':'))
            .find(|(n, _)| n.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.trim())
    }

    fn read_request(stream: &mut TcpStream) -> Received {
        let mut reader = BufReader::new(stream);
        let mut head = String::new();
        while !head.ends_with("\r\n\r\n") {
            let read = reader.read_line(&mut head).unwrap();
            assert_ne!(read, 0, "the client closed the connection mid-request");
        }
        // Leave off the blank line that ends the head.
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

    /// Serves each of `responses` on its own loopback connection. Returns the address and a
    /// thread that returns the requests it received.
    fn serve(responses: Vec<Vec<u8>>) -> (SocketAddr, JoinHandle<Vec<Received>>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let server = thread::spawn(move || {
            let mut received = Vec::with_capacity(responses.len());
            for response in responses {
                let (mut stream, _) = listener.accept().unwrap();
                // Fail the test if a request stalls instead of waiting indefinitely.
                stream
                    .set_read_timeout(Some(Duration::from_secs(5)))
                    .unwrap();
                received.push(read_request(&mut stream));
                stream.write_all(&response).unwrap();
            }
            received
        });
        (address, server)
    }

    #[tokio::test]
    async fn orchestrator_body_may_outlive_the_default_client_timeout() {
        const BODY: &str = "window._cf_chl_opt = {};";

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let server = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            stream
                .set_read_timeout(Some(Duration::from_secs(5)))
                .unwrap();
            read_request(&mut stream);

            let head = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                BODY.len()
            );
            stream.write_all(head.as_bytes()).unwrap();
            stream.write_all(&BODY.as_bytes()[..1]).unwrap();
            stream.flush().unwrap();
            thread::sleep(Duration::from_secs(31));
            let _ = stream.write_all(&BODY.as_bytes()[1..]);
        });

        let client = BrowserClient::from_http(
            Client::builder()
                .timeout(Duration::from_secs(30))
                .build()
                .unwrap(),
        );
        let url = Url::parse(&format!("http://{address}/orchestrator.js")).unwrap();

        let result = fetch_orchestrator(&client, &url, &url).await;
        server.join().unwrap();
        assert_eq!(result.unwrap(), BODY);
    }

    #[tokio::test]
    async fn cleared_get_reuses_cookies_and_returns_the_final_response() {
        let (address, server) = serve(vec![
            b"HTTP/1.1 302 Found\r\nLocation: /final\r\nSet-Cookie: cf_clearance=secret; Path=/\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_vec(),
            b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nX-Test: present\r\nContent-Length: 5\r\nConnection: close\r\n\r\nfinal".to_vec(),
        ]);
        let client =
            BrowserClient::from_http(Client::builder().cookie_store(true).build().unwrap());
        let start = Url::parse(&format!("http://{address}/start")).unwrap();
        let response = get(&client, &start).await.unwrap();
        let received = server.join().unwrap();
        assert_eq!(response.status.as_u16(), 200);
        assert_eq!(
            response.url.as_str(),
            format!("http://{address}/final"),
            "status={}, requests={:?}",
            response.status,
            received
                .iter()
                .map(|request| &request.head)
                .collect::<Vec<_>>()
        );
        assert_eq!(response.body, b"final");
        assert_eq!(
            response.headers[0],
            ("content-type".into(), "text/plain".into())
        );
        assert!(
            received[1]
                .head
                .to_ascii_lowercase()
                .contains("cookie: cf_clearance=secret\r\n"),
            "{}",
            received[1].head
        );
    }

    #[tokio::test]
    async fn cleared_get_does_not_follow_cross_origin_redirects() {
        let (address, server) = serve(vec![
            b"HTTP/1.1 302 Found\r\nLocation: https://user:proxy-secret@example.com/secret\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_vec(),
        ]);
        let client = BrowserClient::from_http(Client::new());
        let start = Url::parse(&format!("http://{address}/start")).unwrap();
        let error = get(&client, &start).await.unwrap_err();
        assert!(error.to_string().contains("userinfo"));
        server.join().unwrap();

        let (address, server) = serve(vec![
            b"HTTP/1.1 302 Found\r\nLocation: https://example.com/secret\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_vec(),
        ]);
        let start = Url::parse(&format!("http://{address}/start")).unwrap();
        let response = get(&client, &start).await.unwrap();
        assert_eq!(response.status.as_u16(), 302);
        assert_eq!(response.url, start);
        server.join().unwrap();
    }

    #[test]
    fn cleared_get_initial_url_must_share_the_clearance_page_origin() {
        let page = Url::parse("https://example.com/private?token=secret").unwrap();
        let same_origin = Url::parse("https://example.com/other").unwrap();
        assert!(validate_cleared_origin(&page, &same_origin).is_ok());
        let cross_origin = Url::parse("https://attacker.example/collect").unwrap();
        let error = validate_cleared_origin(&page, &cross_origin).unwrap_err();
        assert!(error.to_string().contains("same origin"), "{error}");
        assert!(!error.to_string().contains("token=secret"), "{error}");
    }

    #[test]
    fn get_response_debug_hides_body_headers_and_url_secrets() {
        let response = GetResponse {
            url: Url::parse("https://user:proxy-secret@example.com/private?token=secret").unwrap(),
            status: StatusCode::OK,
            headers: vec![("set-cookie".into(), "session=secret".into())],
            body: b"body-secret".to_vec(),
        };
        let debug = format!("{response:?}");
        assert!(debug.contains("https://example.com"));
        for secret in [
            "user",
            "proxy-secret",
            "private",
            "token",
            "session",
            "body-secret",
        ] {
            assert!(!debug.contains(secret), "{debug}");
        }
    }

    #[test]
    fn page_document_debug_shows_only_origin_status_and_html_length() {
        let html = "html-body-secret";
        let document = PageDocument::new(
            Url::parse("https://alice:pass@example.com/private/path?token=query-secret").unwrap(),
            StatusCode::FORBIDDEN,
            html.to_owned(),
            Some("no-referrer"),
        );

        let debug = format!("{document:?}");
        assert_eq!(
            debug,
            format!(
                "PageDocument {{ origin: \"https://example.com\", status: 403, html_bytes: {} }}",
                html.len()
            )
        );
        for secret in ["alice", "pass", "private", "query-secret", html] {
            assert!(!debug.contains(secret), "{debug}");
        }
    }

    #[tokio::test]
    async fn iframe_fetch_preserves_compressed_sizes_and_server_timing() {
        let html = "<html><script>window._cf_chl_opt = {};</script></html>";
        let compressed = decode::encode_body(html.as_bytes(), "gzip").unwrap();
        let encoded_length = compressed.len();
        let mut response = format!("HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\nContent-Length: {}\r\nServer-Timing: session;dur={}\r\nConnection: close\r\n\r\n", encoded_length, html.len()).into_bytes();
        response.extend_from_slice(&compressed);
        let (address, server) = serve(vec![response]);
        let client = BrowserClient::from_http(Client::builder().gzip(true).build().unwrap());
        let iframe = fetch_iframe(
            &client,
            Url::parse(&format!("http://{address}/iframe")).unwrap(),
            None,
        )
        .await
        .unwrap();
        server.join().unwrap();
        assert_eq!(iframe.html, html);
        assert_eq!(iframe.navigation.encoded_bytes, encoded_length as u64);
        assert_eq!(iframe.navigation.decoded_bytes, html.len() as u64);
        assert_eq!(
            iframe.navigation.server_timing,
            [("session".into(), html.len() as f64)]
        );
    }

    /// Runs widget requests against a loopback server. Returns its address and lowercase
    /// request headers. The WebKit case matches captured Safari traffic: the loader redirects,
    /// and the page sends its origin as referrer when no policy is specified.
    async fn flow(client: &BrowserClient) -> (SocketAddr, Vec<String>) {
        let webkit = client.engine == Engine::WebKit;
        let body = "<script>window._cf_chl_opt = {};</script>";
        let ok = format!(
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        );
        let mut responses = vec![ok.into_bytes(); 6];
        if webkit {
            let redirect =
                b"HTTP/1.1 302 Found\r\nLocation: /b/api.js\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
            responses.insert(1, redirect.to_vec());
        }
        let (address, server) = serve(responses);
        let page = Url::parse(&format!("http://{address}/page")).unwrap();
        let origin = format!("http://{address}/");
        let referer = webkit.then_some(origin.as_str());
        navigate(client, &page).await.unwrap();
        let script = page.join("/api.js").unwrap();
        fetch_script(client, &script, ScriptLoad::Classic, &page, referer)
            .await
            .unwrap();
        let iframe = fetch_iframe(client, page.join("/iframe").unwrap(), referer)
            .await
            .unwrap();
        let url = iframe.url.join("/resource").unwrap();
        post_challenge(client, &iframe, &url, "token", b"body".to_vec())
            .await
            .unwrap();
        fetch_image(client, &iframe, &url).await.unwrap();
        fetch_from_worker(client, &iframe, &url, FetchOptions::NoCache)
            .await
            .unwrap();
        let heads: Vec<String> = server
            .join()
            .unwrap()
            .into_iter()
            .map(|request| request.head.to_ascii_lowercase())
            .collect();
        (address, heads)
    }

    /// Lists header names from `heads` in order, excluding `host` and separating names with
    /// spaces.
    fn header_names(heads: &[String]) -> Vec<String> {
        let mut sent = Vec::new();
        for head in heads {
            let names: Vec<&str> = head
                .lines()
                .skip(1)
                .map(|line| line.split(':').next().unwrap())
                .filter(|name| *name != "host")
                .collect();
            sent.push(names.join(" "));
        }
        sent
    }

    /// Expected header order from the tracked iOS Safari 26.6 profile, verified against
    /// captchatest proxy traffic. Includes Safari's separate redirected-loader order.
    #[tokio::test]
    async fn webkit_requests_send_safaris_headers_in_its_order() {
        let mut client = BrowserClient::from_http_and_requests(
            Client::new(),
            Requests::from_profile(include_str!("../../profiles/safari-26-ios.json")),
            Engine::WebKit,
        );
        client.own = HeaderMap::from_iter([(USER_AGENT, HeaderValue::from_static("Mozilla/5.0"))]);
        let (address, heads) = flow(&client).await;
        let loaded = "sec-fetch-dest user-agent accept referer sec-fetch-site sec-fetch-mode \
                      accept-language priority accept-encoding";
        let expected = [
            "sec-fetch-dest user-agent accept sec-fetch-site sec-fetch-mode accept-language \
             priority accept-encoding",
            loaded,
            "accept sec-fetch-site priority sec-fetch-mode user-agent accept-language \
             sec-fetch-dest referer accept-encoding",
            loaded,
            "accept content-type sec-fetch-site origin cf-chl content-length sec-fetch-mode \
             user-agent referer sec-fetch-dest cf-chl-ra accept-language priority \
             accept-encoding",
            loaded,
            "sec-fetch-dest user-agent accept sec-fetch-site cache-control sec-fetch-mode \
             accept-language priority accept-encoding",
        ];
        assert!(heads[2].starts_with("get /b/api.js "), "{}", heads[2]);
        for head in &heads[4..6] {
            assert!(
                head.contains(&format!("referer: http://{address}/\r\n")),
                "inside the iframe, only its origin is the referrer: {head}"
            );
        }
        assert_eq!(header_names(&heads), expected);
    }

    #[tokio::test]
    async fn anonymous_script_load_uses_an_empty_jar_without_losing_cors_headers() {
        let responses = [
            b"HTTP/1.1 200 OK\r\nSet-Cookie: shared=kept; Path=/\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_vec(),
            b"HTTP/1.1 302 Found\r\nLocation: /anonymous-final\r\nSet-Cookie: redirect=dropped; Path=/\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_vec(),
            b"HTTP/1.1 200 OK\r\nSet-Cookie: response=dropped; Path=/\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_vec(),
            b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_vec(),
        ];
        let (address, server) = serve(responses.into());
        let client =
            BrowserClient::from_http(Client::builder().cookie_store(true).build().unwrap());
        let page = Url::parse(&format!("http://{address}/page?from=referer")).unwrap();
        client
            .http
            .get(page.join("/seed").unwrap().as_str())
            .send()
            .await
            .unwrap();

        fetch_script(
            &client,
            &page.join("/anonymous").unwrap(),
            ScriptLoad::Anonymous,
            &page,
            Some(page.as_str()),
        )
        .await
        .unwrap();
        fetch_script(
            &client,
            &page.join("/named").unwrap(),
            ScriptLoad::Classic,
            &page,
            Some(page.as_str()),
        )
        .await
        .unwrap();

        let received = server.join().unwrap();
        for request in &received[1..3] {
            let head = request.head.to_ascii_lowercase();
            assert!(!head.contains("cookie:"), "{head}");
            assert!(
                head.contains(&format!("origin: http://{address}\r\n")),
                "{head}"
            );
            assert!(head.contains("sec-fetch-mode: cors\r\n"), "{head}");
            assert!(head.contains("sec-fetch-dest: script\r\n"), "{head}");
        }
        let named = received[3].head.to_ascii_lowercase();
        assert!(
            named.contains(&format!("referer: http://{address}/page?from=referer\r\n")),
            "{named}"
        );
        assert!(named.contains("cookie: shared=kept"), "{named}");
        assert!(!named.contains("redirect=dropped"), "{named}");
        assert!(!named.contains("response=dropped"), "{named}");
        assert!(!named.contains("origin:"), "{named}");
    }

    #[tokio::test]
    async fn worker_fetches_that_omit_credentials_neither_send_nor_keep_cookies() {
        let responses = ["session=kept", "omitted=dropped", "later=1"].map(|cookie| {
            format!("HTTP/1.1 200 OK\r\nSet-Cookie: {cookie}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n").into_bytes()
        });
        let (address, server) = serve(responses.into());
        let client =
            BrowserClient::from_http(Client::builder().cookie_store(true).build().unwrap());
        let iframe = Iframe {
            url: Url::parse(&format!("http://{address}/iframe")).unwrap(),
            html: String::new(),
            navigation: ResponseMetrics::default(),
        };
        let url = iframe.url.join("/fetch").unwrap();
        // Set a same-origin cookie to check whether worker fetches send it.
        client.http.get(iframe.url.as_str()).send().await.unwrap();
        let without_credentials = FetchOptions::NoStoreWithoutCredentials;
        for options in [without_credentials, FetchOptions::NoCache] {
            fetch_from_worker(&client, &iframe, &url, options)
                .await
                .unwrap();
        }
        let received = server.join().unwrap();
        let omitted = received[1].head.to_ascii_lowercase();
        let included = received[2].head.to_ascii_lowercase();
        assert!(!omitted.contains("cookie:"), "{omitted}");
        assert!(included.contains("cookie: session=kept"), "{included}");
        assert!(!included.contains("omitted=dropped"), "{included}");
    }

    #[tokio::test]
    async fn sends_encoded_bytes_and_session_headers_without_following_redirects() {
        let (address, server) = serve(vec![
            b"HTTP/1.1 302 Found\r\nLocation: /unexpected\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_vec(),
        ]);
        let iframe = Iframe {
            url: Url::parse(&format!("http://{address}/iframe?lang=auto")).unwrap(),
            html: String::new(),
            navigation: ResponseMetrics::default(),
        };
        let client = BrowserClient::from_http(Client::new());
        let response = post_challenge(
            &client,
            &iframe,
            &iframe.url.join("/fo/build/ray/token").unwrap(),
            "token",
            b"abc+$-123".to_vec(),
        )
        .await
        .unwrap();
        assert_eq!(response.status().as_u16(), 302);
        let Received { head, body } = server.join().unwrap().remove(0);
        assert_eq!(body, b"abc+$-123");
        let headers = head.to_ascii_lowercase();
        for expected in [
            "content-type: text/plain;charset=utf-8",
            "cf-chl: token",
            "cf-chl-ra: 0",
            "content-length: 9",
            "sec-fetch-site: same-origin",
        ] {
            assert!(headers.contains(expected), "missing {expected}: {headers}");
        }
        // WebKit sends only the iframe's origin.
        assert!(headers.contains(&format!("referer: http://{address}/\r\n")));
    }

    #[tokio::test]
    async fn form_redirects_follow_normal_same_origin_method_semantics() {
        let (address, server) = serve(vec![
            b"HTTP/1.1 307 Temporary Redirect\r\nLocation: /repeat\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_vec(),
            b"HTTP/1.1 303 See Other\r\nLocation: /cleared\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_vec(),
            b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: 7\r\nConnection: close\r\n\r\ncleared".to_vec(),
        ]);
        let client = BrowserClient::from_http(Client::new());
        let referer = Url::parse(&format!("http://{address}/page")).unwrap();
        let action = referer.join("/submit").unwrap();
        let document = submit_form(
            &client,
            &referer,
            &action,
            &[("token".into(), "secret".into())],
        )
        .await
        .unwrap();
        assert_eq!(document.url, referer.join("/cleared").unwrap());
        assert_eq!(document.html, "cleared");
        let received = server.join().unwrap();
        assert!(received[0].head.starts_with("POST /submit "));
        assert!(received[1].head.starts_with("POST /repeat "));
        assert!(received[2].head.starts_with("GET /cleared "));
        assert_eq!(received[0].body, b"token=secret");
        assert_eq!(received[1].body, b"token=secret");
        assert_eq!(received[2].body, b"");
        let redirected_get = received[2].head.to_ascii_lowercase();
        assert!(
            !redirected_get.contains("content-type:"),
            "{redirected_get}"
        );
        assert!(
            !redirected_get.contains("content-length:"),
            "{redirected_get}"
        );
    }

    #[tokio::test]
    async fn form_307_never_reposts_its_body_to_another_origin() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let foreign = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let foreign_address = foreign.local_addr().unwrap();
        let foreign_server = tokio::spawn(async move {
            let accepted = tokio::time::timeout(Duration::from_millis(250), foreign.accept()).await;
            let Ok(Ok((mut stream, _))) = accepted else {
                return None;
            };
            let mut request = vec![0; 8192];
            let read = stream.read(&mut request).await.unwrap();
            request.truncate(read);
            stream
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
                .await
                .unwrap();
            Some(request)
        });
        let (address, server) = serve(vec![format!(
            "HTTP/1.1 307 Temporary Redirect\r\nLocation: http://{foreign_address}/collect\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
        ).into_bytes()]);
        let client = BrowserClient::from_http(Client::new());
        let referer = Url::parse(&format!("http://{address}/page")).unwrap();
        let error = submit_form(
            &client,
            &referer,
            &referer.join("/submit").unwrap(),
            &[("token".into(), "secret".into())],
        )
        .await
        .unwrap_err();
        assert!(error.to_string().contains("cross-origin"), "{error:#}");
        server.join().unwrap();
        let foreign_request = foreign_server.await.unwrap();
        assert!(
            foreign_request.is_none(),
            "the foreign origin received the form body"
        );
    }

    #[test]
    fn form_redirects_reject_userinfo_downgrades_and_cross_origins() {
        let current = Url::parse("https://example.com/submit").unwrap();
        for (location, expected) in [
            ("https://user:proxy-secret@example.com/next", "userinfo"),
            ("http://example.com/next", "downgrade"),
            ("https://other.example/next", "cross-origin"),
            ("file:///tmp/next", "HTTP(S)"),
        ] {
            let error = form_redirect_url(&current, location).unwrap_err();
            assert!(
                error.to_string().contains(expected),
                "{location}: {error:#}"
            );
        }
        assert_eq!(
            form_redirect_url(&current, "/next").unwrap().as_str(),
            "https://example.com/next"
        );
    }

    #[tokio::test]
    async fn form_follows_at_most_five_redirects() {
        let redirect = b"HTTP/1.1 303 See Other\r\nLocation: /next\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_vec();
        let (address, server) = serve(vec![redirect; 6]);
        let client = BrowserClient::from_http(Client::new());
        let referer = Url::parse(&format!("http://{address}/page")).unwrap();
        let error = submit_form(&client, &referer, &referer.join("/submit").unwrap(), &[])
            .await
            .unwrap_err();
        assert!(error.to_string().contains("5 redirects"), "{error:#}");
        assert_eq!(server.join().unwrap().len(), 6);
    }

    /// Creates a `BrowserClient` whose Profile uses `application/octet-stream` for both
    /// `ChallengePost` and `OrchestratorPost`, with all other headers matching the default
    /// Safari profile.
    fn binary_client() -> BrowserClient {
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
        BrowserClient::from_http_and_requests(Client::new(), requests, Engine::WebKit)
    }

    #[test]
    fn challenge_body_uses_binary_defaults_to_false_for_text_profiles() {
        let client = BrowserClient::from_http(Client::new());
        // The default Safari profile uses text/plain for both POST kinds.
        assert!(!challenge_body_uses_binary(&client, false));
        assert!(!challenge_body_uses_binary(&client, true));
    }

    #[test]
    fn challenge_body_uses_binary_returns_true_for_binary_profile() {
        let client = binary_client();
        assert!(challenge_body_uses_binary(&client, false));
        assert!(challenge_body_uses_binary(&client, true));
    }

    #[test]
    fn challenge_body_uses_binary_accepts_parameters_and_case() {
        // Build a profile with parameters and mixed case.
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
                        "content-type: Application/Octet-Stream; charset=binary".to_owned(),
                    );
                }
            }
        }
        let requests: Requests = serde_json::from_value(profile["transport"]["requests"].clone())
            .expect("binary profile requests are valid");
        let client = BrowserClient::from_http_and_requests(Client::new(), requests, Engine::WebKit);
        assert!(challenge_body_uses_binary(&client, false));
        assert!(challenge_body_uses_binary(&client, true));
    }

    #[test]
    fn challenge_body_uses_binary_rejects_similar_mime_types() {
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
                        "content-type: application/octet-stream-evil".to_owned(),
                    );
                }
            }
        }
        let requests: Requests = serde_json::from_value(profile["transport"]["requests"].clone())
            .expect("binary profile requests are valid");
        let client = BrowserClient::from_http_and_requests(Client::new(), requests, Engine::WebKit);
        assert!(!challenge_body_uses_binary(&client, false));
        assert!(!challenge_body_uses_binary(&client, true));
    }

    #[tokio::test]
    async fn post_challenge_sends_exact_raw_bytes_with_matching_content_length() {
        let (address, server) = serve(vec![
            b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_vec(),
        ]);
        let iframe = Iframe {
            url: Url::parse(&format!("http://{address}/iframe")).unwrap(),
            html: String::new(),
            navigation: ResponseMetrics::default(),
        };
        let client = BrowserClient::from_http(Client::new());
        let raw_bytes: Vec<u8> = vec![0x00, 0x01, 0xFF, 0xFE, 0x80, 0x7F, 0x0A, 0x0D];
        let expected_len = raw_bytes.len();
        let response = post_challenge(
            &client,
            &iframe,
            &iframe.url.join("/fo/build/ray/token").unwrap(),
            "token",
            raw_bytes.clone(),
        )
        .await
        .unwrap();
        assert_eq!(response.status().as_u16(), 200);
        let Received { head, body } = server.join().unwrap().remove(0);
        // The body must be exact raw bytes, not a lossy UTF-8 conversion.
        assert_eq!(body, raw_bytes);
        let content_length =
            header_value(&head, "content-length").expect("Content-Length header must be present");
        assert_eq!(
            content_length,
            expected_len.to_string(),
            "Content-Length must exactly match raw byte count"
        );
    }

    #[tokio::test]
    async fn post_orchestrator_sends_exact_raw_bytes_with_matching_content_length() {
        let (address, server) = serve(vec![
            b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_vec(),
        ]);
        let client = BrowserClient::from_http(Client::new());
        let page = Url::parse(&format!("http://{address}/page")).unwrap();
        let raw_bytes: Vec<u8> = vec![0xDE, 0xAD, 0xBE, 0xEF, 0x00, 0xFF];
        let expected_len = raw_bytes.len();
        let response = post_orchestrator(
            &client,
            &page,
            &page.join("/fo/build/ray/token").unwrap(),
            "token",
            raw_bytes.clone(),
        )
        .await
        .unwrap();
        assert_eq!(response.status().as_u16(), 200);
        let Received { head, body } = server.join().unwrap().remove(0);
        assert_eq!(body, raw_bytes);
        let content_length =
            header_value(&head, "content-length").expect("Content-Length header must be present");
        assert_eq!(
            content_length,
            expected_len.to_string(),
            "Content-Length must exactly match raw byte count"
        );
    }

    #[tokio::test]
    async fn live13_orchestrator_sends_raw_envelope_as_exact_octet_stream() {
        let (address, server) = serve(vec![
            b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_vec(),
        ]);
        let client = Arc::new(BrowserClient::from_http(Client::new()));
        let page = Url::parse(&format!("http://{address}/page")).unwrap();
        let encoded = crate::challenge::program::EncodedBody::from_parts(
            "legacy-base64-text".to_owned(),
            vec![0x00, 0xFF, 0x80, 0x01, 0xDE, 0xAD],
        );
        let bytes = crate::session::Channel::select_bytes(
            &client,
            &crate::session::Origin::Page(&page),
            crate::Stage::Orchestrator,
            &encoded,
        );
        let response = post_orchestrator_raw(
            &client,
            &page,
            &page.join("/fo/build/ray/token").unwrap(),
            "token",
            bytes,
        )
        .await
        .unwrap();
        assert_eq!(response.status().as_u16(), 200);
        let Received { head, body } = server.join().unwrap().remove(0);
        assert_eq!(body, [0x00, 0xFF, 0x80, 0x01, 0xDE, 0xAD]);
        assert_eq!(
            header_value(&head, "content-type"),
            Some("application/octet-stream")
        );
        assert_eq!(header_value(&head, "content-length"), Some("6"));
    }

    #[tokio::test]
    async fn post_challenge_legacy_text_body_preserves_byte_for_byte_behavior() {
        let (address, server) = serve(vec![
            b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_vec(),
        ]);
        let iframe = Iframe {
            url: Url::parse(&format!("http://{address}/iframe")).unwrap(),
            html: String::new(),
            navigation: ResponseMetrics::default(),
        };
        let client = BrowserClient::from_http(Client::new());
        let text_body = "abc+$-123";
        let response = post_challenge(
            &client,
            &iframe,
            &iframe.url.join("/fo/build/ray/token").unwrap(),
            "token",
            text_body.as_bytes().to_vec(),
        )
        .await
        .unwrap();
        assert_eq!(response.status().as_u16(), 200);
        let Received { head, body } = server.join().unwrap().remove(0);
        assert_eq!(body, text_body.as_bytes());
        let content_type =
            header_value(&head, "content-type").expect("Content-Type header must be present");
        assert_eq!(
            content_type, "text/plain;charset=UTF-8",
            "legacy text Content-Type must be preserved"
        );
        let content_length =
            header_value(&head, "content-length").expect("Content-Length header must be present");
        assert_eq!(
            content_length,
            text_body.len().to_string(),
            "Content-Length must exactly match text byte count"
        );
    }
}
