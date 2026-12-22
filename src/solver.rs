//! Entry points for solving Turnstile widgets and clearing Cloudflare challenge pages with a
//! [`Browser`]. Each solve owns its client, cookie jar, connections, and proxy settings until
//! it ends. Solves can run concurrently.

use std::sync::Arc;

use url::Url;
use wreq::StatusCode;

use crate::browser::Browser;
use crate::embedding_page::page::Widget;
use crate::error::Error;
use crate::http::{BrowserClient, PageDocument};
use crate::performance_clock;
use crate::resource_timing::LoadTiming;
use crate::session::{self, Clearance, Discard, Expect, Outcome, Sink};

/// How one solve reaches the network, and where its diagnostics go.
#[derive(Clone, Default)]
pub struct Options {
    /// An `http://`, `https://`, `socks5://`, or `socks5h://` proxy for every request.
    pub proxy: Option<String>,
    /// A PEM certificate to trust instead of the built-in roots, such as a recording proxy's CA.
    pub trusted_root: Option<Vec<u8>>,
    /// Destination for artifacts and progress messages. Both are discarded if absent.
    pub sink: Option<Arc<dyn Sink>>,
}

/// A Turnstile widget to solve, and the page it is on.
///
/// The widget runs in a cross-site iframe, so the page's own cookies and session play no part.
/// What it reports about the page comes from the page's address and HTML.
#[derive(Clone)]
pub struct Turnstile {
    /// The address of the page the widget is on.
    pub url: Url,
    /// Where the page's HTML comes from.
    pub page: PageSource,
    /// Widget configuration. Uses the `.cf-turnstile` container matching its sitekey, or
    /// renders it with `turnstile.render` if no container matches. If omitted, solves the
    /// page's first container.
    pub widget: Option<Widget>,
}

impl std::fmt::Debug for Turnstile {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("Turnstile")
            .field("origin", &self.url.origin().ascii_serialization())
            .field("page", &self.page)
            .finish()
    }
}

/// Where a [`Turnstile`] solve gets its page.
#[derive(Clone)]
pub enum PageSource {
    /// Navigates to the page. A challenge page in its place fails the solve with
    /// [`Error::Challenged`].
    Navigate,
    /// The page as the caller loaded it, such as one behind a login.
    Html {
        /// The page's HTML.
        html: String,
        /// The response's `Referrer-Policy` header.
        referrer_policy: Option<String>,
    },
    /// Renders the required [`Turnstile::widget`] on a blank page at the supplied address. The
    /// widget reports this blank page rather than the site's HTML.
    Blank,
}

impl std::fmt::Debug for PageSource {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Navigate => formatter.write_str("Navigate"),
            Self::Html { html, .. } => formatter
                .debug_struct("Html")
                .field("html_bytes", &html.len())
                .finish(),
            Self::Blank => formatter.write_str("Blank"),
        }
    }
}

/// A challenge page fetched by the caller. The request must use the solve's IP address and
/// browser user agent. Clear the page before it expires.
#[derive(Clone)]
pub struct FetchedPage {
    /// The address the navigation ended at, after redirects.
    pub url: Url,
    /// The response's status. Challenge pages answer 403.
    pub status: StatusCode,
    /// The response body.
    pub html: String,
    /// The response's `Referrer-Policy` header.
    pub referrer_policy: Option<String>,
    /// The final response's `Set-Cookie` headers. Redirect responses need their source URLs;
    /// use [`Browser::clear_fetched_with_cookie_sources`] for those instead of attributing them
    /// to `url`.
    pub set_cookies: Vec<String>,
}

impl std::fmt::Debug for FetchedPage {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("FetchedPage")
            .field("origin", &self.url.origin().ascii_serialization())
            .field("html_bytes", &self.html.len())
            .field("set_cookies", &self.set_cookies.len())
            .finish()
    }
}

/// Estimated duration of a caller-supplied navigation, treated as ending when the solve starts.
const ESTIMATED_NAVIGATION_MS: u32 = 300;

/// Initial HTML for [`PageSource::Blank`], before rendering the widget.
const BLANK_PAGE: &str = "<!DOCTYPE html><html><head></head><body></body></html>";

impl Browser {
    /// Solves the specified Turnstile widget and returns its token.
    pub async fn solve_turnstile(
        &self,
        turnstile: Turnstile,
        options: &Options,
    ) -> Result<String, Error> {
        let Turnstile { url, page, widget } = turnstile;
        let html = match page {
            PageSource::Navigate => None,
            PageSource::Html {
                html,
                referrer_policy,
            } => Some((html, referrer_policy)),
            PageSource::Blank if widget.is_none() => {
                return Err(Error::Config(anyhow::anyhow!(
                    "a blank page renders no widget of its own; name one to render"
                )));
            }
            PageSource::Blank => Some((BLANK_PAGE.to_owned(), None)),
        };
        let start = match html {
            None => Start::Navigate(&url),
            Some((html, referrer_policy)) => Start::Fetched(FetchedPage {
                url,
                status: StatusCode::OK,
                html,
                referrer_policy,
                set_cookies: Vec::new(),
            }),
        };
        let expect = Expect::Widget(widget.as_ref());
        into_token(self.solved(start, expect, options).await?)
    }

    /// Navigates to `page` and clears the challenge page returned by the server.
    pub async fn clear(&self, page: &Url, options: &Options) -> Result<Clearance, Error> {
        self.clear_from(Start::Navigate(page), options).await
    }

    /// Clears a challenge page already fetched by the caller.
    ///
    /// [`FetchedPage::set_cookies`] contains only final-response cookies. Redirect-chain cookies
    /// require their response URLs; migrate those to [`Self::clear_fetched_with_cookie_sources`]
    /// instead of putting unattributed headers in the fetched page.
    pub async fn clear_fetched(
        &self,
        page: FetchedPage,
        options: &Options,
    ) -> Result<Clearance, Error> {
        self.clear_from(Start::Fetched(page), options).await
    }

    /// Clears a fetched page whose redirect responses also set cookies.
    ///
    /// Each `redirect_cookies` item pairs one raw `Set-Cookie` value with the URL of the response
    /// that sent it, in redirect order. This preserves host-only scope instead of reattributing
    /// every cookie to the final URL. The page's own [`FetchedPage::set_cookies`] are applied last
    /// as final-response cookies. There is no unattributed redirect-cookie input: if a source URL
    /// cannot be determined, that cookie cannot be imported.
    pub async fn clear_fetched_with_cookie_sources(
        &self,
        page: FetchedPage,
        redirect_cookies: Vec<(Url, String)>,
        options: &Options,
    ) -> Result<Clearance, Error> {
        self.clear_from(Start::FetchedWithSources(page, redirect_cookies), options)
            .await
    }

    /// Navigates to `page`, then clears a challenge page or solves the page's first Turnstile
    /// widget.
    pub async fn solve(&self, page: &Url, options: &Options) -> Result<Outcome, Error> {
        self.solved(Start::Navigate(page), Expect::Either, options)
            .await
    }

    /// Navigates to `page` and sends the first payload for `widget`. If no widget is specified,
    /// uses the challenge page's widget or the ordinary page's first widget.
    #[doc(hidden)]
    pub async fn send_first_payload(
        &self,
        page: &Url,
        widget: Option<&Widget>,
        options: &Options,
    ) -> Result<(), Error> {
        let expect = widget.map_or(Expect::Either, |widget| Expect::Widget(Some(widget)));
        let client = Arc::new(self.client(options)?);
        let sink = options.sink.as_deref().unwrap_or(&Discard);
        let (document, navigation) = open(&client, Start::Navigate(page)).await?;
        session::send_first_payload(&client, sink, document, navigation, &self.page, expect)
            .await
            .map_err(Error::classify)
    }

    /// Fetches the iframe at `iframe` and extracts its encoder and payload field map without
    /// sending anything.
    #[doc(hidden)]
    pub async fn prepare(&self, iframe: Url, options: &Options) -> Result<(), Error> {
        let client = self.client(options)?;
        let sink = options.sink.as_deref().unwrap_or(&Discard);
        session::prepare(&client, sink, iframe)
            .await
            .map_err(Error::classify)
    }

    /// Starts a fresh browser session at `start` and completes the widget specified by
    /// `expect`.
    async fn solved(
        &self,
        start: Start<'_>,
        expect: Expect<'_>,
        options: &Options,
    ) -> Result<Outcome, Error> {
        let client = Arc::new(self.client(options)?);
        let sink = options.sink.as_deref().unwrap_or(&Discard);
        let (document, navigation) = open(&client, start).await?;
        session::native(
            &client,
            sink,
            document,
            navigation,
            &self.page,
            expect,
            &self.solve,
            self.jsd_clean_frame.as_ref(),
        )
        .await
        .map_err(Error::classify)
    }

    /// Performs a GET in the exact native session that received `clearance`.
    /// No new client, cookie jar, proxy route or TLS fingerprint is substituted.
    pub async fn get_cleared(
        clearance: &Clearance,
        url: &Url,
    ) -> Result<crate::http::GetResponse, Error> {
        crate::http::validate_cleared_origin(&clearance.page.url, url).map_err(Error::Config)?;
        crate::http::get(&clearance.client, url)
            .await
            .map_err(Error::classify)
    }

    /// Performs a GET in a fresh native session with this browser's profile and `options`.
    /// Each call has a new empty cookie jar; no clearance is required or injected. Redirects
    /// retain the initial URL's origin and the usual cleared-GET body and redirect bounds.
    pub async fn get_cleared_unauthenticated(
        &self,
        url: &Url,
        options: &Options,
    ) -> Result<crate::http::GetResponse, Error> {
        let client = self.client(options)?;
        crate::http::get(&client, url)
            .await
            .map_err(Error::classify)
    }

    /// Maintenance-only egress observation in the exact session that received `clearance`.
    /// Returns only a validated IP address, never the probe response body.
    #[doc(hidden)]
    pub async fn probe_egress(clearance: &Clearance, url: &Url) -> Result<String, Error> {
        if url.scheme() != "https" || !url.username().is_empty() || url.password().is_some() {
            return Err(Error::Config(anyhow::anyhow!(
                "egress probe requires an HTTPS URL without userinfo"
            )));
        }
        let response = crate::http::get(&clearance.client, url)
            .await
            .map_err(Error::classify)?;
        if !response.status.is_success() || response.body.len() > 128 {
            return Err(Error::Config(anyhow::anyhow!(
                "egress probe returned an invalid response"
            )));
        }
        let text = String::from_utf8(response.body)
            .map_err(|_| Error::Config(anyhow::anyhow!("egress probe was not UTF-8")))?;
        let address = text.trim().parse::<std::net::IpAddr>().map_err(|_| {
            Error::Config(anyhow::anyhow!("egress probe did not return an IP address"))
        })?;
        Ok(address.to_string())
    }

    async fn clear_from(&self, start: Start<'_>, options: &Options) -> Result<Clearance, Error> {
        into_clearance(self.solved(start, Expect::ChallengePage, options).await?)
    }

    fn client(&self, options: &Options) -> Result<BrowserClient, Error> {
        self.transport
            .client(options.proxy.as_deref(), options.trusted_root.as_deref())
            .map_err(Error::Config)
    }
}

fn into_token(outcome: Outcome) -> Result<String, Error> {
    match outcome {
        Outcome::Token(token) => Ok(token),
        Outcome::Cleared(_) => Err(Error::Unsupported(anyhow::anyhow!(
            "a widget solve returned a clearance instead of a token"
        ))),
    }
}

fn into_clearance(outcome: Outcome) -> Result<Clearance, Error> {
    match outcome {
        Outcome::Cleared(clearance) => Ok(clearance),
        Outcome::Token(_) => Err(Error::Unsupported(anyhow::anyhow!(
            "a challenge-page solve returned a token instead of a clearance"
        ))),
    }
}

enum Start<'url> {
    Navigate(&'url Url),
    Fetched(FetchedPage),
    FetchedWithSources(FetchedPage, Vec<(Url, String)>),
}

/// Loads the starting page. Uses cookies and an estimated navigation duration when the caller
/// supplied the page.
async fn open(
    client: &BrowserClient,
    start: Start<'_>,
) -> Result<(PageDocument, LoadTiming), Error> {
    let (page, redirect_cookies) = match start {
        Start::Navigate(url) => {
            return session::navigate(client, url)
                .await
                .map_err(Error::classify);
        }
        Start::Fetched(page) => (page, Vec::new()),
        Start::FetchedWithSources(page, redirect_cookies) => (page, redirect_cookies),
    };
    for (source, set_cookie) in redirect_cookies {
        client.add_cookie(&set_cookie, &source);
    }
    for set_cookie in &page.set_cookies {
        client.add_cookie(set_cookie, &page.url);
    }
    let navigation = LoadTiming {
        url: page.url.to_string(),
        started_ms: performance_clock::epoch_ms() - i64::from(ESTIMATED_NAVIGATION_MS),
        started_sub_ms: 0.0,
        duration_ms: f64::from(ESTIMATED_NAVIGATION_MS),
        waiting_ms: 0.0,
        receiving_ms: 0.0,
        body_bytes: page.html.len() as u64,
    };
    let document = PageDocument::new(
        page.url,
        page.status,
        page.html,
        page.referrer_policy.as_deref(),
    );
    Ok((document, navigation))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn turnstile_and_page_source_debug_show_only_origin_and_html_length() {
        let html = "html-body-secret";
        let source = PageSource::Html {
            html: html.to_owned(),
            referrer_policy: Some("referrer-secret".to_owned()),
        };
        let source_debug = format!("{source:?}");
        assert_eq!(
            source_debug,
            format!("Html {{ html_bytes: {} }}", html.len())
        );
        assert!(!source_debug.contains(html), "{source_debug}");
        assert!(!source_debug.contains("referrer-secret"), "{source_debug}");

        let turnstile = Turnstile {
            url: Url::parse("https://alice:pass@example.com/private/path?token=query-secret")
                .unwrap(),
            page: source,
            widget: None,
        };
        let debug = format!("{turnstile:?}");
        assert_eq!(
            debug,
            format!(
                "Turnstile {{ origin: \"https://example.com\", page: Html {{ html_bytes: {} }} }}",
                html.len()
            )
        );
        for secret in [
            "alice",
            "pass",
            "private",
            "query-secret",
            html,
            "referrer-secret",
        ] {
            assert!(!debug.contains(secret), "{debug}");
        }
        assert_eq!(format!("{:?}", PageSource::Navigate), "Navigate");
        assert_eq!(format!("{:?}", PageSource::Blank), "Blank");
    }

    #[test]
    fn fetched_page_debug_shows_only_origin_and_sizes() {
        let page = FetchedPage {
            url: Url::parse("https://alice:s3cr3t@example.com/private/path?token=url-secret")
                .unwrap(),
            status: StatusCode::FORBIDDEN,
            html: "html-body-secret".to_owned(),
            referrer_policy: Some("referrer-secret".to_owned()),
            set_cookies: vec![
                "session=cookie-secret; Path=/; HttpOnly".to_owned(),
                "other=also-secret; Path=/".to_owned(),
            ],
        };

        let html_bytes = page.html.len();
        let debug = format!("{page:?}");
        assert_eq!(
            debug,
            format!(
                "FetchedPage {{ origin: \"https://example.com\", html_bytes: {html_bytes}, set_cookies: 2 }}"
            )
        );
        for secret in [
            "alice",
            "s3cr3t",
            "private",
            "url-secret",
            "html-body-secret",
            "referrer-secret",
            "cookie-secret",
            "also-secret",
        ] {
            assert!(!debug.contains(secret), "{debug}");
        }
    }

    fn test_clearance() -> Clearance {
        let url = Url::parse("https://example.com/").unwrap();
        Clearance::new(
            "clearance-secret".to_owned(),
            Vec::new(),
            PageDocument::new(url, StatusCode::OK, "cleared".to_owned(), None),
            Arc::new(BrowserClient::from_http(wreq::Client::new())),
        )
    }

    #[test]
    fn public_widget_outcome_mismatch_is_a_typed_error() {
        assert_eq!(
            into_token(Outcome::Token("token".to_owned())).unwrap(),
            "token"
        );
        let error = into_token(Outcome::Cleared(test_clearance())).unwrap_err();
        assert!(matches!(error, Error::Unsupported(_)), "{error}");
    }

    #[test]
    fn public_clearance_outcome_mismatch_is_a_typed_error() {
        assert_eq!(
            into_clearance(Outcome::Cleared(test_clearance()))
                .unwrap()
                .clearance,
            "clearance-secret"
        );
        let error = into_clearance(Outcome::Token("token".to_owned())).unwrap_err();
        assert!(matches!(error, Error::Unsupported(_)), "{error}");
    }

    #[tokio::test]
    async fn redirect_cookies_keep_their_source_origin_and_attributes() {
        let client =
            BrowserClient::from_http(wreq::Client::builder().cookie_store(true).build().unwrap());
        let a = Url::parse("https://a.example/account/start").unwrap();
        let b = Url::parse("https://b.example/final").unwrap();
        let page = FetchedPage {
            url: b.clone(),
            status: StatusCode::OK,
            html: "<html></html>".to_owned(),
            referrer_policy: None,
            set_cookies: vec!["final=final-secret; Path=/; Secure".to_owned()],
        };
        let redirect_cookies = vec![
            (
                a.clone(),
                "session=a-secret; Path=/; HttpOnly; Secure; SameSite=Strict".to_owned(),
            ),
            (
                a.clone(),
                "domain=a-domain; Domain=a.example; Path=/; Secure".to_owned(),
            ),
            (b.clone(), "redirect=b-secret; Path=/; Secure".to_owned()),
        ];

        open(&client, Start::FetchedWithSources(page, redirect_cookies))
            .await
            .unwrap();

        let a_cookies = client.cookies(&a);
        let session = a_cookies
            .iter()
            .find(|cookie| cookie.name() == "session")
            .expect("A retains its own redirect cookie");
        assert_eq!(session.value(), "a-secret");
        assert_eq!(session.path(), Some("/"));
        assert_eq!(session.domain(), None, "the cookie remains host-only");
        assert!(session.http_only());
        assert!(session.secure());
        assert!(session.same_site_strict());
        let domain = a_cookies
            .iter()
            .find(|cookie| cookie.name() == "domain")
            .expect("A retains its Domain cookie");
        assert_eq!(domain.domain(), Some("a.example"));
        assert_eq!(domain.path(), Some("/"));
        assert!(domain.secure());
        let a_subdomain = Url::parse("https://sub.a.example/account/start").unwrap();
        let subdomain_cookies = client.cookies(&a_subdomain);
        assert!(
            !subdomain_cookies
                .iter()
                .any(|cookie| cookie.name() == "session")
        );
        assert!(
            subdomain_cookies
                .iter()
                .any(|cookie| cookie.name() == "domain")
        );

        let b_cookies = client.cookies(&b);
        assert!(
            !b_cookies
                .iter()
                .any(|cookie| matches!(cookie.name(), "session" | "domain")),
            "A's cookies must not be reattributed to B"
        );
        for name in ["redirect", "final"] {
            assert!(
                b_cookies.iter().any(|cookie| cookie.name() == name),
                "B retains its {name} cookie"
            );
        }
    }

    #[tokio::test]
    async fn unauthenticated_cleared_get_starts_each_call_with_an_empty_cookie_jar() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let mut heads = Vec::new();
            for _ in 0..2 {
                let (mut socket, _) = listener.accept().await.unwrap();
                let mut request = Vec::new();
                let mut chunk = [0; 1024];
                while !request.windows(4).any(|window| window == b"\r\n\r\n") {
                    let read = socket.read(&mut chunk).await.unwrap();
                    assert!(read > 0, "request ended before its headers");
                    request.extend_from_slice(&chunk[..read]);
                }
                heads.push(String::from_utf8(request).unwrap());
                socket
                    .write_all(
                        b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nSet-Cookie: cf_clearance=must-not-leak; Path=/\r\nSet-Cookie: session=must-not-leak; Path=/\r\nContent-Length: 5\r\nConnection: close\r\n\r\nplain",
                    )
                    .await
                    .unwrap();
            }
            heads
        });
        let url = Url::parse(&format!("http://{address}/negative-control")).unwrap();

        for _ in 0..2 {
            let response = Browser::safari()
                .get_cleared_unauthenticated(&url, &Options::default())
                .await
                .unwrap();
            assert_eq!(response.status, StatusCode::OK);
            assert_eq!(response.body, b"plain");
        }

        let heads = server.await.unwrap();
        let user_agents = heads
            .iter()
            .map(|head| {
                head.lines()
                    .find(|line| line.to_ascii_lowercase().starts_with("user-agent:"))
                    .map(str::to_owned)
                    .expect("the browser profile supplies its User-Agent")
            })
            .collect::<Vec<_>>();
        assert_eq!(user_agents[0], user_agents[1]);
        for head in &heads {
            let head = head.to_ascii_lowercase();
            assert!(!head.contains("\r\ncookie:"), "{head}");
            assert!(!head.contains("cf_clearance"), "{head}");
        }
    }

    /// Callers can share a browser and spawn its solves onto a multithreaded runtime.
    #[test]
    fn solving_is_send() {
        fn send<T: Send>(_: &T) {}
        fn solves(
            browser: &Browser,
            url: &Url,
            turnstile: Turnstile,
            page: FetchedPage,
            options: &Options,
        ) {
            send(&browser.solve(url, options));
            send(&browser.solve_turnstile(turnstile, options));
            send(&browser.clear(url, options));
            send(&browser.clear_fetched_with_cookie_sources(page.clone(), Vec::new(), options));
            send(&browser.clear_fetched(page, options));
        }
        let _ = solves;
        fn shared<T: Send + Sync>() {}
        shared::<Browser>();
    }
}
