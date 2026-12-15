use std::sync::Arc;
use std::time::UNIX_EPOCH;

use pyo3::exceptions::PyValueError;
use pyo3::prelude::*;

use crate::constants::{
    OUTCOME_CLEARED, OUTCOME_TOKEN, PAGE_BLANK, PAGE_HTML, PAGE_NAVIGATE, SAME_SITE_LAX,
    SAME_SITE_STRICT,
};
use crate::sink::PySink;
use crate::types::{
    PyClearance, PyCookie, PyFetchedPage, PyOptions, PyOutcome, PyPageDocument, PyWidget,
};

pub fn parse_url(raw: &str) -> PyResult<cfsolve::Url> {
    cfsolve::Url::parse(raw).map_err(|err| PyValueError::new_err(format!("invalid url: {err}")))
}

pub fn parse_status(code: u16) -> PyResult<cfsolve::StatusCode> {
    cfsolve::StatusCode::from_u16(code)
        .map_err(|err| PyValueError::new_err(format!("invalid status code: {err}")))
}

pub fn to_rust_options(py: Python<'_>, options: Option<&PyOptions>) -> cfsolve::Options {
    let Some(options) = options else {
        return cfsolve::Options::default();
    };
    cfsolve::Options {
        proxy: options.proxy.clone(),
        trusted_root: options.trusted_root.clone(),
        sink: options.sink.as_ref().map(|sink| {
            Arc::new(PySink::new(sink.clone_ref(py), options.raw_sink)) as Arc<dyn cfsolve::Sink>
        }),
    }
}

pub fn to_rust_widget(widget: PyWidget) -> cfsolve::Widget {
    cfsolve::Widget {
        sitekey: widget.sitekey,
        action: widget.action,
        cdata: widget.cdata,
    }
}

pub fn to_rust_page_source(
    source: &str,
    html: Option<String>,
    referrer_policy: Option<String>,
) -> PyResult<cfsolve::PageSource> {
    match source {
        PAGE_NAVIGATE => Ok(cfsolve::PageSource::Navigate),
        PAGE_HTML => {
            let html = html.ok_or_else(|| {
                PyValueError::new_err("html is required when page_source is 'html'")
            })?;
            Ok(cfsolve::PageSource::Html {
                html,
                referrer_policy,
            })
        }
        PAGE_BLANK => Ok(cfsolve::PageSource::Blank),
        other => Err(PyValueError::new_err(format!(
            "invalid page_source {other:?}: expected 'navigate', 'html', or 'blank'"
        ))),
    }
}

pub fn to_rust_turnstile(
    url: &str,
    page_source: &str,
    html: Option<String>,
    referrer_policy: Option<String>,
    widget: Option<PyWidget>,
) -> PyResult<cfsolve::Turnstile> {
    Ok(cfsolve::Turnstile {
        url: parse_url(url)?,
        page: to_rust_page_source(page_source, html, referrer_policy)?,
        widget: widget.map(to_rust_widget),
    })
}

pub fn to_rust_fetched_page(page: PyFetchedPage) -> PyResult<cfsolve::FetchedPage> {
    Ok(cfsolve::FetchedPage {
        url: parse_url(&page.url)?,
        status: parse_status(page.status)?,
        html: page.html,
        referrer_policy: page.referrer_policy,
        set_cookies: page.set_cookies,
    })
}

pub fn to_py_cookie(cookie: &cfsolve::Cookie<'_>) -> PyCookie {
    let same_site = if cookie.same_site_strict() {
        Some(SAME_SITE_STRICT.to_owned())
    } else if cookie.same_site_lax() {
        Some(SAME_SITE_LAX.to_owned())
    } else {
        None
    };
    let expires_epoch_s = cookie
        .expires()
        .and_then(|time| time.duration_since(UNIX_EPOCH).ok())
        .map(|duration| duration.as_secs());
    PyCookie {
        name: cookie.name().to_owned(),
        value: cookie.value().to_owned(),
        domain: cookie.domain().map(str::to_owned),
        path: cookie.path().map(str::to_owned),
        http_only: cookie.http_only(),
        secure: cookie.secure(),
        same_site,
        max_age: cookie.max_age().map(|duration| duration.as_secs()),
        expires_epoch_s,
    }
}

pub fn to_py_page_document(page: cfsolve::PageDocument) -> PyPageDocument {
    PyPageDocument {
        url: page.url.to_string(),
        status: page.status.as_u16(),
        html: page.html,
    }
}

pub fn to_py_clearance(clearance: cfsolve::Clearance) -> PyClearance {
    let native = std::sync::Arc::new(clearance);
    PyClearance {
        clearance: native.clearance.clone(),
        cookies: native.cookies.iter().map(to_py_cookie).collect(),
        page: to_py_page_document(native.page.clone()),
        user_agent: native.user_agent().map(str::to_owned),
        native,
    }
}

pub fn to_py_get_response(response: cfsolve::http::GetResponse) -> crate::types::PyGetResponse {
    crate::types::PyGetResponse {
        url: response.url.to_string(),
        status: response.status.as_u16(),
        headers: response.headers,
        body: response.body,
    }
}

pub fn to_py_outcome(outcome: cfsolve::Outcome) -> PyOutcome {
    match outcome {
        cfsolve::Outcome::Token(token) => PyOutcome {
            kind: OUTCOME_TOKEN.to_owned(),
            token: Some(token),
            clearance: None,
        },
        cfsolve::Outcome::Cleared(clearance) => PyOutcome {
            kind: OUTCOME_CLEARED.to_owned(),
            token: None,
            clearance: Some(to_py_clearance(clearance)),
        },
    }
}

pub fn to_json_string(py: Python<'_>, value: &Bound<'_, PyAny>) -> PyResult<String> {
    if let Ok(text) = value.extract::<String>() {
        return Ok(text);
    }
    let json_module = py.import("json")?;
    json_module
        .call_method1("dumps", (value,))?
        .extract::<String>()
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;
    use wreq::cookie::IntoCookie;

    use super::*;
    use crate::errors::stage_name;

    fn sample_page_document() -> cfsolve::PageDocument {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("tokio runtime");
        rt.block_on(async {
            let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
            let addr = listener.local_addr().expect("local_addr");
            let server = tokio::spawn(async move {
                let (mut socket, _) = listener.accept().await.expect("accept");
                let mut buf = [0u8; 1024];
                let _ = socket.read(&mut buf).await;
                let response = "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: 13\r\nConnection: close\r\n\r\n<html></html>";
                socket.write_all(response.as_bytes()).await.expect("write");
            });
            let profile_path = Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("../../profiles/safari-26-ios.json");
            let transport = cfsolve::fingerprint::Transport::read(&profile_path).expect("transport");
            let client = transport.client(None, None).expect("client");
            let url = cfsolve::Url::parse(&format!("http://{addr}/test")).expect("url");
            let page = cfsolve::http::navigate(&client, &url).await.expect("navigate");
            server.await.expect("server");
            page
        })
    }

    #[test]
    fn to_py_cookie_maps_all_attributes() {
        let lax = "cf_clearance=tok123; Domain=example.com; Path=/app; HttpOnly; Secure; SameSite=Lax; Max-Age=3600; Expires=Wed, 21 Oct 2026 07:28:00 GMT"
            .into_cookie()
            .expect("lax cookie");
        let py_lax = to_py_cookie(&lax);
        assert_eq!(py_lax.name, "cf_clearance");
        assert_eq!(py_lax.value, "tok123");
        assert_eq!(py_lax.domain.as_deref(), Some("example.com"));
        assert_eq!(py_lax.path.as_deref(), Some("/app"));
        assert!(py_lax.http_only);
        assert!(py_lax.secure);
        assert_eq!(py_lax.same_site.as_deref(), Some("lax"));
        assert_eq!(py_lax.max_age, Some(3600));
        assert!(py_lax.expires_epoch_s.is_some());

        let strict = "sid=xyz; SameSite=Strict"
            .into_cookie()
            .expect("strict cookie");
        let py_strict = to_py_cookie(&strict);
        assert_eq!(py_strict.same_site.as_deref(), Some("strict"));
        assert!(!py_strict.http_only);
        assert!(!py_strict.secure);
        assert_eq!(py_strict.max_age, None);
        assert_eq!(py_strict.expires_epoch_s, None);

        let none_ss = "pref=1; SameSite=None; Secure"
            .into_cookie()
            .expect("none cookie");
        let py_none = to_py_cookie(&none_ss);
        assert_eq!(py_none.same_site, None);
        assert!(py_none.secure);
    }

    #[test]
    fn to_py_page_document_clearance_and_outcome() {
        let page = sample_page_document();
        let expected_url = page.url.to_string();
        let py_page = to_py_page_document(page.clone());
        assert_eq!(py_page.url, expected_url);
        assert_eq!(py_page.status, 200);
        assert_eq!(py_page.html, "<html></html>");

        let c1 = "cf_clearance=clr-val; Path=/".into_cookie().expect("c1");
        let c2 = "__cf_bm=bm-val; Path=/".into_cookie().expect("c2");
        let profile_path = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../profiles/safari-26-ios.json");
        let transport = cfsolve::fingerprint::Transport::read(&profile_path).expect("transport");
        let client = std::sync::Arc::new(transport.client(None, None).expect("client"));
        let clearance = cfsolve::Clearance::new("clr-val".to_owned(), vec![c1, c2], page, client);
        let py_clearance = to_py_clearance(clearance.clone());
        assert_eq!(py_clearance.clearance, "clr-val");
        assert_eq!(py_clearance.cookies.len(), 2);
        assert_eq!(py_clearance.page.status, 200);
        let dict = py_clearance.cookie_dict();
        assert_eq!(
            dict.get("cf_clearance").map(String::as_str),
            Some("clr-val")
        );
        assert_eq!(dict.get("__cf_bm").map(String::as_str), Some("bm-val"));

        let token_outcome = to_py_outcome(cfsolve::Outcome::Token("tok-abc".to_owned()));
        assert_eq!(token_outcome.kind, "token");
        assert!(token_outcome.is_token());
        assert!(!token_outcome.is_cleared());
        assert_eq!(token_outcome.token.as_deref(), Some("tok-abc"));
        assert!(token_outcome.clearance.is_none());

        let cleared_outcome = to_py_outcome(cfsolve::Outcome::Cleared(clearance));
        assert_eq!(cleared_outcome.kind, "cleared");
        assert!(!cleared_outcome.is_token());
        assert!(cleared_outcome.is_cleared());
        assert!(cleared_outcome.token.is_none());
        assert_eq!(
            cleared_outcome
                .clearance
                .as_ref()
                .map(|c| c.clearance.as_str()),
            Some("clr-val")
        );
    }

    #[test]
    fn stage_name_maps_all_known_stages() {
        assert_eq!(stage_name(cfsolve::Stage::Initial), "initial");
        assert_eq!(stage_name(cfsolve::Stage::Probes), "probes");
        assert_eq!(stage_name(cfsolve::Stage::Interaction), "interaction");
        assert_eq!(stage_name(cfsolve::Stage::Orchestrator), "orchestrator");
        assert_eq!(stage_name(cfsolve::Stage::Clearance), "clearance");
    }
}
