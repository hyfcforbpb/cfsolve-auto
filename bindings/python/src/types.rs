use pyo3::prelude::*;

#[pyclass(name = "Options")]
pub struct PyOptions {
    #[pyo3(get, set)]
    pub proxy: Option<String>,
    #[pyo3(get, set)]
    pub trusted_root: Option<Vec<u8>>,
    pub sink: Option<Py<PyAny>>,
    #[pyo3(get, set)]
    pub raw_sink: bool,
}

#[pymethods]
impl PyOptions {
    #[new]
    #[pyo3(signature = (proxy=None, trusted_root=None, sink=None, raw_sink=false))]
    pub fn new(
        proxy: Option<String>,
        trusted_root: Option<Vec<u8>>,
        sink: Option<Py<PyAny>>,
        raw_sink: bool,
    ) -> Self {
        Self {
            proxy,
            trusted_root,
            sink,
            raw_sink,
        }
    }

    #[getter]
    pub fn sink(&self, py: Python<'_>) -> Option<Py<PyAny>> {
        self.sink.as_ref().map(|sink| sink.clone_ref(py))
    }

    #[setter]
    pub fn set_sink(&mut self, sink: Option<Py<PyAny>>) {
        self.sink = sink;
    }

    fn __repr__(&self) -> String {
        format!(
            "Options(proxy={}, trusted_root={}, sink={}, raw_sink={})",
            self.proxy
                .as_ref()
                .map_or("None", |_| "Some(\"[REDACTED]\")"),
            self.trusted_root.as_ref().map_or(0, Vec::len),
            self.sink.is_some(),
            self.raw_sink
        )
    }
}

#[pyclass(name = "Widget", from_py_object)]
#[derive(Clone)]
pub struct PyWidget {
    #[pyo3(get, set)]
    pub sitekey: String,
    #[pyo3(get, set)]
    pub action: Option<String>,
    #[pyo3(get, set)]
    pub cdata: Option<String>,
}

#[pymethods]
impl PyWidget {
    #[new]
    #[pyo3(signature = (sitekey, action=None, cdata=None))]
    pub fn new(sitekey: String, action: Option<String>, cdata: Option<String>) -> Self {
        Self {
            sitekey,
            action,
            cdata,
        }
    }

    fn __repr__(&self) -> String {
        format!(
            "Widget(sitekey={:?}, action={:?}, cdata={:?})",
            self.sitekey, self.action, self.cdata
        )
    }
}

#[pyclass(name = "FetchedPage", from_py_object)]
#[derive(Clone)]
pub struct PyFetchedPage {
    #[pyo3(get, set)]
    pub url: String,
    #[pyo3(get, set)]
    pub status: u16,
    #[pyo3(get, set)]
    pub html: String,
    #[pyo3(get, set)]
    pub referrer_policy: Option<String>,
    /// Final-response Set-Cookie values only; redirect chains require source URLs.
    #[pyo3(get, set)]
    pub set_cookies: Vec<String>,
}

#[pymethods]
impl PyFetchedPage {
    #[new]
    #[pyo3(signature = (url, status, html, referrer_policy=None, set_cookies=Vec::new()))]
    pub fn new(
        url: String,
        status: u16,
        html: String,
        referrer_policy: Option<String>,
        set_cookies: Vec<String>,
    ) -> Self {
        Self {
            url,
            status,
            html,
            referrer_policy,
            set_cookies,
        }
    }

    fn __repr__(&self) -> String {
        format!(
            "FetchedPage(origin={:?}, status={}, html_len={}, set_cookies={})",
            public_origin(&self.url),
            self.status,
            self.html.len(),
            self.set_cookies.len()
        )
    }
}

#[pyclass(name = "Cookie", frozen, from_py_object)]
#[derive(Clone)]
pub struct PyCookie {
    #[pyo3(get)]
    pub name: String,
    #[pyo3(get)]
    pub value: String,
    #[pyo3(get)]
    pub domain: Option<String>,
    #[pyo3(get)]
    pub path: Option<String>,
    #[pyo3(get)]
    pub http_only: bool,
    #[pyo3(get)]
    pub secure: bool,
    #[pyo3(get)]
    pub same_site: Option<String>,
    #[pyo3(get)]
    pub max_age: Option<u64>,
    #[pyo3(get)]
    pub expires_epoch_s: Option<u64>,
}

#[pymethods]
impl PyCookie {
    fn __repr__(&self) -> String {
        format!("Cookie(name={:?}, domain={:?})", self.name, self.domain)
    }
}

#[pyclass(name = "PageDocument", frozen, from_py_object)]
#[derive(Clone)]
pub struct PyPageDocument {
    #[pyo3(get)]
    pub url: String,
    #[pyo3(get)]
    pub status: u16,
    #[pyo3(get)]
    pub html: String,
}

#[pymethods]
impl PyPageDocument {
    fn __repr__(&self) -> String {
        format!(
            "PageDocument(origin={:?}, status={}, html_len={})",
            public_origin(&self.url),
            self.status,
            self.html.len()
        )
    }
}

#[pyclass(name = "Clearance", frozen)]
#[derive(Clone)]
pub struct PyClearance {
    #[pyo3(get)]
    pub clearance: String,
    #[pyo3(get)]
    pub cookies: Vec<PyCookie>,
    #[pyo3(get)]
    pub page: PyPageDocument,
    #[pyo3(get)]
    pub user_agent: Option<String>,
    pub(crate) native: std::sync::Arc<cfsolve::Clearance>,
}

fn public_origin(url: &str) -> String {
    url::Url::parse(url)
        .map(|parsed| parsed.origin().ascii_serialization())
        .unwrap_or_else(|_| "[invalid-url]".to_owned())
}

#[pyclass(name = "GetResponse", frozen)]
pub struct PyGetResponse {
    #[pyo3(get)]
    pub url: String,
    #[pyo3(get)]
    pub status: u16,
    pub(crate) headers: Vec<(String, String)>,
    pub(crate) body: Vec<u8>,
}

#[pymethods]
impl PyGetResponse {
    #[getter]
    pub fn headers(&self) -> Vec<(String, String)> {
        self.headers
            .iter()
            .filter(|(name, _)| {
                !matches!(
                    name.as_str(),
                    "set-cookie"
                        | "cookie"
                        | "authorization"
                        | "proxy-authorization"
                        | "proxy-authenticate"
                        | "www-authenticate"
                )
            })
            .map(|(name, value)| (name.clone(), value.clone()))
            .collect()
    }

    #[getter]
    pub fn content(&self) -> Vec<u8> {
        self.body.clone()
    }

    pub fn text(&self) -> String {
        let charset = self
            .headers
            .iter()
            .find(|(name, _)| name.eq_ignore_ascii_case("content-type"))
            .and_then(|(_, value)| {
                value.split(';').find_map(|part| {
                    part.trim()
                        .strip_prefix("charset=")
                        .map(|charset| charset.trim_matches(['\"', '\'']))
                })
            })
            .unwrap_or("utf-8");
        match charset.to_ascii_lowercase().as_str() {
            "utf-8" | "utf8" => String::from_utf8_lossy(&self.body).into_owned(),
            "iso-8859-1" | "latin1" | "latin-1" => {
                self.body.iter().map(|byte| char::from(*byte)).collect()
            }
            "ascii" | "us-ascii" => self
                .body
                .iter()
                .map(|byte| char::from(*byte & 0x7f))
                .collect(),
            _ => String::from_utf8_lossy(&self.body).into_owned(),
        }
    }

    fn __repr__(&self) -> String {
        format!(
            "GetResponse(status={}, url={:?}, body_len={})",
            self.status,
            public_origin(&self.url),
            self.body.len()
        )
    }
}

#[pymethods]
impl PyClearance {
    pub fn cookie_dict(&self) -> std::collections::HashMap<String, String> {
        self.cookies
            .iter()
            .map(|cookie| (cookie.name.clone(), cookie.value.clone()))
            .collect()
    }

    fn __repr__(&self) -> String {
        format!(
            "Clearance(clearance_len={}, cookies={}, page_url={:?})",
            self.clearance.len(),
            self.cookies.len(),
            public_origin(&self.page.url)
        )
    }
}

#[pyclass(name = "Outcome", frozen)]
pub struct PyOutcome {
    #[pyo3(get)]
    pub kind: String,
    #[pyo3(get)]
    pub token: Option<String>,
    #[pyo3(get)]
    pub clearance: Option<PyClearance>,
}

#[pymethods]
impl PyOutcome {
    #[getter]
    pub fn is_token(&self) -> bool {
        self.token.is_some()
    }

    #[getter]
    pub fn is_cleared(&self) -> bool {
        self.clearance.is_some()
    }

    fn __repr__(&self) -> String {
        format!("Outcome(kind={:?})", self.kind)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn options_repr_never_exposes_proxy_credentials_or_query() {
        let options = PyOptions::new(
            Some("http://user:proxy-secret@proxy.example:8080/path?token=secret".into()),
            None,
            None,
            false,
        );
        let repr = options.__repr__();
        assert!(repr.contains("[REDACTED]"), "{repr}");
        for secret in ["user", "proxy-secret", "proxy.example", "token", "secret"] {
            assert!(!repr.contains(secret), "{repr}");
        }
    }

    #[test]
    fn page_document_repr_redacts_url_userinfo_query_and_html() {
        let page = PyPageDocument {
            url: "https://userinfo-canary:url-password-canary@example.com/path?query-name-canary=query-token-canary".into(),
            status: 200,
            html: "<p>html-canary</p>".into(),
        };

        let repr = page.__repr__();

        assert!(repr.contains("https://example.com"), "{repr}");
        for sensitive in [
            "userinfo-canary",
            "url-password-canary",
            "query-name-canary",
            "query-token-canary",
            "html-canary",
        ] {
            assert!(!repr.contains(sensitive), "{repr}");
        }
    }

    #[test]
    fn fetched_page_repr_redacts_url_userinfo_query_html_and_cookies() {
        let page = PyFetchedPage::new(
            "https://userinfo-canary:url-password-canary@example.com/path?query-name-canary=query-token-canary".into(),
            200,
            "<p>html-canary</p>".into(),
            None,
            vec!["cookie-name-canary=cookie-value-canary".into()],
        );

        let repr = page.__repr__();

        assert!(repr.contains("https://example.com"), "{repr}");
        for sensitive in [
            "userinfo-canary",
            "url-password-canary",
            "query-name-canary",
            "query-token-canary",
            "html-canary",
            "cookie-name-canary",
            "cookie-value-canary",
        ] {
            assert!(!repr.contains(sensitive), "{repr}");
        }
    }
}
