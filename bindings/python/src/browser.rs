use std::path::PathBuf;
use std::sync::Arc;

use pyo3::prelude::*;
use pyo3::types::PyType;

use crate::constants::PAGE_NAVIGATE;
use crate::convert::{
    parse_url, to_json_string, to_py_clearance, to_py_get_response, to_py_outcome, to_rust_fetched_page,
    to_rust_options, to_rust_turnstile,
};
use crate::errors::{ConfigError, to_py_err};
use crate::runtime::spawn_async;
use crate::types::{PyClearance, PyFetchedPage, PyOptions, PyWidget};

#[pyclass(name = "Browser", frozen)]
pub struct PyBrowser {
    inner: Arc<cfsolve::Browser>,
}

pub(crate) fn builtin_profile_path(py: Python<'_>, profile: &str) -> PyResult<PathBuf> {
    if profile.is_empty()
        || profile.contains('/')
        || profile.contains('\\')
        || profile.contains("..")
    {
        return Err(ConfigError::new_err(format!(
            "unknown profile: {profile:?}"
        )));
    }
    let pkg_file: PathBuf = py.import("cfsolve_auto_native")?.getattr("__file__")?.extract()?;
    let Some(pkg_dir) = pkg_file.parent() else {
        return Err(ConfigError::new_err(
            "could not locate cfsolve_auto_native package directory",
        ));
    };
    Ok(pkg_dir.join("profiles").join(format!("{profile}.json")))
}

#[pymethods]
impl PyBrowser {
    #[classmethod]
    #[pyo3(signature = (profile="safari-26-ios"))]
    pub fn impersonate(_cls: &Bound<'_, PyType>, py: Python<'_>, profile: &str) -> PyResult<Self> {
        let path = builtin_profile_path(py, profile)?;
        let browser = py
            .detach(|| cfsolve::Browser::read(&path))
            .map_err(|err| to_py_err(py, err))?;
        Ok(Self {
            inner: Arc::new(browser),
        })
    }

    /// Reports whether this browser has an explicit JSD clean-frame profile.
    #[doc(hidden)]
    pub fn has_jsd_clean_frame(&self) -> bool {
        self.inner.has_jsd_clean_frame()
    }

    #[classmethod]
    pub fn read(_cls: &Bound<'_, PyType>, py: Python<'_>, path: PathBuf) -> PyResult<Self> {
        let browser = py
            .detach(|| cfsolve::Browser::read(path))
            .map_err(|err| to_py_err(py, err))?;
        Ok(Self {
            inner: Arc::new(browser),
        })
    }

    #[classmethod]
    #[pyo3(signature = (fingerprint, answers=None, challenge_page_answers=None))]
    pub fn from_json(
        _cls: &Bound<'_, PyType>,
        py: Python<'_>,
        fingerprint: &Bound<'_, PyAny>,
        answers: Option<&Bound<'_, PyAny>>,
        challenge_page_answers: Option<&Bound<'_, PyAny>>,
    ) -> PyResult<Self> {
        let fp_value: serde_json::Value = parse_json(py, fingerprint, "fingerprint")?;
        let ans: Option<cfsolve::Answers> = answers
            .map(|value| parse_json(py, value, "answers"))
            .transpose()?;
        let cp_ans: Option<cfsolve::Answers> = challenge_page_answers
            .map(|value| parse_json(py, value, "challenge_page_answers"))
            .transpose()?;
        let browser = py
            .detach(|| cfsolve::Browser::try_new(fp_value, ans, cp_ans))
            .map_err(|err| to_py_err(py, err))?;
        Ok(Self {
            inner: Arc::new(browser),
        })
    }

    #[pyo3(signature = (url, page_source=PAGE_NAVIGATE, html=None, referrer_policy=None, widget=None, options=None))]
    #[allow(clippy::too_many_arguments)]
    pub fn solve_turnstile<'py>(
        &self,
        py: Python<'py>,
        url: &str,
        page_source: &str,
        html: Option<String>,
        referrer_policy: Option<String>,
        widget: Option<PyWidget>,
        options: Option<&PyOptions>,
    ) -> PyResult<Bound<'py, PyAny>> {
        let turnstile = to_rust_turnstile(url, page_source, html, referrer_policy, widget)?;
        let opts = to_rust_options(py, options);
        let browser = Arc::clone(&self.inner);
        spawn_async(
            py,
            async move { browser.solve_turnstile(turnstile, &opts).await },
            |py, token| Ok(token.into_pyobject(py)?.into_any().unbind()),
        )
    }

    #[pyo3(signature = (url, options=None))]
    pub fn clear<'py>(
        &self,
        py: Python<'py>,
        url: &str,
        options: Option<&PyOptions>,
    ) -> PyResult<Bound<'py, PyAny>> {
        let target = parse_url(url)?;
        let opts = to_rust_options(py, options);
        let browser = Arc::clone(&self.inner);
        spawn_async(
            py,
            async move { browser.clear(&target, &opts).await },
            |py, clearance| Py::new(py, to_py_clearance(clearance)).map(Py::into_any),
        )
    }

    #[pyo3(signature = (page, options=None))]
    pub fn clear_fetched<'py>(
        &self,
        py: Python<'py>,
        page: PyFetchedPage,
        options: Option<&PyOptions>,
    ) -> PyResult<Bound<'py, PyAny>> {
        let fetched = to_rust_fetched_page(page)?;
        let opts = to_rust_options(py, options);
        let browser = Arc::clone(&self.inner);
        spawn_async(
            py,
            async move { browser.clear_fetched(fetched, &opts).await },
            |py, clearance| Py::new(py, to_py_clearance(clearance)).map(Py::into_any),
        )
    }

    /// Clears a fetched page while preserving redirect-cookie source origins.
    #[pyo3(signature = (page, redirect_cookies, options=None))]
    pub fn clear_fetched_with_cookie_sources<'py>(
        &self,
        py: Python<'py>,
        page: PyFetchedPage,
        redirect_cookies: Vec<(String, String)>,
        options: Option<&PyOptions>,
    ) -> PyResult<Bound<'py, PyAny>> {
        let fetched = to_rust_fetched_page(page)?;
        let redirect_cookies = redirect_cookies
            .into_iter()
            .map(|(url, cookie)| parse_url(&url).map(|url| (url, cookie)))
            .collect::<PyResult<Vec<_>>>()?;
        let opts = to_rust_options(py, options);
        let browser = Arc::clone(&self.inner);
        spawn_async(
            py,
            async move {
                browser
                    .clear_fetched_with_cookie_sources(fetched, redirect_cookies, &opts)
                    .await
            },
            |py, clearance| Py::new(py, to_py_clearance(clearance)).map(Py::into_any),
        )
    }

    /// Performs a GET in the exact native session that produced `clearance`.
    #[pyo3(signature = (url, clearance))]
    pub fn get_cleared<'py>(
        &self,
        py: Python<'py>,
        url: &str,
        clearance: &PyClearance,
    ) -> PyResult<Bound<'py, PyAny>> {
        let target = parse_url(url)?;
        let clearance = Arc::clone(&clearance.native);
        spawn_async(
            py,
            async move { cfsolve::Browser::get_cleared(&clearance, &target).await },
            |py, response| Py::new(py, to_py_get_response(response)).map(Py::into_any),
        )
    }

    /// Performs a bounded GET with a fresh cookie jar and no clearance cookie.
    #[pyo3(signature = (url, options=None))]
    pub fn get_cleared_unauthenticated<'py>(
        &self,
        py: Python<'py>,
        url: &str,
        options: Option<&PyOptions>,
    ) -> PyResult<Bound<'py, PyAny>> {
        let target = parse_url(url)?;
        let opts = to_rust_options(py, options);
        let browser = Arc::clone(&self.inner);
        spawn_async(
            py,
            async move { browser.get_cleared_unauthenticated(&target, &opts).await },
            |py, response| Py::new(py, to_py_get_response(response)).map(Py::into_any),
        )
    }

    /// Maintenance-only egress probe in the exact native clearance session.
    #[doc(hidden)]
    #[pyo3(signature = (url, clearance))]
    pub fn probe_egress<'py>(
        &self,
        py: Python<'py>,
        url: &str,
        clearance: &PyClearance,
    ) -> PyResult<Bound<'py, PyAny>> {
        let target = parse_url(url)?;
        let clearance = Arc::clone(&clearance.native);
        spawn_async(
            py,
            async move { cfsolve::Browser::probe_egress(&clearance, &target).await },
            |py, address| Ok(address.into_pyobject(py)?.into_any().unbind()),
        )
    }

    #[pyo3(signature = (url, options=None))]
    pub fn solve<'py>(
        &self,
        py: Python<'py>,
        url: &str,
        options: Option<&PyOptions>,
    ) -> PyResult<Bound<'py, PyAny>> {
        let target = parse_url(url)?;
        let opts = to_rust_options(py, options);
        let browser = Arc::clone(&self.inner);
        spawn_async(
            py,
            async move { browser.solve(&target, &opts).await },
            |py, outcome| Py::new(py, to_py_outcome(outcome)).map(Py::into_any),
        )
    }
}

pub(crate) fn parse_json<T: serde::de::DeserializeOwned>(
    py: Python<'_>,
    value: &Bound<'_, PyAny>,
    label: &str,
) -> PyResult<T> {
    let text = to_json_string(py, value)
        .map_err(|err| ConfigError::new_err(format!("invalid {label} json: {err}")))?;
    serde_json::from_str(&text)
        .map_err(|err| ConfigError::new_err(format!("invalid {label} json: {err}")))
}

#[cfg(test)]
mod tests {
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::thread;

    use super::*;
    use pyo3::types::PyDict;

    #[test]
    fn python_unauthenticated_cleared_get_returns_a_response_without_cookies() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let server = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut request = Vec::new();
            let mut chunk = [0; 1024];
            while !request.windows(4).any(|window| window == b"\r\n\r\n") {
                let read = stream.read(&mut chunk).unwrap();
                assert!(read > 0, "request ended before its headers");
                request.extend_from_slice(&chunk[..read]);
            }
            stream
                .write_all(
                    b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nSet-Cookie: cf_clearance=must-not-leak; Path=/\r\nContent-Length: 5\r\nConnection: close\r\n\r\nplain",
                )
                .unwrap();
            String::from_utf8(request).unwrap()
        });
        let url = format!("http://{address}/negative-control");
        let profile =
            PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../profiles/safari-26-ios.json");

        Python::initialize();
        Python::attach(|py| {
            let browser = Py::new(py, PyBrowser {
                inner: Arc::new(cfsolve::Browser::read(profile).unwrap()),
            })
            .unwrap();
            let asyncio = py.import("asyncio").unwrap();
            let event_loop = asyncio.call_method0("new_event_loop").unwrap();
            asyncio
                .call_method1("set_event_loop", (&event_loop,))
                .unwrap();
            let namespace = PyDict::new(py);
            py.run(
                c"async def unauthenticated_get(browser, url):\n    return await browser.get_cleared_unauthenticated(url)",
                None,
                Some(&namespace),
            )
            .unwrap();
            let awaitable = namespace
                .get_item("unauthenticated_get")
                .unwrap()
                .unwrap()
                .call1((browser, &url))
                .unwrap();
            let response = event_loop
                .call_method1("run_until_complete", (awaitable,))
                .unwrap();
            assert_eq!(
                response
                    .getattr("status")
                    .unwrap()
                    .extract::<u16>()
                    .unwrap(),
                200
            );
            assert_eq!(
                response
                    .getattr("content")
                    .unwrap()
                    .extract::<Vec<u8>>()
                    .unwrap(),
                b"plain"
            );
            event_loop.call_method0("close").unwrap();
            asyncio
                .call_method1("set_event_loop", (py.None(),))
                .unwrap();
        });

        let head = server.join().unwrap().to_ascii_lowercase();
        assert!(!head.contains("\r\ncookie:"), "{head}");
        assert!(!head.contains("cf_clearance"), "{head}");
    }
}
