use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use pyo3::prelude::*;
use pyo3::types::PyType;
use tokio::net::TcpListener;
use tokio::sync::oneshot;

use crate::browser::{builtin_profile_path, parse_json};
use crate::errors::ConfigError;

/// A running MITM capture proxy that records browser challenge sessions for `generate_profile`.
#[pyclass(name = "CaptureProxy", frozen)]
pub struct PyCaptureProxy {
    #[pyo3(get)]
    address: String,
    #[pyo3(get)]
    out_dir: PathBuf,
    #[pyo3(get)]
    ca_pem: String,
    stop_tx: Mutex<Option<oneshot::Sender<()>>>,
    task: Mutex<Option<tokio::task::JoinHandle<anyhow::Result<()>>>>,
}

#[pymethods]
impl PyCaptureProxy {
    #[classmethod]
    #[expect(clippy::too_many_arguments)]
    #[pyo3(signature = (out_dir, sites=None, listen="127.0.0.1:0", ca_dir=None, upstream_proxy=None, base_profile=None))]
    pub fn start<'py>(
        _cls: &Bound<'_, PyType>,
        py: Python<'py>,
        out_dir: PathBuf,
        sites: Option<Vec<String>>,
        listen: &str,
        ca_dir: Option<PathBuf>,
        upstream_proxy: Option<String>,
        base_profile: Option<String>,
    ) -> PyResult<Bound<'py, PyAny>> {
        let listen_addr: SocketAddr = listen.parse().map_err(|err| {
            ConfigError::new_err(format!("invalid listen address {listen:?}: {err}"))
        })?;
        let transport_path = match base_profile.as_deref() {
            Some(name) if name.ends_with(".json") || name.contains('/') || name.contains('\\') => {
                PathBuf::from(name)
            }
            Some(name) => builtin_profile_path(py, name)?,
            None => builtin_profile_path(py, "chrome-149-linux")?,
        };
        let transport = cfsolve::fingerprint::Transport::read(&transport_path).map_err(|err| {
            ConfigError::new_err(format!("reading {}: {err:#}", transport_path.display()))
        })?;
        let upstream: cfsolve::capture::UpstreamProxy = match upstream_proxy.as_deref() {
            Some(url) => url
                .parse()
                .map_err(|err| ConfigError::new_err(format!("invalid upstream_proxy: {err}")))?,
            None => cfsolve::capture::UpstreamProxy::Direct,
        };
        let mut mitm_hosts = vec![cfsolve::capture::CHALLENGE_HOST.to_owned()];
        for site in sites.unwrap_or_default() {
            let host = normalize_host(&site);
            if !host.is_empty() && !mitm_hosts.contains(&host) {
                mitm_hosts.push(host);
            }
        }
        std::fs::create_dir_all(&out_dir).map_err(|err| {
            ConfigError::new_err(format!("creating {}: {err}", out_dir.display()))
        })?;
        let ca = load_or_generate_ca(ca_dir.as_deref())
            .map_err(|err| ConfigError::new_err(format!("preparing CA: {err:#}")))?;
        let ca_pem = ca.pem();

        pyo3_async_runtimes::tokio::future_into_py(py, async move {
            let client = transport
                .client(upstream_proxy.as_deref(), None)
                .map_err(|err| ConfigError::new_err(format!("{err:#}")))?;
            let config = cfsolve::capture::Config {
                listen: listen_addr,
                mitm_hosts,
                challenge_host: cfsolve::capture::CHALLENGE_HOST.to_owned(),
                upstream_tls: true,
                upstream_proxy: upstream,
                out_dir: out_dir.clone(),
            };
            let proxy = cfsolve::capture::CaptureProxy::try_new(config, client, ca)
                .map_err(|err| ConfigError::new_err(format!("{err:#}")))?;
            let listener = TcpListener::bind(listen_addr)
                .await
                .map_err(|err| ConfigError::new_err(format!("binding {listen_addr}: {err}")))?;
            let bound = listener
                .local_addr()
                .map_err(|err| ConfigError::new_err(format!("reading bound address: {err}")))?;
            let (stop_tx, stop_rx) = oneshot::channel();
            let handle = tokio::spawn(async move {
                proxy
                    .serve_until(listener, async move {
                        let _ = stop_rx.await;
                    })
                    .await
            });
            Ok(Self {
                address: bound.to_string(),
                out_dir,
                ca_pem,
                stop_tx: Mutex::new(Some(stop_tx)),
                task: Mutex::new(Some(handle)),
            })
        })
    }

    pub fn stop<'py>(&self, py: Python<'py>) -> PyResult<Bound<'py, PyAny>> {
        if let Some(tx) = self.stop_tx.lock().expect("stop_tx lock").take() {
            let _ = tx.send(());
        }
        let handle = self.task.lock().expect("task lock").take();
        let out_dir = self.out_dir.clone();
        pyo3_async_runtimes::tokio::future_into_py(py, async move {
            if let Some(handle) = handle {
                handle
                    .await
                    .map_err(|err| {
                        ConfigError::new_err(format!("capture proxy task panicked: {err}"))
                    })?
                    .map_err(|err| {
                        ConfigError::new_err(format!("capture proxy failed: {err:#}"))
                    })?;
            }
            Ok(out_dir)
        })
    }

    pub fn __aenter__(slf: Py<Self>, py: Python<'_>) -> PyResult<Bound<'_, PyAny>> {
        pyo3_async_runtimes::tokio::future_into_py(py, async move { Ok(slf) })
    }

    #[pyo3(signature = (_exc_type=None, _exc=None, _tb=None))]
    pub fn __aexit__<'py>(
        &self,
        py: Python<'py>,
        _exc_type: Option<&Bound<'_, PyAny>>,
        _exc: Option<&Bound<'_, PyAny>>,
        _tb: Option<&Bound<'_, PyAny>>,
    ) -> PyResult<Bound<'py, PyAny>> {
        self.stop(py)
    }
}

fn normalize_host(input: &str) -> String {
    let trimmed = input.trim();
    if let Ok(url) = url::Url::parse(trimmed)
        && let Some(host) = url.host_str()
    {
        return host.to_ascii_lowercase();
    }
    trimmed
        .split('/')
        .next()
        .unwrap_or(trimmed)
        .split(':')
        .next()
        .unwrap_or(trimmed)
        .to_ascii_lowercase()
}

fn load_or_generate_ca(
    ca_dir: Option<&Path>,
) -> anyhow::Result<cfsolve::capture::CertificateAuthority> {
    let Some(dir) = ca_dir else {
        return cfsolve::capture::CertificateAuthority::generate();
    };
    let cert_path = dir.join("ca-cert.der");
    let key_path = dir.join("ca-key.der");
    if cert_path.exists() && key_path.exists() {
        let cert = std::fs::read(&cert_path)?;
        let key = std::fs::read(&key_path)?;
        return cfsolve::capture::CertificateAuthority::load(&cert, &key);
    }
    let ca = cfsolve::capture::CertificateAuthority::generate()?;
    std::fs::create_dir_all(dir)?;
    std::fs::write(&cert_path, ca.cert_der())?;
    cfsolve::capture::write_private_key(&key_path, &ca.key_der())?;
    std::fs::write(dir.join("ca-cert.pem"), ca.pem())?;
    Ok(ca)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn persisted_ca_private_key_is_complete_and_owner_only() {
        let directory =
            std::env::temp_dir().join(format!("cfsolve-python-ca-key-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&directory);
        let generated = load_or_generate_ca(Some(&directory)).unwrap();
        let key = directory.join("ca-key.der");
        assert_eq!(std::fs::read(&key).unwrap(), generated.key_der());
        assert!(!std::fs::read_dir(&directory).unwrap().any(|entry| {
            entry
                .unwrap()
                .file_name()
                .to_string_lossy()
                .contains(".tmp-")
        }));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                std::fs::metadata(&key).unwrap().permissions().mode() & 0o777,
                0o600
            );
        }
        #[cfg(windows)]
        {
            let output = std::process::Command::new("icacls")
                .arg(&key)
                .output()
                .unwrap();
            assert!(output.status.success());
            let acl = String::from_utf8_lossy(&output.stdout);
            assert!(!acl.contains("BUILTIN\\Users"), "{acl}");
            assert!(!acl.contains("Everyone"), "{acl}");
            assert!(!acl.contains("(I)"), "{acl}");
        }
        std::fs::remove_dir_all(&directory).unwrap();
    }
}

/// Generates a validated `(profile_json, answers_json)` pair from a capture directory.
#[pyfunction]
#[pyo3(signature = (capture_dir, output_path=None, base_profile=None, worker_fetch_rejected=None))]
pub fn generate_profile(
    py: Python<'_>,
    capture_dir: PathBuf,
    output_path: Option<PathBuf>,
    base_profile: Option<&Bound<'_, PyAny>>,
    worker_fetch_rejected: Option<bool>,
) -> PyResult<(String, String)> {
    let base: serde_json::Value = match base_profile {
        Some(obj) if obj.is_instance_of::<pyo3::types::PyString>() => {
            let name: String = obj.extract()?;
            let path = if name.ends_with(".json") || name.contains('/') || name.contains('\\') {
                PathBuf::from(name)
            } else {
                builtin_profile_path(py, &name)?
            };
            let bytes = std::fs::read(&path).map_err(|err| {
                ConfigError::new_err(format!("reading {}: {err}", path.display()))
            })?;
            serde_json::from_slice(&bytes)
                .map_err(|err| ConfigError::new_err(format!("invalid base_profile json: {err}")))?
        }
        Some(obj) => parse_json(py, obj, "base_profile")?,
        None => {
            let path = builtin_profile_path(py, "chrome-149-linux")?;
            let bytes = std::fs::read(&path).map_err(|err| {
                ConfigError::new_err(format!("reading {}: {err}", path.display()))
            })?;
            serde_json::from_slice(&bytes)
                .map_err(|err| ConfigError::new_err(format!("invalid base_profile json: {err}")))?
        }
    };
    let (profile_json, answers_json) = py
        .detach(|| -> anyhow::Result<(String, String)> {
            let generated =
                cfsolve::capture::generate_profile(&capture_dir, base, worker_fetch_rejected)?;
            if let Some(out) = output_path {
                generated.write(&out)?;
            }
            Ok((
                serde_json::to_string(&generated.profile)?,
                serde_json::to_string(&generated.answers)?,
            ))
        })
        .map_err(|err| ConfigError::new_err(format!("{err:#}")))?;
    Ok((profile_json, answers_json))
}
