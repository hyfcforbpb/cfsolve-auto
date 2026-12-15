use anyhow::Result;
use pyo3::prelude::*;
use pyo3::types::PyBytes;

pub struct PySink {
    inner: Py<PyAny>,
    raw: bool,
}

impl PySink {
    /// Wraps the Python sink with metadata-only diagnostics unless raw output is explicitly
    /// enabled. Raw artifacts can contain cookies, tokens, page HTML and proxy credentials.
    pub fn new(inner: Py<PyAny>, raw: bool) -> Self {
        Self { inner, raw }
    }

    #[cfg(test)]
    fn from_sink(inner: std::sync::Arc<dyn cfsolve::Sink>, raw: bool) -> SinkAdapter {
        SinkAdapter { inner, raw }
    }
}

#[cfg(test)]
struct SinkAdapter {
    inner: std::sync::Arc<dyn cfsolve::Sink>,
    raw: bool,
}

#[cfg(test)]
impl cfsolve::Sink for SinkAdapter {
    fn artifact(&self, name: &str, contents: &[u8]) -> Result<()> {
        if self.raw {
            self.inner.artifact(name, contents)
        } else {
            self.inner.artifact(
                name,
                format!("[REDACTED: {} bytes]", contents.len()).as_bytes(),
            )
        }
    }

    fn progress(&self, message: &str) {
        self.inner.progress(if self.raw {
            message
        } else {
            "[diagnostic redacted; set raw_sink=True to retain sensitive details]"
        });
    }
}

impl cfsolve::Sink for PySink {
    fn artifact(&self, name: &str, contents: &[u8]) -> Result<()> {
        Python::attach(|py| {
            let payload = if self.raw {
                PyBytes::new(py, contents)
            } else {
                PyBytes::new(
                    py,
                    format!("[REDACTED: {} bytes]", contents.len()).as_bytes(),
                )
            };
            self.inner
                .call_method1(py, "artifact", (name, payload))
                .map(|_| ())
                .map_err(|_| anyhow::anyhow!("Python diagnostic sink failed"))
        })
    }

    fn progress(&self, message: &str) {
        Python::attach(|py| {
            let message = if self.raw {
                message
            } else {
                "[diagnostic redacted; set raw_sink=True to retain sensitive details]"
            };
            let _ = self.inner.call_method1(py, "progress", (message,));
        });
    }
}

#[cfg(test)]
mod tests {
    use std::sync::{Arc, Mutex};

    use cfsolve::Sink;

    #[derive(Default)]
    struct RecordingSink {
        artifacts: Mutex<Vec<(String, Vec<u8>)>>,
        progress: Mutex<Vec<String>>,
    }

    impl Sink for RecordingSink {
        fn artifact(&self, name: &str, contents: &[u8]) -> anyhow::Result<()> {
            self.artifacts
                .lock()
                .unwrap()
                .push((name.into(), contents.into()));
            Ok(())
        }

        fn progress(&self, message: &str) {
            self.progress.lock().unwrap().push(message.into());
        }
    }

    #[test]
    fn sink_is_redacted_unless_raw_diagnostics_are_explicitly_enabled() {
        for raw in [false, true] {
            let recording = Arc::new(RecordingSink::default());
            let sink = super::PySink::from_sink(recording.clone(), raw);
            sink.artifact("payload.json", b"token=secret").unwrap();
            sink.progress("GET https://user:proxy-secret@example.com/private?token=secret");
            let artifacts = recording.artifacts.lock().unwrap();
            let progress = recording.progress.lock().unwrap();
            if raw {
                assert_eq!(artifacts[0].1, b"token=secret");
                assert!(progress[0].contains("proxy-secret"));
            } else {
                assert_eq!(artifacts[0].0, "payload.json");
                assert_eq!(artifacts[0].1, b"[REDACTED: 12 bytes]");
                assert!(!progress[0].contains("proxy-secret"));
                assert!(!progress[0].contains("token=secret"));
            }
        }
    }
}
