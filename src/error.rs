//! Classifies solve failures to help callers decide whether to retry. The wrapped error chain
//! retains the details.

use std::error::Error as StdError;
use std::{fmt, io};

use wreq::StatusCode;

use crate::session::{SinkFailed, Stage};

/// Fixed transport error categories for bounded native diagnostics.
/// These are secret-safe: no URLs, cookies, tokens, or bodies are exposed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum TransportErrorKind {
    /// DNS resolution failed.
    Dns,
    /// TCP connection failed.
    Connect,
    /// TLS handshake or certificate validation failed.
    Tls,
    /// Request or connection timed out.
    Timeout,
    /// Request or response body error.
    Body,
    /// Response body decoding failed.
    Decode,
    /// Certificate-related error (subset of TLS).
    Certificate,
    /// Proxy connection or authentication failed.
    Proxy,
    /// Other transport error not covered above.
    Other,
}

impl TransportErrorKind {
    /// Returns the fixed string name for this category.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Dns => "dns",
            Self::Connect => "connect",
            Self::Tls => "tls",
            Self::Timeout => "timeout",
            Self::Body => "body",
            Self::Decode => "decode",
            Self::Certificate => "certificate",
            Self::Proxy => "proxy",
            Self::Other => "other",
        }
    }
}

impl fmt::Display for TransportErrorKind {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.as_str())
    }
}

/// A failed solve, or a profile that cannot solve.
#[derive(Debug)]
#[non_exhaustive]
pub enum Error {
    /// The profile or options are invalid. Found before any network access.
    Config(anyhow::Error),
    /// A request failed or timed out. Retrying may succeed.
    Network {
        /// The classified transport error kind.
        kind: TransportErrorKind,
        /// The underlying error chain.
        error: anyhow::Error,
    },
    /// The page answered with an error status and no challenge.
    Blocked {
        /// HTTP status of the response that blocked navigation.
        status: StatusCode,
    },
    /// A Turnstile solve received a challenge page with `status` instead of the requested page.
    /// Use [`Browser::clear`](crate::Browser::clear) to clear it.
    Challenged {
        /// HTTP status of the challenge-page response.
        status: StatusCode,
    },
    /// The page answered without a challenge page, so there was nothing to clear.
    NotChallenged,
    /// Cloudflare refused the answers it was sent at `stage`. A new solve may succeed.
    Rejected {
        /// Payload stage whose answers were refused.
        stage: Stage,
        /// Rejection details, including request context.
        error: anyhow::Error,
    },
    /// The [`Sink`](crate::Sink) failed to save an artifact, so the solve stopped rather than
    /// lose its diagnostics.
    Sink(anyhow::Error),
    /// The solver cannot handle this page or challenge, for example because it uses a new
    /// challenge build. Retrying will not help.
    Unsupported(anyhow::Error),
}

impl Error {
    /// Classifies a failure using a wrapped `Error`, if present, a sink failure, or the first
    /// recognized marker or transport error in the chain. Other failures are [`Unsupported`].
    ///
    /// I/O errors count as network failures: once the sink's own failures are set apart, they
    /// come from reading response bodies, such as a truncated compressed body.
    ///
    /// [`Unsupported`]: Self::Unsupported
    pub(crate) fn classify(error: anyhow::Error) -> Self {
        let error = match error.downcast::<Self>() {
            Ok(error) => return error,
            Err(error) => error,
        };
        if error.downcast_ref::<SinkFailed>().is_some() {
            return Self::Sink(error);
        }
        for cause in error.chain() {
            if let Some(&Refused { stage, .. }) = cause.downcast_ref() {
                return Self::Rejected { stage, error };
            }
            if cause.is::<wreq::Error>() || cause.is::<io::Error>() {
                let kind = classify_transport_error(&error);
                return Self::Network { kind, error };
            }
        }
        Self::Unsupported(error)
    }
}

impl fmt::Display for Error {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Config(error)
            | Self::Network { error, .. }
            | Self::Rejected { error, .. }
            | Self::Sink(error)
            | Self::Unsupported(error) => fmt::Display::fmt(error, formatter),
            Self::Blocked { status } => write!(formatter, "the page answered HTTP {status}"),
            Self::Challenged { status } => write!(
                formatter,
                "the page answered HTTP {status} with a challenge page; clear it before solving its widget"
            ),
            Self::NotChallenged => {
                formatter.write_str("the page answered without a challenge page")
            }
        }
    }
}

impl StdError for Error {
    /// The wrapped error's source, since `Display` already shows the wrapped error itself.
    fn source(&self) -> Option<&(dyn StdError + 'static)> {
        match self {
            Self::Config(error)
            | Self::Network { error, .. }
            | Self::Rejected { error, .. }
            | Self::Sink(error)
            | Self::Unsupported(error) => error.source(),
            Self::Blocked { .. } | Self::Challenged { .. } | Self::NotChallenged => None,
        }
    }
}

/// Classifies a transport error by inspecting the wreq error chain.
/// Returns a fixed, secret-safe category. Never exposes raw URLs, cookies, tokens, or bodies.
fn classify_transport_error(error: &anyhow::Error) -> TransportErrorKind {
    for cause in error.chain() {
        // Check for wreq::Error and its specific kinds
        if let Some(wreq_err) = cause.downcast_ref::<wreq::Error>() {
            // Check timeout first (most specific)
            if wreq_err.is_timeout() {
                return TransportErrorKind::Timeout;
            }
            // Check DNS
            if wreq_err.is_dns() {
                return TransportErrorKind::Dns;
            }
            // Check proxy connect
            if wreq_err.is_proxy_connect() {
                return TransportErrorKind::Proxy;
            }
            // Check connect
            if wreq_err.is_connect() {
                return TransportErrorKind::Connect;
            }
            // Check TLS (includes certificate errors)
            if wreq_err.is_tls() {
                // Try to distinguish certificate errors from other TLS errors
                // by checking the error message for certificate-related keywords
                let msg = wreq_err.to_string().to_lowercase();
                if msg.contains("certificate") || msg.contains("cert") || msg.contains("x509") {
                    return TransportErrorKind::Certificate;
                }
                return TransportErrorKind::Tls;
            }
            // Check body
            if wreq_err.is_body() {
                return TransportErrorKind::Body;
            }
            // Check decode
            if wreq_err.is_decode() {
                return TransportErrorKind::Decode;
            }
        }
        // Check for io::Error timeout
        if let Some(io_err) = cause.downcast_ref::<io::Error>() {
            if io_err.kind() == io::ErrorKind::TimedOut {
                return TransportErrorKind::Timeout;
            }
        }
    }
    TransportErrorKind::Other
}

/// Marks a failure caused by Cloudflare refusing the answers sent at `stage`.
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classifies_by_the_marker_beneath_any_context() {
        let refused = anyhow::Error::new(Refused::new(Stage::Probes, "refused"))
            .context("sending the probes");
        let refused = Error::classify(refused);
        assert!(matches!(refused, Error::Rejected { stage, .. } if stage == Stage::Probes));
        // `anyhow` displays the classified error's chain as it did before classification.
        let refused = anyhow::Error::new(refused);
        assert_eq!(format!("{refused:#}"), "sending the probes: refused");
        let blocked = anyhow::Error::new(Error::Blocked {
            status: StatusCode::FORBIDDEN,
        });
        let blocked = Error::classify(blocked.context("solving the widget"));
        assert!(matches!(blocked, Error::Blocked { status } if status == 403));
        assert_eq!(blocked.to_string(), "the page answered HTTP 403 Forbidden");
        let unknown = Error::classify(anyhow::anyhow!("no orchestrator path"));
        assert!(matches!(unknown, Error::Unsupported(_)));
    }

    #[test]
    fn classifies_transport_error_kinds() {
        // Test DNS classification
        let dns_error = anyhow::Error::new(io::Error::new(
            io::ErrorKind::NotFound,
            "dns resolution failed",
        ))
        .context("looking up the host");
        // Note: Without an actual wreq::Error with DnsError in chain, this will be Other
        // The real classification happens when wreq errors are present

        // Test timeout classification via io::Error
        let timeout_error = anyhow::Error::new(io::Error::from(io::ErrorKind::TimedOut))
            .context("request timed out");
        let classified = Error::classify(timeout_error);
        assert!(matches!(
            classified,
            Error::Network {
                kind: TransportErrorKind::Timeout,
                ..
            }
        ));

        // Test that Network variant contains the kind
        let network_err = Error::Network {
            kind: TransportErrorKind::Connect,
            error: anyhow::anyhow!("connection refused"),
        };
        assert_eq!(network_err.to_string(), "connection refused");
    }

    #[test]
    fn sets_apart_sink_and_transport_failures() {
        struct Full;
        impl crate::Sink for Full {
            fn artifact(&self, _: &str, _: &[u8]) -> anyhow::Result<()> {
                Err(io::Error::from(io::ErrorKind::StorageFull).into())
            }
            fn progress(&self, _: &str) {}
        }
        let sink: &dyn crate::Sink = &Full;
        let failed = sink
            .save("page.html", b"")
            .unwrap_err()
            .context("loading the page");
        let failed = Error::classify(failed);
        assert!(matches!(failed, Error::Sink(_)));
        assert!(failed.to_string().starts_with("loading the page"));
        let truncated = anyhow::Error::new(io::Error::from(io::ErrorKind::UnexpectedEof))
            .context("decoding the response body");
        assert!(matches!(Error::classify(truncated), Error::Network { .. }));
    }
}
