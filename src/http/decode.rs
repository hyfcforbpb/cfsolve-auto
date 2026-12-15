//! Decodes responses manually to retain encoded and decoded body sizes and server timing.

use std::io::{self, Read};

use anyhow::{Result, bail, ensure};
use brotli::{CompressorReader, Decompressor};
use flate2::Compression;
use flate2::read::{GzDecoder, GzEncoder, ZlibDecoder, ZlibEncoder};
use futures_util::StreamExt;
use serde::Serialize;
use wreq::header::{HeaderMap, HeaderValue};
use wreq::{RequestBuilder, Response};
use zstd::stream;

/// Response measurements: encoded and decoded body sizes and server timing.
#[derive(Debug, Default, Serialize)]
pub struct ResponseMetrics {
    pub encoded_bytes: u64,
    pub decoded_bytes: u64,
    pub content_encoding: String,
    pub server_timing: Vec<(String, f64)>,
}

/// Returns each `Server-Timing` metric's name and `dur`, skipping metrics without a duration.
fn server_timing(headers: &HeaderMap) -> Vec<(String, f64)> {
    headers
        .get_all("server-timing")
        .iter()
        .filter_map(|header| header.to_str().ok())
        .flat_map(|header| split_unquoted(header, ','))
        .filter_map(metric_duration)
        .collect()
}

/// Parses a `Server-Timing` metric's name and finite `dur`, if present.
fn metric_duration(metric: &str) -> Option<(String, f64)> {
    let mut parts = split_unquoted(metric, ';');
    let name = parts.next()?.trim();
    for part in parts {
        if let Some((key, value)) = part.trim().split_once('=')
            && key.trim().eq_ignore_ascii_case("dur")
            && let Ok(duration) = value.trim().trim_matches('"').parse::<f64>()
        {
            return duration.is_finite().then(|| (name.to_owned(), duration));
        }
    }
    None
}

/// Splits `text` at separators outside quoted strings. Backslash escapes any character inside
/// quotes.
fn split_unquoted(text: &str, separator: char) -> impl Iterator<Item = &str> {
    let (mut quoted, mut escaped) = (false, false);
    text.split(move |character| {
        match character {
            _ if escaped => escaped = false,
            '\\' if quoted => escaped = true,
            '"' => quoted = !quoted,
            _ => return character == separator && !quoted,
        }
        false
    })
}

/// Default encoded and decoded response-body limit for scripts, challenge responses, images,
/// and capture traffic. Each representation has its own 16 MiB allowance.
pub(super) const MAX_BODY_BYTES: usize = 16 * 1024 * 1024;

/// Reverses `Content-Encoding`, decoding in the reverse of the listed order. Every expansion
/// stage and the final decoded body are bounded, including for capture-only callers.
pub(crate) fn decode_body(body: &[u8], encoding: &str) -> Result<Vec<u8>> {
    decode_body_bounded(body, encoding, MAX_BODY_BYTES)
}

fn decode_body_bounded(body: &[u8], encoding: &str, max_bytes: usize) -> Result<Vec<u8>> {
    ensure!(
        body.len() <= max_bytes,
        "encoded-body limit of {} exceeded",
        display_limit(max_bytes)
    );
    let mut decoded = body.to_vec();
    let last_applied_first = encoding.split(',').rev();
    for coding in last_applied_first {
        decoded = match coding.trim().to_ascii_lowercase().as_str() {
            "" | "identity" => continue,
            "gzip" | "x-gzip" => read_all_bounded(
                GzDecoder::new(decoded.as_slice()),
                max_bytes,
                "decoded-body",
            )?,
            "deflate" => read_all_bounded(
                ZlibDecoder::new(decoded.as_slice()),
                max_bytes,
                "decoded-body",
            )?,
            "br" => read_all_bounded(
                Decompressor::new(decoded.as_slice(), 4096),
                max_bytes,
                "decoded-body",
            )?,
            "zstd" => read_all_bounded(
                stream::read::Decoder::new(decoded.as_slice())?,
                max_bytes,
                "decoded-body",
            )?,
            other => bail!("unsupported content encoding {other}"),
        };
    }
    ensure!(
        decoded.len() <= max_bytes,
        "decoded-body limit of {} exceeded",
        display_limit(max_bytes)
    );
    Ok(decoded)
}

/// Restores `Content-Encoding` after the capture proxy rewrites a body, reversing
/// [`decode_body`]. Rejects unsupported encodings so the caller can forward the original body.
pub(crate) fn encode_body(body: &[u8], encoding: &str) -> Result<Vec<u8>> {
    let level = Compression::default();
    let mut encoded = body.to_vec();
    for coding in encoding.split(',') {
        encoded = match coding.trim().to_ascii_lowercase().as_str() {
            "" | "identity" => continue,
            "gzip" | "x-gzip" => read_all(GzEncoder::new(encoded.as_slice(), level))?,
            "deflate" => read_all(ZlibEncoder::new(encoded.as_slice(), level))?,
            // A 4 KiB buffer, quality 4, and a 4 MiB window.
            "br" => read_all(CompressorReader::new(encoded.as_slice(), 4096, 4, 22))?,
            "zstd" => stream::encode_all(encoded.as_slice(), 0)?,
            other => bail!("cannot re-encode content encoding {other}"),
        };
    }
    Ok(encoded)
}

fn read_all(mut reader: impl Read) -> io::Result<Vec<u8>> {
    let mut bytes = Vec::new();
    reader.read_to_end(&mut bytes)?;
    Ok(bytes)
}

/// Reads a decoder in bounded chunks instead of allowing one compressed input to allocate its
/// entire expansion. The one-byte-over boundary is rejected without being retained.
fn read_all_bounded(mut reader: impl Read, max_bytes: usize, kind: &str) -> io::Result<Vec<u8>> {
    let mut bytes = Vec::new();
    let mut chunk = [0; 16 * 1024];
    loop {
        let read = reader.read(&mut chunk)?;
        if read == 0 {
            return Ok(bytes);
        }
        if read > max_bytes.saturating_sub(bytes.len()) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("{kind} limit of {} exceeded", display_limit(max_bytes)),
            ));
        }
        bytes.extend_from_slice(&chunk[..read]);
    }
}

fn display_limit(max_bytes: usize) -> String {
    if max_bytes.is_multiple_of(1024 * 1024) {
        format!("{} MiB", max_bytes / (1024 * 1024))
    } else {
        format!("{max_bytes} bytes")
    }
}

/// Keeps the encoded body for size measurements while accepting the browser's compression
/// formats.
pub(super) fn preserve_encoding(request: RequestBuilder) -> RequestBuilder {
    request.gzip(false).brotli(false).deflate(false).zstd(false)
}

/// A header value as text, with any invalid UTF-8 replaced.
#[must_use]
pub fn header_text(value: &HeaderValue) -> String {
    String::from_utf8_lossy(value.as_bytes()).into_owned()
}

/// Returns header names and values in order, formatting values with [`header_text`].
pub fn text_headers(headers: &HeaderMap) -> impl Iterator<Item = (&str, String)> {
    headers
        .iter()
        .map(|(name, value)| (name.as_str(), header_text(value)))
}

/// Decodes an HTTP response and retains its encoded and decoded body sizes. Both representations
/// are streamed/read with the shared 16 MiB bound; this protects every existing script, challenge,
/// and image caller rather than only the cleared-page GET.
pub async fn read_encoded(response: Response) -> Result<(Vec<u8>, ResponseMetrics)> {
    read_encoded_bounded(response, MAX_BODY_BYTES).await
}

pub(super) async fn read_encoded_bounded(
    response: Response,
    max_bytes: usize,
) -> Result<(Vec<u8>, ResponseMetrics)> {
    let content_encoding = match response.headers().get("content-encoding") {
        Some(value) => value.to_str()?.to_owned(),
        None => String::new(),
    };
    let server_timing = server_timing(response.headers());
    let encoded = read_wire_bounded(response, max_bytes).await?;
    let decoded = decode_body_bounded(&encoded, &content_encoding, max_bytes)?;
    let metrics = ResponseMetrics {
        encoded_bytes: encoded.len() as u64,
        decoded_bytes: decoded.len() as u64,
        content_encoding,
        server_timing,
    };
    Ok((decoded, metrics))
}

/// Streams the wire body without trusting Content-Length. Capture uses this to retain the encoded
/// bytes exactly, while the other readers apply the separate bounded decoder above.
pub(super) async fn read_wire_bounded(response: Response, max_bytes: usize) -> Result<Vec<u8>> {
    ensure!(
        response
            .content_length()
            .is_none_or(|length| length <= max_bytes as u64),
        "encoded-body limit of {} exceeded",
        display_limit(max_bytes)
    );
    let mut body = Vec::new();
    let mut stream = response.bytes_stream();
    while let Some(chunk) = stream.next().await {
        let chunk = chunk?;
        ensure!(
            chunk.len() <= max_bytes.saturating_sub(body.len()),
            "encoded-body limit of {} exceeded",
            display_limit(max_bytes)
        );
        body.extend_from_slice(&chunk);
    }
    Ok(body)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bodies_round_trip_through_each_coding() {
        let body = b"iframe content that must retain its exact decoded byte count";
        for encoding in ["br", "zstd", "deflate", "gzip", "identity"] {
            let encoded = encode_body(body, encoding).unwrap();
            assert_eq!(decode_body(&encoded, encoding).unwrap(), body, "{encoding}");
        }
        assert!(decode_body(body, "unsupported").is_err());
        assert!(decode_body(body, "gzip").is_err());
        let zstd = stream::encode_all(body.as_slice(), 1).unwrap();
        let gzip = read_all(GzEncoder::new(zstd.as_slice(), Compression::default())).unwrap();
        assert_eq!(
            decode_body(&gzip, "ZSTD, GZip").unwrap(),
            body,
            "codings are case-insensitive, and undone last first"
        );
    }

    async fn serve_body(
        body: Vec<u8>,
        encoding: Option<&str>,
    ) -> (Response, tokio::task::JoinHandle<()>) {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let encoding = encoding.map(str::to_owned);
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut request = [0; 4096];
            let _ = stream.read(&mut request).await.unwrap();
            let encoding = encoding.map_or(String::new(), |value| {
                format!("Content-Encoding: {value}\r\n")
            });
            // Deliberately omit Content-Length: the encoded-side test must enforce the actual
            // streamed byte count rather than passing through the header precheck alone.
            let head = format!("HTTP/1.1 200 OK\r\n{encoding}Connection: close\r\n\r\n");
            stream.write_all(head.as_bytes()).await.unwrap();
            stream.write_all(&body).await.unwrap();
        });
        let client = wreq::Client::builder().no_proxy().build().unwrap();
        let response = preserve_encoding(client.get(format!("http://{address}/")))
            .send()
            .await
            .unwrap();
        (response, server)
    }

    #[tokio::test]
    async fn bounded_response_reader_enforces_the_encoded_limit() {
        let (response, server) = serve_body(vec![b'x'; 9], None).await;
        let error = read_encoded_bounded(response, 8).await.unwrap_err();
        assert!(
            error.to_string().contains("encoded-body limit"),
            "{error:#}"
        );
        server.await.unwrap();

        let (response, server) = serve_body(vec![b'x'; 8], None).await;
        let (body, metrics) = read_encoded_bounded(response, 8).await.unwrap();
        assert_eq!(body, b"xxxxxxxx");
        assert_eq!(metrics.encoded_bytes, 8);
        assert_eq!(metrics.decoded_bytes, 8);
        server.await.unwrap();
    }

    #[tokio::test]
    async fn bounded_response_reader_enforces_the_decoded_limit() {
        let encoded = encode_body(&vec![b'x'; 64 * 1024], "gzip").unwrap();
        let (response, server) = serve_body(encoded, Some("gzip")).await;
        let error = read_encoded_bounded(response, 1024).await.unwrap_err();
        assert!(
            error.to_string().contains("decoded-body limit"),
            "{error:#}"
        );
        server.await.unwrap();
    }

    #[test]
    fn bounded_capture_decode_rejects_a_compression_bomb() {
        let encoded = encode_body(&vec![0; 64 * 1024], "gzip").unwrap();
        let error = decode_body_bounded(&encoded, "gzip", 1024).unwrap_err();
        assert!(
            error.to_string().contains("decoded-body limit"),
            "{error:#}"
        );
    }

    #[test]
    fn server_timing_parameters_may_quote_separators() {
        let mut headers = HeaderMap::new();
        headers.append(
            "server-timing",
            r#"cache;desc="hit, fresh;ok \" ,";dur=1.5, db;DUR=53, total"#
                .parse()
                .unwrap(),
        );
        headers.append("server-timing", "cfL4;dur=\"7\"".parse().unwrap());
        assert_eq!(
            server_timing(&headers),
            [
                ("cache".to_owned(), 1.5),
                ("db".to_owned(), 53.0),
                ("cfL4".to_owned(), 7.0)
            ]
        );
    }
}
