//! Derives the browser's TLS and HTTP/2 transport from `traffic.json`.
//!
//! Edge 158 and Chrome 160 / Windows captures have explicit transport names. Other identities
//! fail closed instead of silently retaining a different browser's TLS fingerprint.

use anyhow::{Context, Result, ensure};
use serde_json::{Value, json};

use super::super::recorded::Recording;

const EDGE_UA: &str = "Chrome/158.0.0.0 Safari/537.36 Edg/158.0.0.0";
const CHROME160_UA: &str = "Chrome/160.0.0.0 Safari/537.36";
const EDGE_PLATFORM: &str = "\"Windows\"";
const SIGALGS: u16 = 13;
const TRUST_ANCHORS: u16 = 0xca34;
const APPLICATION_SETTINGS: u16 = 17613;

pub(super) fn fill(profile: &mut Value, recording: &Recording) -> Result<Vec<String>> {
    let requests = &recording.traffic.requests;
    let identity = requests.iter().find_map(|request| {
        let ua = request.header("user-agent")?;
        if request.header("sec-ch-ua-platform") != Some(EDGE_PLATFORM) {
            return None;
        }
        if ua.contains(EDGE_UA) {
            Some(("edge_158", EDGE_UA))
        } else if ua.contains(CHROME160_UA) && !ua.contains(" Edg/") {
            Some(("chrome_capture_160", CHROME160_UA))
        } else {
            None
        }
    });
    let Some((transport_name, expected_ua)) = identity else {
        let unsupported = requests.iter().any(|request| {
            request
                .header("user-agent")
                .is_some_and(|ua| ua.contains("Chrome/") || ua.contains(" Edg/"))
                || request.header("sec-ch-ua-platform") == Some(EDGE_PLATFORM)
        });
        ensure!(
            !unsupported,
            "no exact capture transport for this browser / platform; recapture with an explicitly supported profile"
        );
        return Ok(Vec::new());
    };
    ensure!(
        requests
            .iter()
            .filter(|request| request.header("user-agent").is_some())
            .all(|request| {
                request
                    .header("user-agent")
                    .is_some_and(|ua| ua.contains(expected_ua))
                    && request
                        .header("sec-ch-ua-platform")
                        .is_none_or(|platform| platform == EDGE_PLATFORM)
            }),
        "the capture mixes Chromium browser identities"
    );
    let connection = recording
        .traffic
        .connections
        .iter()
        .find(|connection| connection.host == "challenges.cloudflare.com")
        .context("the Edge 158 capture has no Cloudflare connection")?;
    let hello = parse_hello(&connection.client_hello)?;
    let sigalgs = hello
        .iter()
        .find(|(kind, _)| *kind == SIGALGS)
        .context("the captured ClientHello has no signature_algorithms")?;
    ensure!(
        sigalgs.1.len() >= 26 && sigalgs.1[..2] == [0, 24],
        "unexpected signature_algorithms encoding"
    );
    let algorithms: Vec<u16> = sigalgs.1[2..]
        .as_chunks::<2>()
        .0
        .iter()
        .map(|pair| u16::from_be_bytes(*pair))
        .collect();
    let grease = algorithms.first().is_some_and(|id| id & 0x0f0f == 0x0a0a);
    ensure!(
        grease,
        "the captured signature_algorithms has no GREASE prefix"
    );
    let prefix: Vec<u16> = algorithms.iter().copied().skip(1).take(3).collect();
    ensure!(
        prefix == [0x0904, 0x0905, 0x0906],
        "the capture is not the expected Edge 158 ML-DSA signature list"
    );
    let trust = hello.iter().find(|(kind, _)| *kind == TRUST_ANCHORS);
    if let Some((_, trust)) = trust {
        ensure!(
            trust.len() >= 2
                && usize::from(u16::from_be_bytes([trust[0], trust[1]])) == trust.len() - 2,
            "invalid trust_anchors encoding"
        );
        let mut ids = &trust[2..];
        while !ids.is_empty() {
            let length = usize::from(ids[0]);
            ensure!(length != 0 && ids.len() > length, "invalid trust anchor ID");
            ids = &ids[length + 1..];
        }
    }
    ensure!(
        hello.iter().any(|(kind, _)| *kind == APPLICATION_SETTINGS),
        "the Edge 158 ClientHello lacks application_settings"
    );
    let opening = connection
        .h2_opening
        .as_ref()
        .context("the Edge 158 capture has no HTTP/2 opening")?;
    let h2 = parse_h2(opening)?;
    let weights = h2_weights(recording)?;
    let transport = profile
        .pointer_mut("/transport")
        .and_then(Value::as_object_mut)
        .context("the profile has no transport object")?;
    transport.insert("profile".into(), Value::String(transport_name.into()));
    transport.insert("platform".into(), Value::String("windows".into()));
    transport.insert(
        "client_hello".into(),
        json!({
            "advertised_sigalgs_prefix": prefix,
            "grease_sigalgs": true,
            "requested_trust_anchors": trust.map(|(_, value)| hex(&value[2..])),
        }),
    );
    transport.insert("http2".into(), h2);
    let requests = transport
        .get_mut("requests")
        .and_then(Value::as_object_mut)
        .context("the profile has no transport.requests")?;
    requests.insert("weights".into(), weights);
    Ok(vec![format!(
        "transport: explicit {transport_name} / Windows from captured ClientHello and HTTP/2 opening"
    )])
}

fn parse_hello(text: &str) -> Result<Vec<(u16, Vec<u8>)>> {
    let records = decode_hex(text)?;
    ensure!(records.starts_with(&[22, 3, 1]), "not a TLS ClientHello");
    let mut bytes = Vec::new();
    let mut record = 0;
    while record < records.len() {
        ensure!(
            records.get(record) == Some(&22),
            "not a TLS handshake record"
        );
        let length = read_u16(&records, record + 3)? as usize;
        let fragment = records
            .get(record + 5..record + 5 + length)
            .context("truncated TLS record")?;
        bytes.extend_from_slice(fragment);
        record += 5 + length;
    }
    ensure!(bytes.first() == Some(&1), "not a TLS ClientHello");
    // Handshake header (4) + legacy_version (2) + random (32).
    let mut pos = 4 + 2 + 32;
    let session = *bytes.get(pos).context("truncated ClientHello")? as usize;
    pos += 1 + session;
    let ciphers = read_u16(&bytes, pos)? as usize;
    pos += 2 + ciphers;
    let compressions = *bytes.get(pos).context("truncated ClientHello")? as usize;
    pos += 1 + compressions;
    let extensions = read_u16(&bytes, pos)? as usize;
    pos += 2;
    ensure!(
        pos + extensions == bytes.len(),
        "invalid ClientHello extensions length"
    );
    let end = pos + extensions;
    let mut result = Vec::new();
    while pos < end {
        let kind = read_u16(&bytes, pos)?;
        let length = read_u16(&bytes, pos + 2)? as usize;
        pos += 4;
        ensure!(
            pos + length <= end,
            "truncated ClientHello extension {kind}"
        );
        result.push((kind, bytes[pos..pos + length].to_vec()));
        pos += length;
    }
    Ok(result)
}

/// Reads the first stream weight for each RFC 9218 urgency used by the capture. The HEADERS
/// priority byte is one less than the weight stored in the profile.
fn h2_weights(recording: &Recording) -> Result<Value> {
    let mut weights = serde_json::Map::new();
    for (index, connection) in recording.traffic.connections.iter().enumerate() {
        let Some(opening) = connection.h2_opening.as_deref() else {
            continue;
        };
        let Some(request) = recording
            .traffic
            .requests
            .iter()
            .find(|request| request.connection == index)
        else {
            continue;
        };
        let priority = request.header("priority").unwrap_or("u=3");
        let urgency = priority
            .split(',')
            .find_map(|part| part.trim().strip_prefix("u="))
            .unwrap_or("3");
        ensure!(
            urgency.bytes().all(|byte| byte.is_ascii_digit()),
            "invalid captured priority {priority:?}"
        );
        let weight = first_weight(opening)?;
        weights
            .entry(urgency)
            .or_insert_with(|| Value::from(u16::from(weight) + 1));
    }
    ensure!(
        !weights.is_empty(),
        "the capture contains no HTTP/2 priorities"
    );
    Ok(Value::Object(weights))
}

fn first_weight(text: &str) -> Result<u8> {
    let bytes = decode_hex(text)?;
    let mut pos = 24;
    while pos + 9 <= bytes.len() {
        let length = read_u24(&bytes[pos..pos + 3]);
        let kind = bytes[pos + 3];
        let flags = bytes[pos + 4];
        let payload = bytes
            .get(pos + 9..pos + 9 + length)
            .context("truncated HTTP/2 frame")?;
        if kind == 1 {
            ensure!(
                flags & 0x20 != 0 && payload.len() >= 5,
                "first HEADERS has no priority"
            );
            return Ok(payload[4]);
        }
        pos += 9 + length;
    }
    anyhow::bail!("HTTP/2 opening has no HEADERS frame")
}

fn parse_h2(text: &str) -> Result<Value> {
    let bytes = decode_hex(text)?;
    ensure!(
        bytes.starts_with(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"),
        "not an HTTP/2 opening"
    );
    let mut pos = 24;
    let mut settings = Vec::new();
    let mut window = None;
    let mut weight = None;
    while pos + 9 <= bytes.len() {
        let length = read_u24(&bytes[pos..pos + 3]);
        let kind = bytes[pos + 3];
        let flags = bytes[pos + 4];
        let payload = bytes
            .get(pos + 9..pos + 9 + length)
            .context("truncated HTTP/2 frame")?;
        match kind {
            4 if settings.is_empty() => {
                ensure!(length.is_multiple_of(6), "invalid HTTP/2 SETTINGS length");
                for pair in payload.as_chunks::<6>().0 {
                    settings.push((
                        read_u16(pair, 0)?,
                        u32::from_be_bytes(pair[2..6].try_into().unwrap()),
                    ));
                }
            }
            8 => ensure!(payload.len() == 4, "invalid WINDOW_UPDATE"),
            1 => {
                if flags & 0x20 != 0 {
                    ensure!(payload.len() >= 5, "truncated HEADERS priority");
                    weight = Some(payload[4]);
                }
                break;
            }
            _ => {}
        }
        if kind == 8 {
            window = Some(u32::from_be_bytes(payload.try_into().unwrap()));
        }
        pos += 9 + length;
    }
    let get = |id| {
        settings
            .iter()
            .find(|(key, _)| *key == id)
            .map(|(_, value)| *value)
    };
    ensure!(
        settings.iter().map(|(id, _)| *id).collect::<Vec<_>>() == [1, 2, 4, 6],
        "unexpected Edge 158 HTTP/2 SETTINGS order"
    );
    ensure!(
        window == Some(15663105),
        "unexpected Edge 158 connection WINDOW_UPDATE"
    );
    ensure!(
        weight.is_some(),
        "the first HEADERS frame has no stream priority"
    );
    Ok(json!({
        "header_table_size": get(1).context("missing HEADER_TABLE_SIZE")?,
        "enable_push": get(2).context("missing ENABLE_PUSH")? != 0,
        "initial_window_size": get(4).context("missing INITIAL_WINDOW_SIZE")?,
        "max_header_list_size": get(6).context("missing MAX_HEADER_LIST_SIZE")?,
        "initial_connection_window_size": 65535 + window.unwrap(),
        "settings_order": settings.iter().map(|(id, _)| *id).collect::<Vec<_>>(),
    }))
}

fn read_u16(bytes: &[u8], pos: usize) -> Result<u16> {
    Ok(u16::from_be_bytes(
        bytes
            .get(pos..pos + 2)
            .context("truncated u16")?
            .try_into()
            .unwrap(),
    ))
}

fn read_u24(bytes: &[u8]) -> usize {
    bytes
        .iter()
        .fold(0, |length, byte| length << 8 | usize::from(*byte))
}

fn decode_hex(text: &str) -> Result<Vec<u8>> {
    ensure!(
        text.len().is_multiple_of(2) && text.bytes().all(|byte| byte.is_ascii_hexdigit()),
        "invalid hex capture"
    );
    (0..text.len())
        .step_by(2)
        .map(|pos| u8::from_str_radix(&text[pos..pos + 2], 16).context("invalid hex"))
        .collect()
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::Path;

    fn synthetic_edge_recording() -> Recording {
        let capture =
            Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/edge-158-windows/capture");
        let mut recording = Recording::read(&capture).unwrap();
        assert_eq!(recording.traffic.connections.len(), 1);
        // The persisted fixture uses a non-routable host. Production intentionally recognizes the
        // Cloudflare challenge host, so supply that structural discriminator in memory only.
        recording.traffic.connections[0].host = "challenges.cloudflare.com".to_owned();
        recording
    }

    #[test]
    fn unsupported_edge_capture_cannot_keep_chrome_transport() {
        let recording = synthetic_edge_recording();
        let mut profile: Value =
            serde_json::from_str(include_str!("../../../profiles/chrome-149-linux.json")).unwrap();
        let mut recording = recording;
        let mut changed = recording.traffic.requests.clone();
        for request in &mut changed {
            for (name, value) in &mut request.headers {
                if name == "user-agent" {
                    *value = value.replace("Edg/158", "Edg/157");
                }
            }
        }
        recording.traffic.requests = changed;
        let error = fill(&mut profile, &recording).unwrap_err().to_string();
        assert!(error.contains("no exact capture transport"), "{error}");
        assert_eq!(profile.pointer("/transport/profile").unwrap(), "chrome_149");
    }

    #[test]
    fn edge_capture_derives_its_own_transport() {
        let recording = synthetic_edge_recording();
        let mut profile: Value =
            serde_json::from_str(include_str!("../../../profiles/chrome-149-linux.json")).unwrap();
        fill(&mut profile, &recording).unwrap();
        assert_eq!(profile.pointer("/transport/profile").unwrap(), "edge_158");
        assert_eq!(profile.pointer("/transport/platform").unwrap(), "windows");
        let hello = profile.pointer("/transport/client_hello").unwrap();
        assert_eq!(
            hello["advertised_sigalgs_prefix"],
            json!([0x0904, 0x0905, 0x0906])
        );
        assert_eq!(hello["grease_sigalgs"], true);
        assert!(hello.get("requested_trust_anchors").is_some());
        assert!(
            profile
                .pointer("/transport/requests/weights")
                .unwrap()
                .is_object()
        );
        assert_eq!(
            profile
                .pointer("/transport/http2/initial_window_size")
                .unwrap(),
            6291456
        );
        assert_eq!(
            profile
                .pointer("/transport/http2/max_header_list_size")
                .unwrap(),
            262144
        );
    }
}
