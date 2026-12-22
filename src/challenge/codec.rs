//! Encodes payloads in the session's format, and reads them back.
//!
//! Sessions share one algorithm but differ in base64 alphabet, RSA modulus, and key-transform
//! secret. The serialized JSON, wrapped in spaces, is deflated if that makes it smaller, framed,
//! padded to whole blocks, and encrypted with XTEA under a key taken from a random seed. The
//! seed, encrypted with textbook RSA, precedes the ciphertext.
//!
//! [`decode_response`] removes the simpler mask applied to POST responses.

use std::array;

use anyhow::{Context, Result, bail, ensure};
use base64::Engine;
use base64::alphabet::Alphabet;
use base64::engine::general_purpose::STANDARD;
use base64::engine::{DecodePaddingMode, GeneralPurpose, GeneralPurposeConfig};
use flate2::read::DeflateDecoder;
use num_bigint::BigUint;
use serde_json::Value;

use crate::deflate::deflate;
use crate::js::{self, JsObject};

/// Random seed length, also the RSA-encrypted seed length.
pub(crate) const SEED_LENGTH: usize = 128;
/// Length of the symmetric key and key-transform secret.
pub(crate) const KEY_LENGTH: usize = 16;
/// XTEA encrypts 8-byte blocks; the frame is padded to whole blocks.
const BLOCK_LENGTH: usize = 8;
/// The frame's leading `fd 01` marker and version.
const FRAME_MARKER: [u8; 2] = [0xfd, 1];
/// RSA public exponent used to encrypt seeds in every session.
pub(crate) const PUBLIC_EXPONENT: u32 = 65_537;
/// Serialized payloads shorter than this are never compressed.
const COMPRESSION_THRESHOLD: usize = 128;
/// Bound the expanded frame independently of its compressed size.
const MAX_INFLATED_PAYLOAD_BYTES: usize = 16 * 1024 * 1024;
/// XTEA's key schedule constant.
const DELTA: u32 = 0x9e37_79b9;

#[derive(Clone)]
pub(crate) struct Codec {
    /// The 64-character alphabet as the session spells it, kept for export.
    pub(crate) alphabet_text: String,
    alphabet: GeneralPurpose,
    pub(crate) modulus: BigUint,
    pub(crate) secret: [u8; KEY_LENGTH],
    /// The seed's first byte, which the encoder fixes to keep the seed below the modulus. Builds
    /// choose it: 2 in older ones, 3 in later ones.
    pub(crate) seed_marker: u8,
}

impl Codec {
    /// Requires 64 distinct printable ASCII characters, a modulus exactly as wide as the seed,
    /// and a seed marker that keeps every seed below the modulus.
    pub(crate) fn try_new(
        alphabet: &str,
        modulus: BigUint,
        secret: [u8; KEY_LENGTH],
        seed_marker: u8,
    ) -> Result<Self> {
        ensure!(
            modulus.bits().div_ceil(8) == SEED_LENGTH as u64,
            "RSA modulus must be {SEED_LENGTH} bytes wide, not {} bits",
            modulus.bits()
        );
        ensure!(
            seed_marker < modulus.to_bytes_be()[0],
            "seed marker {seed_marker} lets seeds reach the modulus"
        );
        Ok(Self {
            alphabet_text: alphabet.to_owned(),
            alphabet: engine(alphabet)?,
            modulus,
            secret,
            seed_marker,
        })
    }

    /// Legacy base64 oracle used by tests to verify the shared formats path.
    #[cfg(test)]
    #[must_use]
    pub(crate) fn encode(&self, payload: &JsObject, seed: [u8; SEED_LENGTH]) -> String {
        self.envelope(payload, seed).encode(&self.alphabet)
    }

    /// Builds and encrypts one frame and wraps its seed once for both wire representations.
    #[must_use]
    pub(crate) fn formats(
        &self,
        payload: &JsObject,
        seed: [u8; SEED_LENGTH],
    ) -> (String, Vec<u8>) {
        let envelope = self.envelope(payload, seed);
        (
            envelope.encode(&self.alphabet),
            envelope.encode_wire(WireFormat::Raw, &self.alphabet),
        )
    }

    fn envelope(&self, payload: &JsObject, mut seed: [u8; SEED_LENGTH]) -> Envelope {
        let mut frame = frame(payload);
        let padded = frame.len().next_multiple_of(BLOCK_LENGTH);
        let padding = (padded - frame.len()) as u8;
        frame.resize(padded, 0);

        seed[0] = self.seed_marker;
        let key = frame_key(&seed, padding, &self.secret);
        apply(&mut frame, &key, encrypt_block);
        Envelope {
            wrapped_seed: wrap_seed(&seed, &self.modulus),
            padding,
            frame,
        }
    }
}

/// A request body's wire encoding. Newer challenge pages send the envelope bytes directly;
/// older ones send base64 text.
#[derive(Clone, Copy)]
pub(crate) enum WireFormat {
    Base64,
    Raw,
}

/// A request body's parts: the RSA-wrapped seed, the padding byte, and the encrypted frame.
pub(crate) struct Envelope {
    pub(crate) wrapped_seed: [u8; SEED_LENGTH],
    pub(crate) padding: u8,
    pub(crate) frame: Vec<u8>,
}

impl Envelope {
    pub(crate) fn decode(body: &str, engine: &GeneralPurpose) -> Result<Self> {
        let envelope = engine.decode(body).context("decoding the POST envelope")?;
        Self::decode_raw(&envelope)
    }

    /// Decodes base64 text first, falling back to the same envelope's raw binary representation.
    pub(crate) fn decode_wire(body: &[u8], engine: &GeneralPurpose) -> Result<(Self, WireFormat)> {
        if let Ok(body) = std::str::from_utf8(body)
            && let Ok(envelope) = Self::decode(body, engine)
        {
            return Ok((envelope, WireFormat::Base64));
        }
        Self::decode_raw(body).map(|envelope| (envelope, WireFormat::Raw))
    }

    fn decode_raw(body: &[u8]) -> Result<Self> {
        let (wrapped_seed, rest) = body
            .split_first_chunk()
            .context("the POST envelope is shorter than a wrapped seed")?;
        let (&padding, frame) = rest
            .split_first()
            .context("the POST envelope has no padding byte")?;
        ensure!(
            frame.len().is_multiple_of(BLOCK_LENGTH),
            "the POST frame is not whole blocks: {} bytes",
            frame.len()
        );
        ensure!(
            usize::from(padding) < BLOCK_LENGTH,
            "the padding byte is not below a block: {padding}"
        );
        Ok(Self {
            wrapped_seed: *wrapped_seed,
            padding,
            frame: frame.to_vec(),
        })
    }

    #[must_use]
    pub(crate) fn encode(&self, engine: &GeneralPurpose) -> String {
        engine.encode([&self.wrapped_seed[..], &[self.padding], &self.frame].concat())
    }

    #[must_use]
    pub(crate) fn encode_wire(&self, format: WireFormat, engine: &GeneralPurpose) -> Vec<u8> {
        let body = [&self.wrapped_seed[..], &[self.padding], &self.frame].concat();
        match format {
            WireFormat::Base64 => engine.encode(body).into_bytes(),
            WireFormat::Raw => body,
        }
    }

    /// Decrypts the frame with the key derived from `seed` and the session's key-transform
    /// `secret`, and reads its payload.
    pub(crate) fn payload(
        mut self,
        seed: &[u8; SEED_LENGTH],
        secret: &[u8; KEY_LENGTH],
    ) -> Result<Value> {
        let key = frame_key(seed, self.padding, secret);
        apply(&mut self.frame, &key, decrypt_block);
        unframe(&self.frame, self.padding)
    }
}

/// A session's base64 engine. It encodes without padding characters and,
/// as the challenge server does, decodes with or without them.
pub(crate) fn engine(alphabet: &str) -> Result<GeneralPurpose> {
    Ok(GeneralPurpose::new(
        &Alphabet::new(alphabet).context("session base64 alphabet")?,
        GeneralPurposeConfig::new()
            .with_encode_padding(false)
            .with_decode_padding_mode(DecodePaddingMode::Indifferent),
    ))
}

/// Encrypts `seed` with `modulus` using the encoder's textbook RSA.
#[must_use]
pub(crate) fn wrap_seed(seed: &[u8; SEED_LENGTH], modulus: &BigUint) -> [u8; SEED_LENGTH] {
    rsa(seed, &PUBLIC_EXPONENT.into(), modulus)
}

/// Computes `block^exponent mod modulus` as big-endian bytes, left-padded to [`SEED_LENGTH`].
///
/// # Panics
///
/// Panics if a modulus wider than [`SEED_LENGTH`] produces a longer result.
#[must_use]
pub(crate) fn rsa(
    block: &[u8; SEED_LENGTH],
    exponent: &BigUint,
    modulus: &BigUint,
) -> [u8; SEED_LENGTH] {
    let value = BigUint::from_bytes_be(block)
        .modpow(exponent, modulus)
        .to_bytes_be();
    let mut padded = [0; SEED_LENGTH];
    padded[SEED_LENGTH - value.len()..].copy_from_slice(&value);
    padded
}

/// Derives the XTEA key from a seed window selected by `padding`, masked with the session's
/// key-transform secret.
#[must_use]
fn frame_key(seed: &[u8; SEED_LENGTH], padding: u8, secret: &[u8; KEY_LENGTH]) -> [u8; KEY_LENGTH] {
    let start = 40 + 9 * usize::from(padding);
    array::from_fn(|index| seed[start + index] ^ secret[index])
}

/// Builds a frame containing the `fd 01` marker and version, a compression flag, and the
/// serialized payload.
fn frame(payload: &JsObject) -> Vec<u8> {
    let json = format!("  {}  ", js::stringify_object(payload)).into_bytes();
    if json.len() >= COMPRESSION_THRESHOLD {
        let compressed = deflate(&json);
        if compressed.len() < json.len() {
            return [&FRAME_MARKER[..], &[1], &compressed].concat();
        }
    }
    [&FRAME_MARKER[..], &[0], &json].concat()
}

/// Reads a payload from a decrypted frame after removing `padding` zero bytes. Reverses
/// [`frame`].
fn unframe(frame: &[u8], padding: u8) -> Result<Value> {
    use std::io::Read;

    let unpadded = frame
        .len()
        .checked_sub(usize::from(padding))
        .context("the padding overruns the frame")?;
    let (frame, zeros) = frame.split_at(unpadded);
    ensure!(
        zeros.iter().all(|&byte| byte == 0),
        "the frame's padding is not zero bytes"
    );
    let (&flag, payload) = frame
        .strip_prefix(&FRAME_MARKER)
        .context("the frame has no fd 01 marker")?
        .split_first()
        .context("the frame has no compression flag")?;
    let json = match flag {
        0 => payload.to_vec(),
        1 => {
            let mut inflated = Vec::new();
            DeflateDecoder::new(payload)
                // Read one byte past the limit so oversize expansions are rejected, not truncated.
                .take(MAX_INFLATED_PAYLOAD_BYTES as u64 + 1)
                .read_to_end(&mut inflated)
                .context("inflating the frame payload")?;
            ensure!(
                inflated.len() <= MAX_INFLATED_PAYLOAD_BYTES,
                "inflated frame payload limit of 16 MiB exceeded"
            );
            inflated
        }
        flag => bail!("the frame names no compression {flag}"),
    };
    let json = json
        .strip_prefix(b" ")
        .and_then(|json| json.strip_suffix(b" "))
        .context("the frame payload is not space-wrapped JSON")?;
    serde_json::from_slice(json).context("parsing the frame payload")
}

/// Applies `cipher` to each complete block. Block `i` uses a key derived by encrypting `i` and
/// `i + 1`, modulo 256, with the original key.
fn apply(data: &mut [u8], key: &[u8; KEY_LENGTH], cipher: fn([u32; 2], &[u32; 64]) -> [u32; 2]) {
    let base = schedule(words(key));
    let schedules: Vec<_> = (0..=u8::MAX)
        .take(data.len() / BLOCK_LENGTH)
        .map(|index| {
            let [a, b] = encrypt_block([0, index.into()], &base);
            let [c, d] = encrypt_block([0, index.wrapping_add(1).into()], &base);
            schedule([a, b, c, d])
        })
        .collect();
    let (blocks, _) = data.as_chunks_mut::<BLOCK_LENGTH>();
    let keyed_blocks = blocks.iter_mut().zip(schedules.iter().cycle());
    for (block, keys) in keyed_blocks {
        let [a, b] = cipher(words(block), keys);
        block[..4].copy_from_slice(&a.to_be_bytes());
        block[4..].copy_from_slice(&b.to_be_bytes());
    }
}

/// XTEA's round keys, each with its running sum already added.
fn schedule(key: [u32; 4]) -> [u32; 64] {
    let mut keys = [0; 64];
    let mut sum = 0_u32;
    for round in keys.as_chunks_mut::<2>().0 {
        round[0] = sum.wrapping_add(key[(sum & 3) as usize]);
        sum = sum.wrapping_add(DELTA);
        round[1] = sum.wrapping_add(key[(sum >> 11 & 3) as usize]);
    }
    keys
}

fn mix(value: u32) -> u32 {
    ((value << 4) ^ (value >> 5)).wrapping_add(value)
}

fn encrypt_block([mut a, mut b]: [u32; 2], keys: &[u32; 64]) -> [u32; 2] {
    for [first, second] in keys.as_chunks::<2>().0 {
        a = a.wrapping_add(mix(b) ^ first);
        b = b.wrapping_add(mix(a) ^ second);
    }
    [a, b]
}

fn decrypt_block([mut a, mut b]: [u32; 2], keys: &[u32; 64]) -> [u32; 2] {
    let (rounds, _) = keys.as_chunks::<2>();
    for [first, second] in rounds.iter().rev() {
        b = b.wrapping_sub(mix(a) ^ second);
        a = a.wrapping_sub(mix(b) ^ first);
    }
    [a, b]
}

fn words<const N: usize>(bytes: &[u8]) -> [u32; N] {
    array::from_fn(|index| u32::from_be_bytes(bytes.as_chunks().0[index]))
}

/// Removes the response mask before the program runs. `token` is the ray identifier in the
/// request path `/fo/.../<ray>/...`.
pub fn decode_response(body: &[u8], token: &str) -> Result<Vec<u8>> {
    ensure!(token.is_ascii(), "response token must be ASCII");
    let mask = token
        .bytes()
        .chain(b"_0".iter().copied())
        .fold(32_u8, |mask, byte| mask ^ byte);
    let bytes = STANDARD
        .decode(body)
        .context("decoding the response envelope")?;
    // The position term repeats every 65535 bytes, and bytes are reduced modulo 255, not 256.
    Ok(bytes
        .into_iter()
        .enumerate()
        .map(|(index, byte)| {
            (i64::from(byte) - i64::from(mask) - (index % 65_535) as i64).rem_euclid(255) as u8
        })
        .collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    const ALPHABET: &str = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

    #[test]
    fn rejects_parameters_the_encoding_cannot_use() {
        let modulus = BigUint::from(1u8) << (SEED_LENGTH * 8 - 1);
        let secret = [7; KEY_LENGTH];
        assert!(Codec::try_new(ALPHABET, modulus.clone(), secret, 3).is_ok());
        assert!(Codec::try_new(ALPHABET, modulus.clone(), secret, 0x80).is_err());
        for bad in [BigUint::ZERO, BigUint::from(3u8), modulus.clone() << 1] {
            assert!(
                Codec::try_new(ALPHABET, bad, secret, 2).is_err(),
                "a zero or narrow modulus would reach modpow or under-size the envelope; a wide \
                 one would overflow it"
            );
        }
        for alphabet in [&ALPHABET[1..], "é".repeat(32).as_str(), &"A".repeat(64)] {
            assert!(Codec::try_new(alphabet, modulus.clone(), secret, 2).is_err());
        }
    }

    fn deflate_frame(json: &[u8]) -> Vec<u8> {
        use std::io::Write;

        use flate2::Compression;
        use flate2::write::DeflateEncoder;

        let mut encoder = DeflateEncoder::new(Vec::new(), Compression::fast());
        encoder.write_all(json).unwrap();
        let compressed = encoder.finish().unwrap();
        [&FRAME_MARKER[..], &[1], &compressed].concat()
    }

    fn raw_wire_fixture() -> Vec<u8> {
        let mut body = vec![0xff; SEED_LENGTH];
        body.push(7);
        body.extend([0x5a; 2664]);
        body
    }

    #[test]
    fn wire_decode_supports_base64_text_and_raw_binary() {
        let engine = engine(ALPHABET).unwrap();
        let raw = raw_wire_fixture();
        assert_eq!(raw.len(), 2793);

        let text = engine.encode(&raw);
        let (decoded, format) = Envelope::decode_wire(text.as_bytes(), &engine).unwrap();
        assert!(matches!(format, WireFormat::Base64));
        assert_eq!(decoded.wrapped_seed, [0xff; SEED_LENGTH]);
        assert_eq!(decoded.padding, 7);
        assert_eq!(decoded.frame, raw[SEED_LENGTH + 1..]);
        assert_eq!(decoded.encode_wire(format, &engine), text.into_bytes());

        let (decoded, format) = Envelope::decode_wire(&raw, &engine).unwrap();
        assert!(matches!(format, WireFormat::Raw));
        assert_eq!(decoded.wrapped_seed, [0xff; SEED_LENGTH]);
        assert_eq!(decoded.padding, 7);
        assert_eq!(decoded.frame, raw[SEED_LENGTH + 1..]);
        assert_eq!(decoded.encode_wire(format, &engine), raw);
    }

    #[test]
    fn wire_decode_rejects_malformed_text_and_raw_binary() {
        let engine = engine(ALPHABET).unwrap();
        let raw = raw_wire_fixture();
        let mut bad_padding = raw.clone();
        bad_padding[SEED_LENGTH] = 8;
        let mut bad_text = engine.encode(&raw).into_bytes();
        bad_text[0] = b'!';
        for body in [
            bad_text,
            b"not base64!".to_vec(),
            raw[..SEED_LENGTH - 1].to_vec(),
            raw[..SEED_LENGTH].to_vec(),
            raw[..raw.len() - 1].to_vec(),
            bad_padding,
        ] {
            assert!(
                Envelope::decode_wire(&body, &engine).is_err(),
                "accepted a malformed text or raw envelope"
            );
        }
    }

    #[test]
    fn compressed_frame_with_valid_json_still_decodes() {
        let text = "x".repeat(512);
        let json = format!(" {{\"text\":\"{text}\"}} ");
        assert_eq!(
            unframe(&deflate_frame(json.as_bytes()), 0).unwrap(),
            serde_json::json!({"text": text})
        );
    }

    #[test]
    fn compressed_frame_rejects_json_expanding_beyond_16_mib() {
        let json = format!(" \"{}\" ", "x".repeat(16 * 1024 * 1024));
        let frame = deflate_frame(json.as_bytes());
        assert!(
            frame.len() < 128 * 1024,
            "the ciphertext must stay small to exercise the independent expansion limit: {}",
            frame.len()
        );
        let error = match unframe(&frame, 0) {
            Ok(_) => panic!("a small Deflate bomb was accepted as an expanded frame"),
            Err(error) => error,
        };
        assert!(error.to_string().contains("16 MiB"), "{error:#}");
    }

    #[test]
    fn native_live15_raw_envelope_matches_saved_orchestrator_with_fixed_seed() {
        use std::{env, fs};

        let Some(path) = env::var_os("CFSOLVE_LIVE15_CODEC_FIXTURE") else {
            return;
        };
        let fixture: Value = serde_json::from_str(
            &fs::read_to_string(&path).expect("the independent JavaScript fixture is readable"),
        )
        .expect("the independent JavaScript fixture parses");
        let decode_hex = |text: &str| {
            text.as_bytes()
                .as_chunks::<2>()
                .0
                .iter()
                .map(|pair| {
                    let digit = |byte: u8| (byte as char).to_digit(16).expect("a hex digit") as u8;
                    digit(pair[0]) << 4 | digit(pair[1])
                })
                .collect::<Vec<_>>()
        };
        let expected = |stage: &str| decode_hex(fixture["stages"][stage]["hex"].as_str().unwrap());
        let assert_stage = |stage: &str, actual: &[u8], expected: &[u8]| {
            if actual != expected {
                let index = actual
                    .iter()
                    .zip(expected)
                    .position(|(actual, expected)| actual != expected)
                    .unwrap_or(actual.len().min(expected.len()));
                panic!(
                    "first codec difference at {stage}, byte {index}: actual={} expected={} \
                     (actual length {}, expected length {})",
                    actual
                        .get(index)
                        .map_or_else(|| "EOF".into(), |byte| byte.to_string()),
                    expected
                        .get(index)
                        .map_or_else(|| "EOF".into(), |byte| byte.to_string()),
                    actual.len(),
                    expected.len(),
                );
            }
            eprintln!(
                "{stage}: {} bytes, matches independent JavaScript",
                actual.len()
            );
        };
        let json_text = fixture["json_text"].as_str().unwrap();
        assert_stage(
            "JavaScript fixture JSON",
            json_text.as_bytes(),
            &expected("json_bytes"),
        );
        let payload: JsObject = serde_json::from_str(
            json_text
                .strip_prefix("  ")
                .and_then(|json| json.strip_suffix("  "))
                .expect("the JavaScript fixture uses two spaces on each side"),
        )
        .expect("the JavaScript payload parses");
        let secret: [u8; KEY_LENGTH] = decode_hex(fixture["config"]["secret"].as_str().unwrap())
            .try_into()
            .expect("the fixture secret is 16 bytes");
        let codec = Codec::try_new(
            fixture["config"]["alphabet"].as_str().unwrap(),
            BigUint::parse_bytes(
                fixture["config"]["modulus"].as_str().unwrap().as_bytes(),
                16,
            )
            .expect("the fixture modulus parses"),
            secret,
            fixture["config"]["seed_marker"].as_u64().unwrap() as u8,
        )
        .expect("the JavaScript codec configuration is valid");
        let mut seed = [0x42; SEED_LENGTH];

        let json = format!("  {}  ", js::stringify_object(&payload)).into_bytes();
        assert_stage("space-wrapped JSON", &json, &expected("json_bytes"));
        assert_stage("deflate", &deflate(&json), &expected("deflate"));
        let plaintext = frame(&payload);
        assert_stage("fd01 frame", &plaintext, &expected("frame"));
        let padded_length = plaintext.len().next_multiple_of(BLOCK_LENGTH);
        let padding = (padded_length - plaintext.len()) as u8;
        assert_stage(
            "padding",
            &[padding],
            &[fixture["stages"]["padding"]["value"].as_u64().unwrap() as u8],
        );
        let mut padded = plaintext;
        padded.resize(padded_length, 0);
        assert_stage("zero-padded frame", &padded, &expected("padded_frame"));
        seed[0] = codec.seed_marker;
        let key = frame_key(&seed, padding, &codec.secret);
        assert_stage("selected key", &key, &expected("selected_key"));
        assert_stage(
            "wrapped seed",
            &wrap_seed(&seed, &codec.modulus),
            &expected("wrappedSeed"),
        );
        let mut encrypted = padded;
        apply(&mut encrypted, &key, encrypt_block);
        assert_stage("encrypted frame", &encrypted, &expected("encrypted_frame"));
        let (base64, raw) = codec.formats(&payload, [0x42; SEED_LENGTH]);
        assert_eq!(
            engine(&codec.alphabet_text)
                .unwrap()
                .decode(base64)
                .unwrap(),
            raw,
            "base64 and raw wire formats encode different envelope bytes"
        );
        assert_stage("final raw envelope", &raw, &expected("raw"));
    }

    #[test]
    fn response_position_wraps_at_65535() {
        let token = "abcdef0123456789";
        let mask = token
            .bytes()
            .chain(b"_0".iter().copied())
            .fold(32_u8, |mask, byte| mask ^ byte);
        let plaintext: Vec<_> = (0..65538).map(|index| (index % 254) as u8).collect();
        let masked: Vec<_> = plaintext
            .iter()
            .enumerate()
            .map(|(index, &byte)| {
                ((usize::from(byte) + usize::from(mask) + index % 65535) % 255) as u8
            })
            .collect();
        assert_eq!(
            decode_response(STANDARD.encode(masked).as_bytes(), token).unwrap(),
            plaintext
        );
    }
}
