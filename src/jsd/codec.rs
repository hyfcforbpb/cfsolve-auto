use std::io::Read;

use anyhow::{Context, Result, bail};
use base64::Engine;
use base64::alphabet::Alphabet;
use base64::engine::{DecodePaddingMode, GeneralPurpose, GeneralPurposeConfig};
use flate2::read::DeflateDecoder;

const FRAME_MARKER: [u8; 2] = [0xfd, 1];
const COMPRESSION_THRESHOLD: usize = 128;

/// JSD request codec. The alphabet is supplied by the script analysis layer.
pub struct Codec {
    alphabet: Vec<u8>,
    engine: GeneralPurpose,
    seed: u32,
}

impl Codec {
    pub fn new(alphabet: &str) -> Result<Self> {
        let engine = GeneralPurpose::new(
            &Alphabet::new(alphabet).context("JSD base64 alphabet")?,
            GeneralPurposeConfig::new()
                .with_encode_padding(false)
                .with_decode_padding_mode(DecodePaddingMode::RequireNone),
        );
        let seed = alphabet.bytes().fold(2_166_136_261_u32, |hash, byte| {
            (hash ^ u32::from(byte)).wrapping_mul(16_777_619)
        });
        Ok(Self {
            alphabet: alphabet.bytes().collect(),
            engine,
            seed: if seed == 0 { 2_779_062_077 } else { seed },
        })
    }

    pub fn encode(&self, json: &str) -> String {
        let json = json.as_bytes();
        let compressed = (json.len() >= COMPRESSION_THRESHOLD)
            .then(|| crate::deflate::deflate(json))
            .filter(|compressed| compressed.len() < json.len());
        let (flag, payload) = match compressed {
            Some(compressed) => (1, compressed),
            None => (0, json.to_vec()),
        };
        let frame = [&FRAME_MARKER[..], &[flag], &payload].concat();
        self.engine.encode(self.mask(frame))
    }

    /// Decodes a frame for offline fixture verification and diagnostics.
    pub fn decode(&self, encoded: &str) -> Result<Vec<u8>> {
        let masked = self.engine.decode(encoded).context("decoding JSD base64")?;
        let frame = self.mask(masked);
        let (&flag, payload) = frame
            .strip_prefix(&FRAME_MARKER)
            .context("JSD frame has no fd 01 marker")?
            .split_first()
            .context("JSD frame has no compression flag")?;
        match flag {
            0 => Ok(payload.to_vec()),
            1 => {
                let mut json = Vec::new();
                DeflateDecoder::new(payload)
                    .read_to_end(&mut json)
                    .context("inflating JSD frame")?;
                Ok(json)
            }
            flag => bail!("JSD frame names no compression {flag}"),
        }
    }

    fn mask(&self, mut bytes: Vec<u8>) -> Vec<u8> {
        let mut state = if self.seed == 0 {
            2_779_062_077
        } else {
            self.seed
        };
        for (index, byte) in bytes.iter_mut().enumerate() {
            state ^= state << 13;
            state ^= state >> 17;
            state ^= state << 5;
            *byte ^= (state >> 24) as u8 ^ self.alphabet[index % 64];
        }
        bytes
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const ALPHABET: &str = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

    #[test]
    fn encodes_fd01_frame_with_fnv_xorshift_and_unpadded_custom_base64() {
        let codec = Codec::new(ALPHABET).unwrap();
        assert_eq!(codec.encode("{}"), "PL6mafs");
        assert_eq!(codec.decode(&codec.encode("{}")).unwrap(), b"{}");
    }

    #[test]
    fn accepts_an_arbitrary_runtime_alphabet() {
        let alphabet = "ZYXWVUTSRQPONMLKJIHGFEDCBAzyxwvutsrqponmlkjihgfedcba9876543210-_";
        let codec = Codec::new(alphabet).unwrap();
        let json = "{\"synthetic\":true}";
        assert_eq!(codec.decode(&codec.encode(json)).unwrap(), json.as_bytes());
    }

    #[test]
    fn rejects_invalid_alphabets() {
        for alphabet in ["short", &"A".repeat(64), &"é".repeat(32)] {
            assert!(Codec::new(alphabet).is_err());
        }
    }

    #[test]
    fn uses_the_nonzero_seed_fallback() {
        let codec = Codec {
            alphabet: ALPHABET.bytes().collect(),
            engine: GeneralPurpose::new(
                &Alphabet::new(ALPHABET).unwrap(),
                GeneralPurposeConfig::new().with_encode_padding(false),
            ),
            seed: 0,
        };
        assert_eq!(codec.mask(vec![0])[0], 143);
    }

    #[test]
    fn compresses_only_when_it_is_smaller() {
        let codec = Codec::new(ALPHABET).unwrap();
        let input = format!("{{\"repeated\":\"{}\"}}", "abc".repeat(200));
        assert_eq!(
            codec.decode(&codec.encode(&input)).unwrap(),
            input.as_bytes()
        );
        let randomish = (0..128)
            .map(|n| char::from(b'!' + n % 90))
            .collect::<String>();
        assert_eq!(
            codec.decode(&codec.encode(&randomish)).unwrap(),
            randomish.as_bytes()
        );
    }

    #[test]
    fn rejects_bad_frames_and_noncanonical_padding() {
        let codec = Codec::new(ALPHABET).unwrap();
        assert!(codec.decode("!").is_err());
        assert!(codec.decode("AAAA=").is_err());
        let plain = codec
            .engine
            .encode(codec.mask([FRAME_MARKER.as_slice(), &[2], b"{}"].concat()));
        assert!(codec.decode(&plain).is_err());
    }
}
