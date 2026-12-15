//! Raw fixed-Huffman DEFLATE shared by the challenge and JSD request codecs.

use std::iter;

const LENGTH_BASES: [usize; 29] = [
    3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31, 35, 43, 51, 59, 67, 83, 99, 115, 131,
    163, 195, 227, 258,
];
const LENGTH_EXTRA_BITS: [u32; 29] = [
    0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0,
];
const DISTANCE_BASES: [usize; 30] = [
    1, 2, 3, 4, 5, 7, 9, 13, 17, 25, 33, 49, 65, 97, 129, 193, 257, 385, 513, 769, 1025, 1537,
    2049, 3073, 4097, 6145, 8193, 12289, 16385, 24577,
];
const DISTANCE_EXTRA_BITS: [u32; 30] = [
    0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 13,
    13,
];
const MAXIMUM_MATCH: usize = 258;
const WINDOW: usize = 32_768;

/// Encodes one fixed-Huffman block, checking at most two candidates per three-byte hash.
pub(crate) fn deflate(input: &[u8]) -> Vec<u8> {
    let mut out = Bits::default();
    out.write(0b011, 3);
    let mut chains = Chains {
        heads: vec![None; 8192],
        links: vec![None; WINDOW],
    };
    let mut position = 0;
    while position < input.len() {
        let (mut length, mut distance) = (0, 0);
        if position + 3 <= input.len() {
            let limit = MAXIMUM_MATCH.min(input.len() - position);
            let candidates = iter::successors(chains.insert(input, position), |&earlier| {
                chains.before(earlier)
            });
            let nearest = candidates
                .take_while(|&earlier| earlier < position && position - earlier <= WINDOW)
                .take(2);
            for earlier in nearest {
                let matched = (0..limit)
                    .take_while(|&offset| input[earlier + offset] == input[position + offset])
                    .count();
                if matched > length && matched > 2 {
                    (length, distance) = (matched, position - earlier);
                    if matched == limit {
                        break;
                    }
                }
            }
        }
        if length > 2 {
            out.back_reference(length, distance);
            let covered =
                (position + 1..position + length).take_while(|&skipped| skipped + 3 <= input.len());
            for skipped in covered {
                chains.insert(input, skipped);
            }
            position += length;
        } else {
            out.symbol(usize::from(input[position]));
            position += 1;
        }
    }
    out.symbol(256);
    out.finish()
}

struct Chains {
    heads: Vec<Option<usize>>,
    links: Vec<Option<usize>>,
}

impl Chains {
    fn insert(&mut self, input: &[u8], position: usize) -> Option<usize> {
        let hash = (usize::from(input[position]) << 5
            ^ usize::from(input[position + 1]) << 2
            ^ usize::from(input[position + 2]))
            & 8191;
        let previous = self.heads[hash].replace(position);
        self.links[position % WINDOW] = previous;
        previous
    }

    fn before(&self, position: usize) -> Option<usize> {
        self.links[position % WINDOW]
    }
}

#[derive(Default)]
struct Bits {
    bytes: Vec<u8>,
    pending: u32,
    count: u32,
}

impl Bits {
    fn write(&mut self, value: u32, bits: u32) {
        self.pending |= value << self.count;
        self.count += bits;
        while self.count >= 8 {
            self.bytes.push(self.pending as u8);
            self.pending >>= 8;
            self.count -= 8;
        }
    }

    fn symbol(&mut self, symbol: usize) {
        let (code, bits) = match symbol {
            0..144 => (0x30 + symbol, 8),
            144..256 => (0x190 + symbol - 144, 9),
            256..280 => (symbol - 256, 7),
            _ => (0xc0 + symbol - 280, 8),
        };
        self.write(reverse(code, bits), bits);
    }

    fn back_reference(&mut self, length: usize, distance: usize) {
        let code = (0..LENGTH_BASES.len())
            .find(|&code| length < LENGTH_BASES[code] + (1 << LENGTH_EXTRA_BITS[code]))
            .expect("matches are at most 258 bytes long");
        self.symbol(257 + code);
        self.write(
            (length - LENGTH_BASES[code]) as u32,
            LENGTH_EXTRA_BITS[code],
        );
        let code = (0..DISTANCE_BASES.len())
            .find(|&code| distance < DISTANCE_BASES[code] + (1 << DISTANCE_EXTRA_BITS[code]))
            .expect("matches are at most 32768 bytes back");
        self.write(reverse(code, 5), 5);
        self.write(
            (distance - DISTANCE_BASES[code]) as u32,
            DISTANCE_EXTRA_BITS[code],
        );
    }

    fn finish(mut self) -> Vec<u8> {
        if self.count > 0 {
            self.bytes.push(self.pending as u8);
        }
        self.bytes
    }
}

fn reverse(code: usize, bits: u32) -> u32 {
    (code as u32).reverse_bits() >> (32 - bits)
}

#[cfg(test)]
mod tests {
    use std::io::Read;

    use flate2::read::DeflateDecoder;

    use super::*;

    #[test]
    fn round_trips_through_an_independent_inflater() {
        let mut noise = 0x2545_f491_u32;
        let random: Vec<u8> = (0..70_000)
            .map(|_| {
                noise ^= noise << 13;
                noise ^= noise >> 17;
                noise ^= noise << 5;
                noise as u8
            })
            .collect();
        let mut far = random[..WINDOW - 10].to_vec();
        far.extend_from_slice(&random[..300]);
        let inputs: [&[u8]; 7] = [
            b"",
            b"a",
            b"abcabcabcabcabcabcabc",
            &[b'x'; 1000],
            br#"{"a":1,"b":[1,2,3],"c":{"a":1,"b":[1,2,3]}}"#,
            &random,
            &far,
        ];
        for input in inputs {
            let mut inflated = Vec::new();
            DeflateDecoder::new(&deflate(input)[..])
                .read_to_end(&mut inflated)
                .unwrap();
            assert!(inflated == input, "{} bytes", input.len());
        }
    }
}
