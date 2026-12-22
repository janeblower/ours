//! Huffman decoding of HPACK string literals (RFC 7541, section 5.2).
use super::Error;
use super::huffman_table::CODES;
use std::sync::OnceLock;

const EOS: u16 = 256;
const MAX_LEN: usize = 30;

/// The code is canonical: codes of one length are consecutive in symbol order, so decoding needs
/// only the first code of each length and the symbols sorted by length.
struct Canonical {
    first: [u32; MAX_LEN + 1],
    count: [u32; MAX_LEN + 1],
    start: [u16; MAX_LEN + 1],
    symbols: [u16; 257],
}

fn canonical() -> &'static Canonical {
    static TABLE: OnceLock<Canonical> = OnceLock::new();
    TABLE.get_or_init(|| {
        let mut table = Canonical {
            first: [0; MAX_LEN + 1],
            count: [0; MAX_LEN + 1],
            start: [0; MAX_LEN + 1],
            symbols: [0; 257],
        };
        let mut order: Vec<u16> = (0..257).collect();
        order.sort_by_key(|&symbol| (CODES[usize::from(symbol)].1, symbol));
        for (at, &symbol) in order.iter().enumerate() {
            let (code, len) = CODES[usize::from(symbol)];
            let len = usize::from(len);
            if table.count[len] == 0 {
                table.first[len] = code;
                table.start[len] = at as u16;
            }
            table.count[len] += 1;
            table.symbols[at] = symbol;
        }
        table
    })
}

/// The length of `input` Huffman-coded, padding included.
pub fn encoded_len(input: &[u8]) -> usize {
    let bits: usize = input
        .iter()
        .map(|&byte| usize::from(CODES[usize::from(byte)].1))
        .sum();
    bits.div_ceil(8)
}

/// Appends the decoded `input` to `out`.
pub fn decode(input: &[u8], out: &mut Vec<u8>) -> Result<(), Error> {
    let table = canonical();
    let mut code = 0u32;
    let mut len = 0usize;
    for &byte in input {
        for shift in (0..8).rev() {
            code = (code << 1) | u32::from((byte >> shift) & 1);
            len += 1;
            if table.count[len] > 0
                && code >= table.first[len]
                && code - table.first[len] < table.count[len]
            {
                let symbol = table.symbols
                    [usize::from(table.start[len]) + (code - table.first[len]) as usize];
                if symbol == EOS {
                    return Err(Error::Huffman);
                }
                out.push(symbol as u8);
                code = 0;
                len = 0;
            } else if len == MAX_LEN {
                return Err(Error::Huffman);
            }
        }
    }
    // Padding is the most significant bits of EOS, so all ones, and shorter than a byte.
    if len > 7 || code != (1 << len) - 1 {
        return Err(Error::Huffman);
    }
    Ok(())
}

pub(super) fn encode(input: &[u8], out: &mut Vec<u8>) {
    let (mut acc, mut bits) = (0u64, 0u32);
    for &byte in input {
        let (code, len) = CODES[usize::from(byte)];
        acc = (acc << len) | u64::from(code);
        bits += u32::from(len);
        while bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
        }
    }
    if bits > 0 {
        out.push(((acc << (8 - bits)) | ((1 << (8 - bits)) - 1)) as u8);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hpack::tests::hex_bytes;

    #[test]
    fn the_table_is_the_canonical_code_of_its_lengths() {
        let mut order: Vec<usize> = (0..257).collect();
        order.sort_by_key(|&symbol| (CODES[symbol].1, symbol));
        let mut code = 0u32;
        let mut previous = CODES[order[0]].1;
        for (at, &symbol) in order.iter().enumerate() {
            let len = CODES[symbol].1;
            if at > 0 {
                code = (code + 1) << (len - previous);
            }
            previous = len;
            assert_eq!(CODES[symbol].0, code, "symbol {symbol}");
        }
        assert_eq!(code, (1 << 30) - 1, "EOS is the last code, all ones");
    }

    #[test]
    fn every_byte_round_trips() {
        let all: Vec<u8> = (0..=255).collect();
        let mut out = Vec::new();
        let mut coded = Vec::new();
        encode(&all, &mut coded);
        decode(&coded, &mut out).unwrap();
        assert_eq!(out, all);
    }

    #[test]
    fn rfc_7541_c4_strings() {
        let cases: [(&str, &str); 3] = [
            ("f1e3c2e5f23a6ba0ab90f4ff", "www.example.com"),
            ("a8eb10649cbf", "no-cache"),
            ("25a849e95ba97d7f", "custom-key"),
        ];
        for (hex, text) in cases {
            let mut out = Vec::new();
            decode(&hex_bytes(hex), &mut out).unwrap();
            assert_eq!(out, text.as_bytes());
        }
    }

    #[test]
    fn bad_padding_and_eos_are_rejected() {
        // "a" is 00011; padding with zeros or by a whole byte is invalid.
        assert_eq!(decode(&[0b0001_1000], &mut Vec::new()), Err(Error::Huffman));
        assert_eq!(
            decode(&[0b0001_1111, 0xff], &mut Vec::new()),
            Err(Error::Huffman)
        );
        assert_eq!(
            decode(&[0xff, 0xff, 0xff, 0xfc], &mut Vec::new()),
            Err(Error::Huffman)
        );
        let mut out = Vec::new();
        decode(&[0b0001_1111], &mut out).unwrap();
        assert_eq!(out, b"a");
    }
}
