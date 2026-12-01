use ours_json::{Node, Value};

use crate::{Cx, Decode, Encode, Result, decode_array};

const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

/// Go's `[]byte`: a base64 string, or an array of numbers. `None` is a nil slice, which encodes
/// as `null`; an empty slice encodes as `""`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct ByteSlice(pub Option<Vec<u8>>);

impl Decode for ByteSlice {
    fn decode(&mut self, node: &Node, cx: &mut Cx) -> Result<()> {
        match &node.value {
            Value::Null => {
                self.0 = None;
                Ok(())
            }
            Value::String(text) => {
                self.0 = Some(base64_decode(text).map_err(|offset| {
                    cx.error(
                        node,
                        format_args!("not base64: a bad character at byte {offset}"),
                    )
                })?);
                Ok(())
            }
            Value::Array(items) => decode_array(self.0.get_or_insert_with(Vec::new), items, cx),
            _ => Err(cx.type_error(node, "[]uint8")),
        }
    }
}

impl Encode for ByteSlice {
    fn encode(&self) -> Value {
        match &self.0 {
            Some(bytes) => Value::String(base64_encode(bytes)),
            None => Value::Null,
        }
    }

    fn is_empty_value(&self) -> bool {
        self.0.as_ref().is_none_or(Vec::is_empty)
    }
}

pub fn base64_encode(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let group = (u32::from(chunk[0]) << 16)
            | (u32::from(chunk.get(1).copied().unwrap_or(0)) << 8)
            | u32::from(chunk.get(2).copied().unwrap_or(0));
        for index in 0..4 {
            if index <= chunk.len() {
                out.push(char::from(
                    ALPHABET[((group >> (18 - 6 * index)) & 63) as usize],
                ));
            } else {
                out.push('=');
            }
        }
    }
    out
}

/// `base64.StdEncoding.Decode`: padding required, line breaks ignored, nonzero trailing bits
/// accepted. The error is the offset of the first bad input byte.
pub fn base64_decode(text: &str) -> Result<Vec<u8>, usize> {
    let input: Vec<(usize, u8)> = text
        .bytes()
        .enumerate()
        .filter(|&(_, byte)| byte != b'\r' && byte != b'\n')
        .collect();
    let mut out = Vec::with_capacity(input.len() / 4 * 3);
    for (quantum_index, quantum) in input.chunks(4).enumerate() {
        let last = (quantum_index + 1) * 4 >= input.len();
        let mut group: u32 = 0;
        let mut length = 0;
        for (position, &(offset, byte)) in quantum.iter().enumerate() {
            if byte == b'=' {
                let valid = last
                    && quantum.len() == 4
                    && match position {
                        2 => quantum[3].1 == b'=',
                        3 => true,
                        _ => false,
                    };
                if !valid {
                    return Err(offset);
                }
                break;
            }
            let value = ALPHABET.iter().position(|&c| c == byte).ok_or(offset)?;
            group |= (value as u32) << (18 - 6 * position);
            length += 1;
        }
        if length < 4 && (quantum.len() < 4 || length < 2) {
            return Err(quantum[0].0);
        }
        let bytes = group.to_be_bytes();
        out.extend_from_slice(&bytes[1..length]);
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn base64_like_go() {
        let cases = [
            ("", &b""[..]),
            ("AA==", b"\0"),
            ("AAE=", b"\0\x01"),
            ("AAEC", b"\0\x01\x02"),
            ("QQ\r\n==", b"A"),
            ("QR==", b"A"),
        ];
        for (text, bytes) in cases {
            assert_eq!(base64_decode(text).as_deref(), Ok(bytes), "{text}");
            if !text.contains('\n') && text != "QR==" {
                assert_eq!(base64_encode(bytes), text);
            }
        }
        for text in [
            "A", "AA", "AAA", "AA=", "A===", "====", "AA==AA==", "AA=A", "AA*A", "AAAAA",
        ] {
            assert!(base64_decode(text).is_err(), "{text}");
        }
    }
}
