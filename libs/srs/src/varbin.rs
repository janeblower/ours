//! The primitives of the binary format, as sing's `varbin` and Go's `encoding/binary` read them:
//! unsigned varints, big-endian integers, and slices prefixed with their length.
//!
//! A length is not trusted: slices grow as their elements arrive, so a file claiming more than it
//! holds fails at its end instead of allocating what it claims.

use std::io::{BufRead, Read};

/// How many elements a slice grows by at a time.
const CHUNK: u64 = 4096;

fn eof(at_start: bool) -> String {
    if at_start { "EOF" } else { "unexpected EOF" }.to_string()
}

fn exact(reader: &mut impl Read, buf: &mut [u8]) -> Result<(), String> {
    reader.read_exact(buf).map_err(|error| match error.kind() {
        std::io::ErrorKind::UnexpectedEof => eof(false),
        _ => error.to_string(),
    })
}

pub fn byte(reader: &mut impl BufRead) -> Result<u8, String> {
    let mut buf = [0];
    match reader.read(&mut buf) {
        Ok(0) => Err(eof(true)),
        Ok(_) => Ok(buf[0]),
        Err(error) => Err(error.to_string()),
    }
}

/// Go's `binary.ReadUvarint`.
pub fn uvarint(reader: &mut impl BufRead) -> Result<u64, String> {
    let mut value = 0u64;
    for index in 0..10 {
        let byte = byte(reader).map_err(|error| if index > 0 { eof(false) } else { error })?;
        if byte < 0x80 {
            if index == 9 && byte > 1 {
                break;
            }
            return Ok(value | (u64::from(byte) << (7 * index)));
        }
        value |= u64::from(byte & 0x7f) << (7 * index);
    }
    Err("binary: varint overflows a 64-bit integer".to_string())
}

pub fn u64_be(reader: &mut impl BufRead) -> Result<u64, String> {
    let mut buf = [0; 8];
    exact(reader, &mut buf)?;
    Ok(u64::from_be_bytes(buf))
}

/// A bool as `binary.Read` takes one: any byte but zero is true.
pub fn boolean(reader: &mut impl BufRead) -> Result<bool, String> {
    byte(reader).map(|byte| byte != 0)
}

/// `count` elements of `N` bytes each.
fn elements<const N: usize, T>(
    reader: &mut impl BufRead,
    count: u64,
    decode: fn([u8; N]) -> T,
) -> Result<Vec<T>, String> {
    let mut result = Vec::new();
    let mut left = count;
    while left > 0 {
        let chunk = left.min(CHUNK);
        result.reserve(chunk as usize);
        for _ in 0..chunk {
            let mut buf = [0; N];
            exact(reader, &mut buf)?;
            result.push(decode(buf));
        }
        left -= chunk;
    }
    Ok(result)
}

pub fn u16_slice(reader: &mut impl BufRead) -> Result<Vec<u16>, String> {
    let count = uvarint(reader)?;
    elements(reader, count, u16::from_be_bytes)
}

pub fn u64_slice(reader: &mut impl BufRead) -> Result<Vec<u64>, String> {
    let count = uvarint(reader)?;
    elements(reader, count, u64::from_be_bytes)
}

pub fn bytes(reader: &mut impl BufRead) -> Result<Vec<u8>, String> {
    let count = uvarint(reader)?;
    let mut result = Vec::new();
    let read = reader
        .by_ref()
        .take(count)
        .read_to_end(&mut result)
        .map_err(|error| error.to_string())?;
    if (read as u64) < count {
        return Err(eof(false));
    }
    Ok(result)
}

/// Strings are bytes in Go; ones that are not UTF-8 are kept as close as Rust allows.
pub fn strings(reader: &mut impl BufRead) -> Result<Vec<String>, String> {
    let count = uvarint(reader)?;
    let mut result = Vec::new();
    for _ in 0..count {
        let bytes = bytes(reader)?;
        result.push(String::from_utf8_lossy_owned(bytes));
    }
    Ok(result)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn varints_as_go_reads_them() {
        assert_eq!(uvarint(&mut &[0x00][..]), Ok(0));
        assert_eq!(uvarint(&mut &[0xac, 0x02][..]), Ok(300));
        assert_eq!(
            uvarint(&mut &[0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x01][..]),
            Ok(u64::MAX)
        );
        assert!(
            uvarint(&mut &[0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x02][..])
                .unwrap_err()
                .contains("overflows")
        );
        assert_eq!(uvarint(&mut &[][..]).unwrap_err(), "EOF");
        assert_eq!(uvarint(&mut &[0x80][..]).unwrap_err(), "unexpected EOF");
    }

    #[test]
    fn slices_longer_than_the_data_fail_without_allocating_them() {
        let mut data = vec![0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x01];
        data.extend_from_slice(&[0, 1, 0, 2]);
        assert_eq!(u16_slice(&mut &data[..]).unwrap_err(), "unexpected EOF");
        assert_eq!(bytes(&mut &data[..]).unwrap_err(), "unexpected EOF");
        assert_eq!(u16_slice(&mut &[2, 0, 1, 0, 2][..]), Ok(vec![1, 2]));
    }

    #[test]
    fn strings_replace_invalid_utf8_as_go_does() {
        let mut data = &[3, 0, 2, b'o', b'k', 3, b'a', 0xff, b'b'][..];
        assert_eq!(
            strings(&mut data),
            Ok(vec![String::new(), "ok".into(), "a\u{fffd}b".into()])
        );
        assert!(data.is_empty());
    }
}
