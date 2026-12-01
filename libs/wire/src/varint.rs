//! Variable-length integers: LEB128 as Go's `binary.PutUvarint` writes it (sing-mux lengths) and
//! QUIC's (RFC 9000 §16), which HTTP/3 and Hysteria 2 write. The two do not share a byte.

/// LEB128: seven bits a byte, low first, the high bit set while more follow.
pub mod leb128 {
    /// Go's `binary.MaxVarintLen64`.
    pub const MAX_LEN: usize = 10;

    /// More than 64 bits: a tenth byte above 1, or an eleventh byte.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub struct Overflow;

    pub fn put(out: &mut Vec<u8>, mut value: u64) {
        while value >= 0x80 {
            out.push(value as u8 | 0x80);
            value >>= 7;
        }
        out.push(value as u8);
    }

    /// Takes a varint a byte at a time, as `binary.ReadUvarint` does.
    #[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
    pub struct Reader {
        value: u64,
        shift: u32,
    }

    impl Reader {
        /// The value once `byte` ends it.
        pub fn push(&mut self, byte: u8) -> Result<Option<u64>, Overflow> {
            if self.shift == 63 && byte > 1 {
                return Err(Overflow);
            }
            self.value |= u64::from(byte & 0x7f) << self.shift;
            if byte & 0x80 == 0 {
                return Ok(Some(self.value));
            }
            self.shift += 7;
            Ok(None)
        }
    }

    /// The varint at the start of `data` and its length; `Ok(None)` when `data` ends inside it.
    pub fn get(data: &[u8]) -> Result<Option<(u64, usize)>, Overflow> {
        let mut reader = Reader::default();
        for (at, &byte) in data.iter().enumerate() {
            if let Some(value) = reader.push(byte)? {
                return Ok(Some((value, at + 1)));
            }
        }
        Ok(None)
    }
}

/// QUIC's: the top two bits of the first byte give the length, 1, 2, 4 or 8 bytes, big-endian.
pub mod quic {
    pub const MAX: u64 = (1 << 62) - 1;

    /// Appends `value`, which must fit 62 bits.
    pub fn put(out: &mut Vec<u8>, value: u64) {
        if value < 1 << 6 {
            out.push(value as u8);
        } else if value < 1 << 14 {
            out.extend_from_slice(&(value as u16 | 0x4000).to_be_bytes());
        } else if value < 1 << 30 {
            out.extend_from_slice(&(value as u32 | 0x8000_0000).to_be_bytes());
        } else {
            assert!(value <= MAX, "{value:#x} does not fit 62 bits");
            out.extend_from_slice(&(value | 0xc000_0000_0000_0000).to_be_bytes());
        }
    }

    /// The length of the varint that starts with `first`.
    pub fn len(first: u8) -> usize {
        1 << (first >> 6)
    }

    /// The integer at the start of `data` and its length; `None` when `data` ends inside it.
    pub fn get(data: &[u8]) -> Option<(u64, usize)> {
        let first = *data.first()?;
        let length = len(first);
        let bytes = data.get(..length)?;
        let mut value = u64::from(first & 0x3f);
        for &byte in &bytes[1..] {
            value = (value << 8) | u64::from(byte);
        }
        Some((value, length))
    }
}
