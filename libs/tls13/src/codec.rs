//! Reading and writing the length-prefixed structures TLS messages are made of.

/// Bytes being written, with length prefixes filled in once their contents are known.
#[derive(Default)]
pub struct Writer {
    pub bytes: Vec<u8>,
}

impl Writer {
    pub fn u8(&mut self, value: u8) {
        self.bytes.push(value);
    }

    pub fn u16(&mut self, value: u16) {
        self.bytes.extend_from_slice(&value.to_be_bytes());
    }

    pub fn slice(&mut self, value: &[u8]) {
        self.bytes.extend_from_slice(value);
    }

    /// Writes what `body` writes, after its length in `size` bytes.
    pub fn prefixed(&mut self, size: usize, body: impl FnOnce(&mut Writer)) {
        let start = self.bytes.len();
        self.bytes.extend(std::iter::repeat_n(0, size));
        body(self);
        let length = self.bytes.len() - start - size;
        let prefix = &(length as u32).to_be_bytes()[4 - size..];
        self.bytes[start..start + size].copy_from_slice(prefix);
    }

    pub fn u8_prefixed(&mut self, value: &[u8]) {
        self.prefixed(1, |w| w.slice(value));
    }

    pub fn u16_prefixed(&mut self, value: &[u8]) {
        self.prefixed(2, |w| w.slice(value));
    }
}

/// A handshake message: its type and a 24-bit length before the body.
pub fn handshake(kind: u8, body: impl FnOnce(&mut Writer)) -> Vec<u8> {
    let mut w = Writer::default();
    w.u8(kind);
    w.prefixed(3, body);
    w.bytes
}

/// Bytes being read; every read fails as a decode error once they run out.
pub struct Reader<'a> {
    rest: &'a [u8],
}

#[derive(Debug, PartialEq, Eq)]
pub struct Truncated;

impl<'a> Reader<'a> {
    pub fn new(bytes: &'a [u8]) -> Reader<'a> {
        Reader { rest: bytes }
    }

    pub fn is_empty(&self) -> bool {
        self.rest.is_empty()
    }

    pub fn take(&mut self, length: usize) -> Result<&'a [u8], Truncated> {
        if self.rest.len() < length {
            return Err(Truncated);
        }
        let (taken, rest) = self.rest.split_at(length);
        self.rest = rest;
        Ok(taken)
    }

    pub fn u8(&mut self) -> Result<u8, Truncated> {
        Ok(self.take(1)?[0])
    }

    pub fn u16(&mut self) -> Result<u16, Truncated> {
        let bytes = self.take(2)?;
        Ok(u16::from_be_bytes([bytes[0], bytes[1]]))
    }

    pub fn u32(&mut self) -> Result<u32, Truncated> {
        let bytes = self.take(4)?;
        Ok(u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
    }

    pub fn u24(&mut self) -> Result<usize, Truncated> {
        let bytes = self.take(3)?;
        Ok((usize::from(bytes[0]) << 16) | (usize::from(bytes[1]) << 8) | usize::from(bytes[2]))
    }

    pub fn u8_prefixed(&mut self) -> Result<&'a [u8], Truncated> {
        let length = self.u8()?;
        self.take(length.into())
    }

    pub fn u16_prefixed(&mut self) -> Result<&'a [u8], Truncated> {
        let length = self.u16()?;
        self.take(length.into())
    }

    pub fn u24_prefixed(&mut self) -> Result<&'a [u8], Truncated> {
        let length = self.u24()?;
        self.take(length)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn prefixes_hold_lengths() {
        let mut w = Writer::default();
        w.prefixed(2, |w| {
            w.u8(1);
            w.u8_prefixed(b"ab");
        });
        assert_eq!(w.bytes, [0, 4, 1, 2, b'a', b'b']);
        assert_eq!(handshake(1, |w| w.u16(7)), [1, 0, 0, 2, 0, 7]);
        let mut r = Reader::new(&w.bytes);
        let mut inner = Reader::new(r.u16_prefixed().unwrap());
        assert_eq!(inner.u8(), Ok(1));
        assert_eq!(inner.u8_prefixed(), Ok(&b"ab"[..]));
        assert!(inner.is_empty() && r.is_empty());
        assert_eq!(r.u8(), Err(Truncated));
    }
}
