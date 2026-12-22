//! Fields of a record: fixed-width little-endian numbers and length-prefixed bytes.

use std::time::{Duration, SystemTime, UNIX_EPOCH};

#[derive(Default)]
pub struct Encoder(Vec<u8>);

impl Encoder {
    pub fn new() -> Encoder {
        Encoder::default()
    }

    pub fn u8(&mut self, value: u8) -> &mut Encoder {
        self.0.push(value);
        self
    }

    pub fn u16(&mut self, value: u16) -> &mut Encoder {
        self.0.extend_from_slice(&value.to_le_bytes());
        self
    }

    pub fn u32(&mut self, value: u32) -> &mut Encoder {
        self.0.extend_from_slice(&value.to_le_bytes());
        self
    }

    pub fn u64(&mut self, value: u64) -> &mut Encoder {
        self.0.extend_from_slice(&value.to_le_bytes());
        self
    }

    pub fn u128(&mut self, value: u128) -> &mut Encoder {
        self.0.extend_from_slice(&value.to_le_bytes());
        self
    }

    pub fn i64(&mut self, value: i64) -> &mut Encoder {
        self.0.extend_from_slice(&value.to_le_bytes());
        self
    }

    /// Whole seconds since the Unix epoch, none for a time before it.
    pub fn time(&mut self, value: SystemTime) -> &mut Encoder {
        self.i64(
            value
                .duration_since(UNIX_EPOCH)
                .map_or(0, |since| since.as_secs() as i64),
        )
    }

    pub fn bytes(&mut self, value: &[u8]) -> &mut Encoder {
        self.u32(value.len() as u32);
        self.0.extend_from_slice(value);
        self
    }

    pub fn str(&mut self, value: &str) -> &mut Encoder {
        self.bytes(value.as_bytes())
    }

    pub fn finish(&mut self) -> Vec<u8> {
        std::mem::take(&mut self.0)
    }
}

pub struct Decoder<'a>(&'a [u8]);

impl<'a> Decoder<'a> {
    pub fn new(bytes: &'a [u8]) -> Decoder<'a> {
        Decoder(bytes)
    }

    fn take<const N: usize>(&mut self) -> Option<[u8; N]> {
        let (head, rest) = self.0.split_first_chunk::<N>()?;
        self.0 = rest;
        Some(*head)
    }

    pub fn u8(&mut self) -> Option<u8> {
        self.take::<1>().map(|[value]| value)
    }

    pub fn u16(&mut self) -> Option<u16> {
        self.take().map(u16::from_le_bytes)
    }

    pub fn u32(&mut self) -> Option<u32> {
        self.take().map(u32::from_le_bytes)
    }

    pub fn u64(&mut self) -> Option<u64> {
        self.take().map(u64::from_le_bytes)
    }

    pub fn u128(&mut self) -> Option<u128> {
        self.take().map(u128::from_le_bytes)
    }

    pub fn i64(&mut self) -> Option<i64> {
        self.take().map(i64::from_le_bytes)
    }

    pub fn time(&mut self) -> Option<SystemTime> {
        let seconds = u64::try_from(self.i64()?).ok()?;
        Some(UNIX_EPOCH + Duration::from_secs(seconds))
    }

    pub fn bytes(&mut self) -> Option<&'a [u8]> {
        let len = self.u32()? as usize;
        if self.0.len() < len {
            return None;
        }
        let (value, rest) = self.0.split_at(len);
        self.0 = rest;
        Some(value)
    }

    pub fn str(&mut self) -> Option<&'a str> {
        std::str::from_utf8(self.bytes()?).ok()
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fields_read_back_and_short_input_fails() {
        let bytes = Encoder::new()
            .u8(1)
            .u16(2)
            .u32(3)
            .u64(4)
            .u128(5)
            .i64(-6)
            .str("seven")
            .bytes(&[8])
            .finish();
        let mut decoder = Decoder::new(&bytes);
        assert_eq!(decoder.u8(), Some(1));
        assert_eq!(decoder.u16(), Some(2));
        assert_eq!(decoder.u32(), Some(3));
        assert_eq!(decoder.u64(), Some(4));
        assert_eq!(decoder.u128(), Some(5));
        assert_eq!(decoder.i64(), Some(-6));
        assert_eq!(decoder.str(), Some("seven"));
        assert_eq!(decoder.bytes(), Some(&[8][..]));
        assert!(decoder.is_empty());
        assert_eq!(decoder.u8(), None);
        assert_eq!(Decoder::new(&[9, 0, 0, 0, 1]).bytes(), None);
    }
}
