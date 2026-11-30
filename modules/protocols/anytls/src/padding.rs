//! The padding scheme (`sing-anytls/padding`): for each of a session's first packets, the sizes
//! of the TLS records it is cut or padded into.

use std::collections::HashMap;

use getrandom::SysRng;
use md5::{Digest, Md5};
use rand_core::{Rng, UnwrapErr};

pub const DEFAULT_SCHEME: &str = "stop=8
0=30-30
1=100-400
2=400-500,c,500-1000,c,500-1000,c,500-1000,c,500-1000
3=9-9,500-1000
4=500-1000
5=500-1000
6=500-1000
7=500-1000";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Size {
    Record(usize),
    /// Stop here if the packet has no payload left.
    Check,
}

pub struct Padding {
    scheme: HashMap<String, String>,
    pub raw: Vec<u8>,
    /// Packets from this one on go out as they are.
    pub stop: u32,
    /// What a client reports so the server can tell whether to send its own scheme.
    pub md5: String,
}

/// `util.StringMapFromBytes`: `key=value` lines; a line without `=` is skipped.
pub fn string_map(bytes: &[u8]) -> HashMap<String, String> {
    String::from_utf8_lossy(bytes)
        .split('\n')
        .filter_map(|line| line.split_once('='))
        .map(|(key, value)| (key.to_string(), value.to_string()))
        .collect()
}

impl Padding {
    /// `None` when `raw` has no lines or no numeric `stop`.
    pub fn new(raw: &[u8]) -> Option<Padding> {
        let scheme = string_map(raw);
        let stop = scheme.get("stop")?.parse::<i64>().ok()? as u32;
        let md5 = Md5::digest(raw)
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect();
        Some(Padding {
            scheme,
            raw: raw.to_vec(),
            stop,
            md5,
        })
    }

    pub fn default_scheme() -> Padding {
        Padding::new(DEFAULT_SCHEME.as_bytes()).expect("the default scheme is valid")
    }

    /// The record sizes of packet `packet`; none when the scheme does not name it.
    pub fn sizes(&self, packet: u32) -> Vec<Size> {
        let Some(ranges) = self.scheme.get(&packet.to_string()) else {
            return Vec::new();
        };
        let mut sizes = Vec::new();
        for range in ranges.split(',') {
            if range == "c" {
                sizes.push(Size::Check);
                continue;
            }
            let mut bounds = range.split('-');
            let (Some(low), Some(high), None) = (bounds.next(), bounds.next(), bounds.next())
            else {
                continue;
            };
            let (Ok(low), Ok(high)) = (low.parse::<i64>(), high.parse::<i64>()) else {
                continue;
            };
            let (low, high) = if low > high { (high, low) } else { (low, high) };
            // The server sends the scheme: a record a WASTE frame's 16-bit length cannot hold
            // would put the stream out of step, or exhaust memory before that.
            if low <= 0 || high > i64::from(u16::MAX) {
                continue;
            }
            let size = if low == high {
                low
            } else {
                low + (UnwrapErr(SysRng).next_u64() % (high - low) as u64) as i64
            };
            sizes.push(Size::Record(size as usize));
        }
        sizes
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_default_scheme_reads_as_the_reference_does() {
        let padding = Padding::default_scheme();
        assert_eq!(padding.stop, 8);
        assert_eq!(padding.sizes(0), [Size::Record(30)]);
        let third = padding.sizes(2);
        assert_eq!(third.len(), 9);
        assert_eq!(third[1], Size::Check);
        assert!(matches!(third[0], Size::Record(size) if (400..500).contains(&size)));
        assert!(padding.sizes(8).is_empty());
        assert_eq!(padding.md5.len(), 32);
    }

    #[test]
    fn a_scheme_without_stop_is_refused() {
        assert!(Padding::new(b"0=30-30").is_none());
        assert!(Padding::new(b"").is_none());
        assert!(Padding::new(b"stop=x").is_none());
    }
}
