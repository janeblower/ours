//! Inclusive ranges of numbers, which AmneziaWG draws timers and message types from, and the
//! random stream the draws and other per-packet random bytes come from.

use std::cell::RefCell;

use chacha20::ChaCha20;
use chacha20::cipher::{KeyIvInit, StreamCipher};

/// An inclusive range of numbers; one number is a range of one.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Range {
    pub first: u32,
    pub last: u32,
}

impl Range {
    pub const fn one(value: u32) -> Range {
        Range {
            first: value,
            last: value,
        }
    }

    /// `N` or `N-M` with `N <= M`; empty is `None`.
    pub fn parse(text: &str) -> Result<Option<Range>, String> {
        let text = text.trim();
        if text.is_empty() {
            return Ok(None);
        }
        let number = |part: &str| {
            part.trim()
                .parse::<u32>()
                .map_err(|_| format!("`{text}` is no number or range N-M"))
        };
        let (first, last) = match text.split_once('-') {
            Some((first, last)) => (number(first)?, number(last)?),
            None => (number(text)?, number(text)?),
        };
        if first > last {
            return Err(format!("`{text}` ends before it starts"));
        }
        Ok(Some(Range { first, last }))
    }

    #[inline]
    pub fn contains(&self, value: u32) -> bool {
        self.first <= value && value <= self.last
    }

    pub fn overlaps(&self, other: &Range) -> bool {
        self.first <= other.last && other.first <= self.last
    }

    /// A number of the range, uniformly drawn.
    #[inline]
    pub fn pick(&self) -> u32 {
        if self.first == self.last {
            return self.first;
        }
        let span = u64::from(self.last - self.first) + 1;
        self.first + u32::try_from(below64(span)).expect("below the span")
    }
}

/// A random stream for what goes on the wire per packet: a ChaCha20 keystream per thread, keyed
/// from the system's generator.
struct Stream {
    cipher: ChaCha20,
    buffer: [u8; 256],
    at: usize,
    refills: u32,
}

/// Refills before a new key; far below the 2^32 blocks of one ChaCha20 nonce.
const REFILLS_PER_KEY: u32 = 1 << 20;

impl Stream {
    fn new() -> Stream {
        Stream {
            cipher: ChaCha20::new(&crate::crypto::random::<32>().into(), &[0u8; 12].into()),
            buffer: [0; 256],
            at: 256,
            refills: 0,
        }
    }

    fn fill(&mut self, out: &mut [u8]) {
        let mut done = 0;
        while done < out.len() {
            if self.at == self.buffer.len() {
                if self.refills == REFILLS_PER_KEY {
                    *self = Stream::new();
                }
                self.buffer.fill(0);
                self.cipher.apply_keystream(&mut self.buffer);
                self.refills += 1;
                self.at = 0;
            }
            let take = (self.buffer.len() - self.at).min(out.len() - done);
            out[done..done + take].copy_from_slice(&self.buffer[self.at..self.at + take]);
            self.at += take;
            done += take;
        }
    }
}

thread_local! {
    static STREAM: RefCell<Stream> = RefCell::new(Stream::new());
}

/// Fills `out` with random bytes.
pub fn fill(out: &mut [u8]) {
    STREAM.with(|stream| stream.borrow_mut().fill(out));
}

fn below64(bound: u64) -> u64 {
    let mut bytes = [0u8; 8];
    fill(&mut bytes);
    ((u128::from(u64::from_le_bytes(bytes)) * u128::from(bound)) >> 64) as u64
}

/// A random number below `bound`, zero for zero, as Go's `fastrandn`.
pub fn below(bound: u32) -> u32 {
    u32::try_from(below64(u64::from(bound))).expect("below a u32")
}
