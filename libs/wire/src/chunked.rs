//! HTTP/1.1's chunked coding as Go's `net/http` reads it: lines end in CRLF and nothing else, a
//! size is bare hexadecimal digits, and extensions and trailers are dropped but bounded.

/// Longest line, and the longest trailer section, with the line ending.
const MAX_LINE: usize = 4096;
/// Framing beyond 16 bytes a chunk and twice its data that a sender may add up.
const MAX_EXCESS: u64 = 16 * 1024;

/// What the body goes on with.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Next {
    /// Framing, for [`Chunked::feed`].
    Framing,
    /// This many bytes of data, for [`Chunked::took`].
    Data(u64),
    /// Nothing: the body has ended.
    End,
}

#[derive(Clone, Copy, Debug, Default)]
enum State {
    #[default]
    Size,
    Space,
    Extension,
    SizeLf,
    Data,
    DataCr,
    DataLf,
    /// At the start of a trailer line.
    Trailer,
    TrailerName,
    TrailerValue,
    TrailerLf,
    EndLf,
    End,
}

/// A decoder of the framing; the data between goes past it.
#[derive(Clone, Copy, Debug, Default)]
pub struct Chunked {
    state: State,
    /// What is left of the chunk.
    size: u64,
    /// Bytes of the line, or of the trailer section, so far.
    line: usize,
    excess: u64,
}

impl Chunked {
    pub fn next(&self) -> Next {
        match self.state {
            State::Data => Next::Data(self.size),
            State::End => Next::End,
            _ => Next::Framing,
        }
    }

    /// Takes framing off the front of `input`, up to where data starts or the body ends, and
    /// gives its length. An error leaves the decoder unusable.
    pub fn feed(&mut self, input: &[u8]) -> Result<usize, &'static str> {
        for (at, &byte) in input.iter().enumerate() {
            if self.next() != Next::Framing {
                return Ok(at);
            }
            self.push(byte)?;
        }
        Ok(input.len())
    }

    /// `n` bytes of the chunk's data were read, no more than [`Next::Data`] gave.
    pub fn took(&mut self, n: u64) {
        self.size -= n;
        if self.size == 0 {
            self.state = State::DataCr;
        }
    }

    fn push(&mut self, byte: u8) -> Result<(), &'static str> {
        self.line += 1;
        if self.line > MAX_LINE {
            return Err("chunked line too long");
        }
        // In `Size` the line is digits alone.
        let sized = self.line > 1;
        self.state = match (self.state, byte) {
            (State::Size | State::Space, b' ' | b'\t') if sized => State::Space,
            (State::Size | State::Space, b'\r') if sized => State::SizeLf,
            (State::Size, b';') if sized => State::Extension,
            (State::Size, _) => {
                let digit = char::from(byte).to_digit(16);
                let digit = digit.ok_or("invalid byte in chunk length")?;
                if self.line > 16 {
                    return Err("http chunk length too large");
                }
                self.size = (self.size << 4) | u64::from(digit);
                State::Size
            }
            (State::Space, _) => return Err("invalid byte in chunk length"),
            (State::Extension, b'\r') => State::SizeLf,
            (State::Extension, b'\n') => return Err("chunked line ends with bare LF"),
            (State::Extension, _) => State::Extension,
            (State::SizeLf, b'\n') => {
                self.excess = (self.excess + self.line as u64)
                    .saturating_sub(self.size.saturating_mul(2).saturating_add(16));
                if self.excess > MAX_EXCESS {
                    return Err("chunked encoding contains too much non-data");
                }
                self.line = 0;
                if self.size == 0 {
                    State::Trailer
                } else {
                    State::Data
                }
            }
            (State::SizeLf, _) => return Err("invalid CR in chunked line"),
            (State::DataCr, b'\r') => State::DataLf,
            (State::DataLf, b'\n') => {
                self.line = 0;
                State::Size
            }
            (State::Trailer, b'\r') => State::EndLf,
            (State::EndLf, b'\n') => State::End,
            (State::TrailerName, b':') => State::TrailerValue,
            (State::Trailer | State::TrailerName, _) if byte.is_ascii_graphic() && byte != b':' => {
                State::TrailerName
            }
            (State::TrailerValue, b'\r') => State::TrailerLf,
            (State::TrailerLf, b'\n') => State::Trailer,
            (State::TrailerValue, _) if byte != b'\n' => State::TrailerValue,
            (State::Trailer | State::TrailerName | State::TrailerValue, _)
            | (State::TrailerLf | State::EndLf, _) => return Err("malformed trailer"),
            (State::DataCr | State::DataLf | State::Data | State::End, _) => {
                return Err("malformed chunked encoding");
            }
        };
        Ok(())
    }
}
