//! Reading SOCKS messages as they arrive.

use std::io;

use ours_wire::addr;

/// The longest domain a SOCKS address carries: its length field is one byte.
pub const MAX_DOMAIN: usize = 255;

/// What reading a message ran into: more bytes are needed, or the bytes are not a message.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Wire {
    /// The bytes so far are the start of a message; read more and try again.
    Incomplete,
    Invalid(String),
}

impl Wire {
    pub fn invalid(message: impl Into<String>) -> Wire {
        Wire::Invalid(message.into())
    }
}

impl std::fmt::Display for Wire {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Wire::Incomplete => f.write_str("message is incomplete"),
            Wire::Invalid(message) => f.write_str(message),
        }
    }
}

impl std::error::Error for Wire {}

/// An address that cannot be one; a domain that is not UTF-8 is refused as any other string is.
impl From<addr::Error> for Wire {
    fn from(error: addr::Error) -> Wire {
        match error {
            addr::Error::DomainNotUtf8 => Wire::invalid("string is not UTF-8"),
            error => Wire::invalid(error.to_string()),
        }
    }
}

impl From<Wire> for io::Error {
    fn from(wire: Wire) -> io::Error {
        match wire {
            Wire::Incomplete => io::ErrorKind::UnexpectedEof.into(),
            Wire::Invalid(message) => io::Error::new(io::ErrorKind::InvalidData, message),
        }
    }
}

/// A cursor over the bytes read so far. Running out is [`Wire::Incomplete`], not a failure: a
/// SOCKS5 message may be incomplete because more bytes are coming, while a field that cannot be
/// what it says is wrong already. The public readers turn the first into `Ok(None)`.
pub(crate) struct Reader<'a> {
    data: &'a [u8],
    at: usize,
}

impl<'a> Reader<'a> {
    pub(crate) fn new(data: &'a [u8]) -> Reader<'a> {
        Reader { data, at: 0 }
    }

    pub(crate) fn used(&self) -> usize {
        self.at
    }

    /// The byte at `at`, or `None` when the message ends before it.
    fn peek(&self) -> Option<u8> {
        self.data.get(self.at).copied()
    }

    pub(crate) fn byte(&mut self) -> Result<u8, Wire> {
        match self.peek() {
            Some(byte) => {
                self.at += 1;
                Ok(byte)
            }
            None => Err(Wire::Incomplete),
        }
    }

    /// The byte at `at`, checked as `check` says while it is still only looked at: a message of
    /// the wrong version is wrong however little of it arrived.
    pub(crate) fn check(&self, check: impl FnOnce(u8) -> Result<(), Wire>) -> Result<(), Wire> {
        check(self.peek().ok_or(Wire::Incomplete)?)
    }

    pub(crate) fn bytes(&mut self, len: usize) -> Result<&'a [u8], Wire> {
        let end = self.at.checked_add(len).ok_or(Wire::Incomplete)?;
        match self.data.get(self.at..end) {
            Some(bytes) => {
                self.at = end;
                Ok(bytes)
            }
            None => Err(Wire::Incomplete),
        }
    }

    pub(crate) fn u16(&mut self) -> Result<u16, Wire> {
        let bytes = self.bytes(2)?;
        Ok(u16::from_be_bytes([bytes[0], bytes[1]]))
    }

    /// A length-prefixed string, as SOCKS5 writes usernames, passwords and domains.
    pub(crate) fn string(&mut self) -> Result<String, Wire> {
        let len = usize::from(self.byte()?);
        let bytes = self.bytes(len)?;
        String::from_utf8(bytes.to_vec()).map_err(|_| Wire::invalid("string is not UTF-8"))
    }

    /// A NUL-terminated string, as SOCKS4 writes its username and hostname. Too long is measured
    /// on the bytes that arrived: a message still coming may yet end within the limit.
    pub(crate) fn nul_string(&mut self) -> Result<String, Wire> {
        let rest = &self.data[self.at..];
        let Some(end) = rest.iter().position(|&byte| byte == 0) else {
            if rest.len() > MAX_DOMAIN {
                return Err(Wire::invalid("string too long"));
            }
            self.at = self.data.len();
            return Err(Wire::Incomplete);
        };
        if end > MAX_DOMAIN {
            return Err(Wire::invalid("string too long"));
        }
        let string = String::from_utf8(rest[..end].to_vec())
            .map_err(|_| Wire::invalid("string is not UTF-8"))?;
        self.at += end + 1;
        Ok(string)
    }
}
