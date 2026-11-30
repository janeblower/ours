//! What sing-box puts in front of a multiplexed connection and of each stream (sing-mux
//! `protocol.go`, `client_conn.go`, `server_conn.go`): a client writes a [`Request`] before the
//! first bytes of the session; each stream starts with a [`StreamRequest`] the client writes and
//! a response the server writes back.

use std::fmt;

use crate::addr::{self, Address, Host, Variant};
use crate::varint::leb128;

/// The destination a client opens its multiplexed connection to.
pub const DESTINATION: &str = "sp.mux.sing-box.arpa";

pub const PROTOCOL_SMUX: u8 = 0;
pub const PROTOCOL_YAMUX: u8 = 1;
pub const PROTOCOL_H2MUX: u8 = 2;

pub const VERSION_0: u8 = 0;
pub const VERSION_1: u8 = 1;

/// The range of random padding a client puts in a version 1 request; the server bounds what it
/// skips by the upper end.
pub const MIN_REQUEST_PADDING: usize = 256;
pub const MAX_REQUEST_PADDING: usize = 256 + 511;

pub const FLAG_UDP: u16 = 1;
pub const FLAG_ADDR: u16 = 2;

pub const STATUS_SUCCESS: u8 = 0;
pub const STATUS_ERROR: u8 = 1;
/// The most an error response may carry; a longer one is refused rather than allocated.
pub const MAX_ERROR_MESSAGE: u64 = 4096;

/// The destination sing-box puts in a packet-address request that has no valid one.
pub const PLACEHOLDER: Address<'static> = Address {
    host: Host::Domain("sp.mux.sing-box.arpa"),
    port: 444,
};

/// What a client sends before the first bytes of a session.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Request {
    pub version: u8,
    pub protocol: u8,
    pub padding: bool,
    /// Length of the zeros following the header, for a padded version 1 request.
    pub padding_len: u16,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RequestError {
    TooShort,
    UnknownVersion(u8),
}

impl fmt::Display for RequestError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            RequestError::TooShort => f.write_str("too short"),
            RequestError::UnknownVersion(version) => write!(f, "unsupported version {version}"),
        }
    }
}

impl std::error::Error for RequestError {}

impl Request {
    pub fn unpadded(protocol: u8) -> Request {
        Request {
            version: VERSION_0,
            protocol,
            padding: false,
            padding_len: 0,
        }
    }

    /// Encodes the request and the payload the caller writes with it.
    pub fn encode(&self, payload: &[u8]) -> Vec<u8> {
        let mut out = Vec::with_capacity(8 + self.padding_len as usize + payload.len());
        out.push(self.version);
        out.push(self.protocol);
        if self.version == VERSION_1 {
            out.push(self.padding as u8);
            if self.padding {
                out.extend_from_slice(&self.padding_len.to_be_bytes());
                out.resize(out.len() + self.padding_len as usize, 0);
            }
        }
        out.extend_from_slice(payload);
        out
    }

    /// The request at the front of `header` and how many bytes it took, the padding after it
    /// not counted.
    pub fn decode(header: &[u8]) -> Result<(Request, usize), RequestError> {
        if header.len() < 2 {
            return Err(RequestError::TooShort);
        }
        let version = header[0];
        if version > VERSION_1 {
            return Err(RequestError::UnknownVersion(version));
        }
        let mut request = Request {
            version,
            protocol: header[1],
            padding: false,
            padding_len: 0,
        };
        let mut used = 2;
        if version == VERSION_1 {
            let padded = *header.get(2).ok_or(RequestError::TooShort)?;
            used += 1;
            if padded != 0 {
                let len = header.get(3..5).ok_or(RequestError::TooShort)?;
                request.padding = true;
                request.padding_len = u16::from_be_bytes([len[0], len[1]]);
                used += 2;
            }
        }
        Ok((request, used))
    }
}

/// What a client sends at the start of a stream: flags, then the destination in the SOCKS
/// layout.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StreamRequest<'a> {
    pub udp: bool,
    /// The destination is carried in each packet rather than in the request.
    pub packet_addr: bool,
    pub destination: Address<'a>,
}

impl<'a> StreamRequest<'a> {
    pub fn flags(&self) -> u16 {
        let mut flags = 0;
        if self.udp {
            flags |= FLAG_UDP;
        }
        if self.packet_addr {
            flags |= FLAG_ADDR;
        }
        flags
    }

    /// Appends the request; a packet-address request without a valid destination names
    /// [`PLACEHOLDER`], as sing-box does. A domain too long for its length byte is refused.
    pub fn encode(&self, out: &mut Vec<u8>) -> Result<(), addr::Error> {
        out.extend_from_slice(&self.flags().to_be_bytes());
        let destination = if self.packet_addr && !is_valid(&self.destination) {
            &PLACEHOLDER
        } else {
            &self.destination
        };
        Variant::SING_MUX.write(destination, out)
    }

    /// The request at the front of `data` and how many bytes it took; `None` until it is all
    /// there.
    pub fn decode(data: &'a [u8]) -> Result<Option<(StreamRequest<'a>, usize)>, addr::Error> {
        let Some(flags) = data.get(..2) else {
            return Ok(None);
        };
        let flags = u16::from_be_bytes([flags[0], flags[1]]);
        Ok(Variant::SING_MUX
            .read(&data[2..])?
            .map(|(destination, used)| {
                let request = StreamRequest {
                    udp: flags & FLAG_UDP != 0,
                    packet_addr: flags & FLAG_ADDR != 0,
                    destination,
                };
                (request, 2 + used)
            }))
    }
}

/// Whether `address` names something, as sing's `Socksaddr.IsValid` decides for the
/// packet-address placeholder.
fn is_valid(address: &Address<'_>) -> bool {
    match address.host {
        Host::Ip(ip) => !ip.is_unspecified() && address.port != 0,
        Host::Domain(name) => !name.is_empty(),
    }
}

/// Appends the error response a server answers a stream with: the status, the message's LEB128
/// length, the message.
pub fn put_error(out: &mut Vec<u8>, message: &[u8]) {
    out.push(STATUS_ERROR);
    leb128::put(out, message.len() as u64);
    out.extend_from_slice(message);
}

/// How a response begins.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Response {
    /// The stream's data follows.
    Success,
    /// An error message of this many bytes follows.
    Error(usize),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ResponseError {
    VarintTooLong,
    MessageTooLong,
}

impl fmt::Display for ResponseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ResponseError::VarintTooLong => f.write_str("varint too long"),
            ResponseError::MessageTooLong => f.write_str("error message too long"),
        }
    }
}

impl std::error::Error for ResponseError {}

/// Takes the start of a response a byte at a time, so that nothing past it is read. A status
/// other than error is success, as sing-mux's `ReadStreamResponse` takes it.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ResponseReader {
    length: Option<leb128::Reader>,
}

impl ResponseReader {
    /// How the response begins, once `byte` tells.
    pub fn push(&mut self, byte: u8) -> Result<Option<Response>, ResponseError> {
        let Some(length) = &mut self.length else {
            if byte != STATUS_ERROR {
                return Ok(Some(Response::Success));
            }
            self.length = Some(leb128::Reader::default());
            return Ok(None);
        };
        match length.push(byte) {
            Ok(Some(length)) if length > MAX_ERROR_MESSAGE => Err(ResponseError::MessageTooLong),
            Ok(Some(length)) => Ok(Some(Response::Error(length as usize))),
            Ok(None) => Ok(None),
            Err(leb128::Overflow) => Err(ResponseError::VarintTooLong),
        }
    }
}
