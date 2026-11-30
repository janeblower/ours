//! mux.cool frames (Xray `common/mux`, sing-vmess `mux.go`): the metadata length, the metadata
//! (session id, status, option and, opening a session or naming a UDP packet's address, the
//! network and the address in VMess's layout), then, with the data option, a length and the
//! data, all big endian.

use std::fmt;
use std::ops::Range;

use crate::addr::{self, Address, Variant};

/// The destination a mux.cool client asks its outbound for.
pub const DESTINATION: &str = "v1.mux.cool";
pub const STATUS_NEW: u8 = 1;
pub const STATUS_KEEP: u8 = 2;
pub const STATUS_END: u8 = 3;
pub const STATUS_KEEP_ALIVE: u8 = 4;
pub const OPTION_DATA: u8 = 1;
pub const OPTION_ERROR: u8 = 2;
pub const NETWORK_TCP: u8 = 1;
pub const NETWORK_UDP: u8 = 2;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    /// Metadata shorter than session, status and option.
    Length(u16),
    /// The address does not end inside the metadata.
    ShortAddress,
    Address(addr::Error),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::Length(length) => write!(f, "invalid frame length {length}"),
            Error::ShortAddress => f.write_str("short frame address"),
            Error::Address(error) => error.fmt(f),
        }
    }
}

impl std::error::Error for Error {}

/// Appends a frame's header: `open` names the network and address of a new session or of a UDP
/// packet. A domain too long for its length byte is refused, and what was appended by then stays.
pub fn put_header(
    out: &mut Vec<u8>,
    session: u16,
    status: u8,
    option: u8,
    open: Option<(u8, &Address<'_>)>,
) -> Result<(), addr::Error> {
    let start = out.len();
    out.extend_from_slice(&[0, 0]);
    out.extend_from_slice(&session.to_be_bytes());
    out.extend_from_slice(&[status, option]);
    if let Some((network, address)) = open {
        out.push(network);
        Variant::VMESS.write(address, out)?;
    }
    let length = u16::try_from(out.len() - start - 2).expect("short metadata");
    out[start..start + 2].copy_from_slice(&length.to_be_bytes());
    Ok(())
}

/// A frame as read: where its parts lie in the bytes it was parsed from.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Frame<'a> {
    pub session: u16,
    pub status: u8,
    pub option: u8,
    /// Network and address, when the metadata names them; what follows the address in the
    /// metadata (Xray's global ID) is passed over.
    pub open: Option<(u8, Address<'a>)>,
    pub data: Option<Range<usize>>,
    /// The whole frame.
    pub len: usize,
}

impl<'a> Frame<'a> {
    /// Parses the frame at the front of `data`; `None` until it is all there.
    pub fn parse(data: &'a [u8]) -> Result<Option<Frame<'a>>, Error> {
        let Some(head) = data.get(..2) else {
            return Ok(None);
        };
        let length = u16::from_be_bytes([head[0], head[1]]);
        if length < 4 {
            return Err(Error::Length(length));
        }
        let length = usize::from(length);
        let Some(meta) = data.get(2..2 + length) else {
            return Ok(None);
        };
        let (session, status, option) = (u16::from_be_bytes([meta[0], meta[1]]), meta[2], meta[3]);
        let open = match meta.get(4) {
            Some(&network) if meta.len() > 5 => match Variant::VMESS.read(&meta[5..]) {
                Ok(Some((address, _))) => Some((network, address)),
                Ok(None) => return Err(Error::ShortAddress),
                Err(error) => return Err(Error::Address(error)),
            },
            _ => None,
        };
        let mut len = 2 + length;
        let data = if option & OPTION_DATA != 0 {
            let Some(size) = data.get(len..len + 2) else {
                return Ok(None);
            };
            let size = usize::from(u16::from_be_bytes([size[0], size[1]]));
            let range = len + 2..len + 2 + size;
            if data.len() < range.end {
                return Ok(None);
            }
            len = range.end;
            Some(range)
        } else {
            None
        };
        Ok(Some(Frame {
            session,
            status,
            option,
            open,
            data,
            len,
        }))
    }
}
