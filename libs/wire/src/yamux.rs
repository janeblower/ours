//! yamux, the framing of `hashicorp/yamux`: every frame is a 12-byte header of version, type,
//! flags, stream id and length, big endian; the length is the payload of a data frame, the
//! window a window update adds, a ping's value or a go-away's code.

pub const VERSION: u8 = 0;
pub const HEADER: usize = 12;

pub const TYPE_DATA: u8 = 0;
pub const TYPE_WINDOW_UPDATE: u8 = 1;
pub const TYPE_PING: u8 = 2;
pub const TYPE_GO_AWAY: u8 = 3;

pub const FLAG_SYN: u16 = 1;
pub const FLAG_ACK: u16 = 2;
pub const FLAG_FIN: u16 = 4;
pub const FLAG_RST: u16 = 8;

pub const GO_AWAY_NORMAL: u32 = 0;
pub const GO_AWAY_PROTOCOL: u32 = 1;

/// A header as read; type and flags are the session's to judge, unknown ones included.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Header {
    pub kind: u8,
    pub flags: u16,
    pub stream: u32,
    pub length: u32,
}

/// A header of another version than 0.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct UnknownVersion(pub u8);

pub fn encode(kind: u8, flags: u16, stream: u32, length: u32) -> [u8; HEADER] {
    let mut header = [0u8; HEADER];
    header[0] = VERSION;
    header[1] = kind;
    header[2..4].copy_from_slice(&flags.to_be_bytes());
    header[4..8].copy_from_slice(&stream.to_be_bytes());
    header[8..12].copy_from_slice(&length.to_be_bytes());
    header
}

pub fn decode(header: &[u8; HEADER]) -> Result<Header, UnknownVersion> {
    if header[0] != VERSION {
        return Err(UnknownVersion(header[0]));
    }
    Ok(Header {
        kind: header[1],
        flags: u16::from_be_bytes([header[2], header[3]]),
        stream: u32::from_be_bytes([header[4], header[5], header[6], header[7]]),
        length: u32::from_be_bytes([header[8], header[9], header[10], header[11]]),
    })
}
