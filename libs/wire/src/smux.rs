//! smux, the framing of `xtaci/smux`, version 1 as sing-box configures it: every frame is an
//! 8-byte header of version, command, payload length and stream id, little endian, followed by
//! the payload of a data frame.

pub const VERSION: u8 = 1;
pub const HEADER: usize = 8;

pub const SYN: u8 = 0;
pub const FIN: u8 = 1;
pub const PSH: u8 = 2;
pub const NOP: u8 = 3;

/// A header as read; the command is the session's to judge, an unknown one included.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Header {
    pub command: u8,
    pub length: u16,
    pub stream: u32,
}

/// A header of another version than 1.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct UnknownVersion(pub u8);

/// The header of a frame of `length` payload bytes; a length past 16 bits keeps its low bits.
pub fn encode(command: u8, stream: u32, length: usize) -> [u8; HEADER] {
    let mut header = [0u8; HEADER];
    header[0] = VERSION;
    header[1] = command;
    header[2..4].copy_from_slice(&(length as u16).to_le_bytes());
    header[4..8].copy_from_slice(&stream.to_le_bytes());
    header
}

pub fn decode(header: &[u8; HEADER]) -> Result<Header, UnknownVersion> {
    if header[0] != VERSION {
        return Err(UnknownVersion(header[0]));
    }
    Ok(Header {
        command: header[1],
        length: u16::from_le_bytes([header[2], header[3]]),
        stream: u32::from_le_bytes([header[4], header[5], header[6], header[7]]),
    })
}
