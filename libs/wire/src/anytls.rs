//! AnyTLS session frames (`sing-anytls/session`): a 7-byte header of command, stream id and
//! data length, big endian, then the data.

pub const HEADER: usize = 1 + 4 + 2;

pub const WASTE: u8 = 0;
pub const SYN: u8 = 1;
pub const PSH: u8 = 2;
pub const FIN: u8 = 3;
pub const SETTINGS: u8 = 4;
pub const ALERT: u8 = 5;
pub const UPDATE_PADDING_SCHEME: u8 = 6;
pub const SYNACK: u8 = 7;
pub const HEART_REQUEST: u8 = 8;
pub const HEART_RESPONSE: u8 = 9;
pub const SERVER_SETTINGS: u8 = 10;

/// A header as read; every command reads, an unknown one included.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Header {
    pub command: u8,
    pub stream: u32,
    pub length: u16,
}

/// The header of a frame of `length` data bytes; a length past 16 bits keeps its low bits.
pub fn encode(command: u8, stream: u32, length: usize) -> [u8; HEADER] {
    let mut header = [0u8; HEADER];
    header[0] = command;
    header[1..5].copy_from_slice(&stream.to_be_bytes());
    header[5..7].copy_from_slice(&(length as u16).to_be_bytes());
    header
}

/// Appends a whole frame: its header, then all of `data`.
pub fn put(out: &mut Vec<u8>, command: u8, stream: u32, data: &[u8]) {
    out.extend_from_slice(&encode(command, stream, data.len()));
    out.extend_from_slice(data);
}

pub fn decode(header: &[u8; HEADER]) -> Header {
    Header {
        command: header[0],
        stream: u32::from_be_bytes([header[1], header[2], header[3], header[4]]),
        length: u16::from_be_bytes([header[5], header[6]]),
    }
}
