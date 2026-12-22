//! RFC 6455 frames: the 2-to-14-byte header, the mask, and the close body.
//!
//! sing-box's `transport/v2raywebsocket` gets these from `github.com/sagernet/ws`, whose reader
//! checks the same rules this module does (`ws/check.go`): reserved opcodes, control frames
//! final and at most 125 bytes, RSV zero (no extension is negotiated), frames from the client
//! masked and from the server not. They are repeated here so a malformed peer fails with one
//! clear error rather than somewhere inside a dependency.
//!
//! Framing follows gobwas/ws: Copyright (c) 2017-2021 Sergey Kamardin; MIT, see
//! `LICENSES/gobwas-ws.txt` and `NOTICE`.

use std::io;

/// The largest payload a control frame may carry, per RFC 6455 section 5.5.
pub const MAX_CONTROL_PAYLOAD: u64 = 125;

pub const OP_CONTINUATION: u8 = 0x0;
pub const OP_TEXT: u8 = 0x1;
pub const OP_BINARY: u8 = 0x2;
pub const OP_CLOSE: u8 = 0x8;
pub const OP_PING: u8 = 0x9;
pub const OP_PONG: u8 = 0xa;

pub const CLOSE_NORMAL: u16 = 1000;
pub const CLOSE_PROTOCOL_ERROR: u16 = 1002;

/// Which end of the connection this side is: it decides masking and nothing else.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Side {
    Client,
    Server,
}

impl Side {
    /// Whether frames this side sends carry a mask.
    pub fn masks_outgoing(self) -> bool {
        self == Side::Client
    }

    /// Whether frames this side receives must carry a mask.
    pub fn expects_masked(self) -> bool {
        self == Side::Server
    }
}

/// A parsed frame header.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Header {
    pub fin: bool,
    pub opcode: u8,
    pub masked: bool,
    pub mask: [u8; 4],
    pub length: u64,
}

impl Header {
    pub fn is_control(&self) -> bool {
        self.opcode & 0x8 != 0
    }
}

/// The body of a close frame.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CloseBody {
    /// `None` when the frame carried no status code, which RFC 6455 names 1005.
    pub code: Option<u16>,
    pub reason: String,
}

impl CloseBody {
    /// The body sing-box sends when it closes: code 1000 and an empty reason.
    pub fn normal() -> CloseBody {
        CloseBody {
            code: Some(CLOSE_NORMAL),
            reason: String::new(),
        }
    }

    /// Encodes the body; `None` as a code gives an empty payload.
    pub fn encode(&self) -> Vec<u8> {
        let Some(code) = self.code else {
            return Vec::new();
        };
        let mut payload = Vec::with_capacity(2 + self.reason.len());
        payload.extend_from_slice(&code.to_be_bytes());
        payload.extend_from_slice(self.reason.as_bytes());
        payload
    }

    /// Parses a close payload. A one-byte payload is a protocol error; so is a reason that is
    /// not UTF-8, as sing-box's `ws.CheckCloseFrameData` treats both.
    pub fn decode(payload: &[u8]) -> io::Result<CloseBody> {
        if payload.is_empty() {
            return Ok(CloseBody {
                code: None,
                reason: String::new(),
            });
        }
        if payload.len() == 1 {
            std::hint::cold_path();
            return Err(protocol("close frame with a one-byte payload"));
        }
        let code = u16::from_be_bytes([payload[0], payload[1]]);
        let reason = std::str::from_utf8(&payload[2..])
            .map_err(|_| protocol("close reason is not utf-8"))?
            .to_string();
        Ok(CloseBody {
            code: Some(code),
            reason,
        })
    }
}

/// Whether a received close code may be sent back. RFC 6455 reserves 1005, 1006 and 1015 for
/// local reporting, leaves 1004 undefined and requires 1000-2999 to be defined; anything else in
/// 3000-4999 is application or private. A code failing this must not be echoed.
pub fn is_valid_close_code(code: u16) -> bool {
    matches!(code, 1000..=1003 | 1007..=1014 | 3000..=4999)
}

/// The code to answer a received close with: the peer's when it is valid, protocol error
/// otherwise, as gobwas answers a bad close.
pub fn close_response(body: &CloseBody) -> CloseBody {
    match body.code {
        Some(code) if is_valid_close_code(code) => CloseBody {
            code: Some(code),
            reason: String::new(),
        },
        Some(_) => CloseBody {
            code: Some(CLOSE_PROTOCOL_ERROR),
            reason: String::new(),
        },
        None => CloseBody {
            code: None,
            reason: String::new(),
        },
    }
}

pub(crate) fn protocol(message: &str) -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        format!("websocket protocol error: {message}"),
    )
}

/// The longest header: a 64-bit length and a mask.
pub const MAX_HEADER: usize = 14;

/// Encodes a frame header and appends it to `out`; the payload follows separately.
pub fn encode_header(fin: bool, opcode: u8, mask: Option<[u8; 4]>, length: u64, out: &mut Vec<u8>) {
    let (bytes, len) = header_bytes(fin, opcode, mask, length);
    out.extend_from_slice(&bytes[..len]);
}

/// Encodes a frame header: the bytes and how many of them it takes.
pub fn header_bytes(
    fin: bool,
    opcode: u8,
    mask: Option<[u8; 4]>,
    length: u64,
) -> ([u8; MAX_HEADER], usize) {
    let mut out = [0u8; MAX_HEADER];
    out[0] = (if fin { 0x80 } else { 0 }) | (opcode & 0x0f);
    let mask_bit = if mask.is_some() { 0x80 } else { 0 };
    let mut len = 2;
    if length < 126 {
        out[1] = mask_bit | length as u8;
    } else if length <= u64::from(u16::MAX) {
        out[1] = mask_bit | 126;
        out[2..4].copy_from_slice(&(length as u16).to_be_bytes());
        len = 4;
    } else {
        out[1] = mask_bit | 127;
        out[2..10].copy_from_slice(&length.to_be_bytes());
        len = 10;
    }
    if let Some(key) = mask {
        out[len..len + 4].copy_from_slice(&key);
        len += 4;
    }
    (out, len)
}

/// Xors `data` with the mask, starting at `offset` bytes into the frame payload.
pub fn apply_mask(data: &mut [u8], key: [u8; 4], offset: usize) {
    let shift = offset % 4;
    let key = [
        key[shift],
        key[(shift + 1) % 4],
        key[(shift + 2) % 4],
        key[(shift + 3) % 4],
    ];
    let word = u64::from_ne_bytes([
        key[0], key[1], key[2], key[3], key[0], key[1], key[2], key[3],
    ]);
    // 32-byte blocks of independent u64 xors: the shape the loop vectorizer turns into SIMD.
    let (blocks, rest) = data.as_chunks_mut::<32>();
    for block in blocks {
        for bytes in block.as_chunks_mut::<8>().0 {
            *bytes = (u64::from_ne_bytes(*bytes) ^ word).to_ne_bytes();
        }
    }
    let (words, remainder) = rest.as_chunks_mut::<8>();
    for bytes in words {
        *bytes = (u64::from_ne_bytes(*bytes) ^ word).to_ne_bytes();
    }
    for (index, byte) in remainder.iter_mut().enumerate() {
        *byte ^= key[index % 4];
    }
}

/// How many bytes a header needs after its first two, from the length field of the second.
pub fn header_extra(second: u8) -> usize {
    let mut extra = match second & 0x7f {
        126 => 2,
        127 => 8,
        _ => 0,
    };
    if second & 0x80 != 0 {
        extra += 4;
    }
    extra
}

/// Parses `bytes`, which must hold a complete header of [`header_extra`]'s size after the first
/// two bytes.
pub fn decode_header(bytes: &[u8]) -> io::Result<Header> {
    if bytes.len() < 2 {
        std::hint::cold_path();
        return Err(protocol("short frame header"));
    }
    let fin = bytes[0] & 0x80 != 0;
    if bytes[0] & 0x70 != 0 {
        std::hint::cold_path();
        return Err(protocol("nonzero rsv bits with no extension negotiated"));
    }
    let opcode = bytes[0] & 0x0f;
    let masked = bytes[1] & 0x80 != 0;
    let short = bytes[1] & 0x7f;
    let (mut index, length) = match short {
        126 => {
            if bytes.len() < 4 {
                std::hint::cold_path();
                return Err(protocol("short frame header"));
            }
            (4, u64::from(u16::from_be_bytes([bytes[2], bytes[3]])))
        }
        127 => {
            if bytes.len() < 10 {
                std::hint::cold_path();
                return Err(protocol("short frame header"));
            }
            let mut wide = [0u8; 8];
            wide.copy_from_slice(&bytes[2..10]);
            if wide[0] & 0x80 != 0 {
                std::hint::cold_path();
                return Err(protocol(
                    "the most significant bit of the frame length must be 0",
                ));
            }
            (10, u64::from_be_bytes(wide))
        }
        length => (2, u64::from(length)),
    };
    let mut mask = [0u8; 4];
    if masked {
        if bytes.len() < index + 4 {
            std::hint::cold_path();
            return Err(protocol("short frame header"));
        }
        mask.copy_from_slice(&bytes[index..index + 4]);
        index += 4;
    }
    if index != bytes.len() {
        std::hint::cold_path();
        return Err(protocol("trailing bytes in frame header"));
    }
    Ok(Header {
        fin,
        opcode,
        masked,
        mask,
        length,
    })
}

/// Checks a header against the rules of RFC 6455 for this side, adding the rules that depend on
/// whether a fragmented message is in progress.
pub fn check_header(header: &Header, side: Side, in_message: bool) -> io::Result<()> {
    if matches!(header.opcode, 0x3..=0x7 | 0xb..=0xf) {
        std::hint::cold_path();
        return Err(protocol("reserved opcode"));
    }
    if header.is_control() {
        if header.length > MAX_CONTROL_PAYLOAD {
            std::hint::cold_path();
            return Err(protocol("control frame payload over 125 bytes"));
        }
        if !header.fin {
            std::hint::cold_path();
            return Err(protocol("fragmented control frame"));
        }
    }
    if side.expects_masked() && !header.masked {
        std::hint::cold_path();
        return Err(protocol("frame from the client is not masked"));
    }
    if !side.expects_masked() && header.masked {
        std::hint::cold_path();
        return Err(protocol("frame from the server is masked"));
    }
    if header.is_control() {
        return Ok(());
    }
    match (in_message, header.opcode) {
        (true, OP_CONTINUATION) | (false, OP_BINARY | OP_TEXT) => Ok(()),
        (false, OP_CONTINUATION) => Err(protocol("continuation without a message")),
        _ => Err(protocol("new data frame inside a fragmented message")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn roundtrip(fin: bool, opcode: u8, masked: bool, payload: &[u8]) -> Header {
        let mask = masked.then_some([0x11, 0x22, 0x33, 0x44]);
        let mut bytes = Vec::new();
        encode_header(fin, opcode, mask, payload.len() as u64, &mut bytes);
        let header = decode_header(&bytes).unwrap();
        assert_eq!(header.fin, fin);
        assert_eq!(header.opcode, opcode);
        assert_eq!(header.masked, masked);
        assert_eq!(header.length, payload.len() as u64);
        assert_eq!(2 + header_extra(bytes[1]), bytes.len());
        header
    }

    #[test]
    fn headers_roundtrip_at_every_length_boundary() {
        for length in [0usize, 1, 125, 126, 127, 65535, 65536, 70_000] {
            let payload = vec![0u8; length];
            roundtrip(true, OP_BINARY, false, &payload);
            roundtrip(true, OP_BINARY, true, &payload);
            roundtrip(false, OP_BINARY, true, &payload);
        }
    }

    #[test]
    fn small_masked_header_is_the_reference_layout() {
        let mut bytes = Vec::new();
        encode_header(true, OP_BINARY, Some([1, 2, 3, 4]), 5, &mut bytes);
        assert_eq!(bytes, [0x82, 0x85, 1, 2, 3, 4]);
        encode_header(false, OP_PING, None, 0, &mut bytes[..0].to_vec());
        let mut bare = Vec::new();
        encode_header(false, OP_PING, None, 0, &mut bare);
        assert_eq!(bare, [0x09, 0x00]);
    }

    #[test]
    fn missing_mask_on_a_client_frame_is_refused() {
        let mut bytes = Vec::new();
        encode_header(true, OP_BINARY, None, 3, &mut bytes);
        let header = decode_header(&bytes).unwrap();
        assert!(check_header(&header, Side::Server, false).is_err());
        assert!(check_header(&header, Side::Client, false).is_ok());
    }

    #[test]
    fn unexpected_mask_on_a_server_frame_is_refused() {
        let mut bytes = Vec::new();
        encode_header(true, OP_BINARY, Some([0; 4]), 3, &mut bytes);
        let header = decode_header(&bytes).unwrap();
        assert!(check_header(&header, Side::Client, false).is_err());
        assert!(check_header(&header, Side::Server, false).is_ok());
    }

    #[test]
    fn control_frames_must_be_final_and_short() {
        let mut bytes = Vec::new();
        encode_header(false, OP_PING, Some([0; 4]), 0, &mut bytes);
        let header = decode_header(&bytes).unwrap();
        assert!(check_header(&header, Side::Server, false).is_err());

        let mut bytes = Vec::new();
        encode_header(true, OP_PING, Some([0; 4]), 126, &mut bytes);
        let header = decode_header(&bytes).unwrap();
        assert!(check_header(&header, Side::Server, false).is_err());

        let mut bytes = Vec::new();
        encode_header(true, OP_PING, Some([0; 4]), 125, &mut bytes);
        let header = decode_header(&bytes).unwrap();
        assert!(check_header(&header, Side::Server, false).is_ok());
    }

    #[test]
    fn fragmentation_state_is_enforced() {
        let mut bytes = Vec::new();
        encode_header(false, OP_BINARY, Some([0; 4]), 1, &mut bytes);
        let first = decode_header(&bytes).unwrap();
        assert!(check_header(&first, Side::Server, false).is_ok());

        // A second opcode-2 frame inside the message, and a continuation outside one.
        assert!(check_header(&first, Side::Server, true).is_err());
        let mut bytes = Vec::new();
        encode_header(true, OP_CONTINUATION, Some([0; 4]), 1, &mut bytes);
        let continuation = decode_header(&bytes).unwrap();
        assert!(check_header(&continuation, Side::Server, true).is_ok());
        assert!(check_header(&continuation, Side::Server, false).is_err());
        let _ = roundtrip(false, OP_CONTINUATION, true, b"x");
    }

    #[test]
    fn reserved_opcodes_and_rsv_bits_are_refused() {
        for opcode in [0x3u8, 0x7, 0xb, 0xf] {
            let mut bytes = Vec::new();
            encode_header(true, opcode, None, 0, &mut bytes);
            let header = decode_header(&bytes).unwrap();
            assert!(
                check_header(&header, Side::Client, false).is_err(),
                "opcode {opcode}"
            );
        }
        // A set RSV1 is a protocol error: no extension is ever negotiated.
        assert!(decode_header(&[0xc2, 0x00]).is_err());
    }

    #[test]
    fn a_64_bit_length_with_the_msb_set_is_refused() {
        let mut bytes = vec![0x82, 0xff];
        bytes.extend_from_slice(&[0x80, 0, 0, 0, 0, 0, 0, 1]);
        bytes.extend_from_slice(&[0; 4]);
        assert!(decode_header(&bytes).is_err());
    }

    #[test]
    fn masking_matches_bytewise_for_all_offsets_and_tails() {
        let key = [0xa1, 0xb2, 0xc3, 0xd4];
        for offset in 0..=200 {
            for length in 0..=200 {
                let mut bytes: Vec<u8> = (0..length + 2).map(|i| i as u8).collect();
                let mut expected = bytes.clone();
                for (i, byte) in expected[1..length + 1].iter_mut().enumerate() {
                    *byte ^= key[(offset + i) % 4];
                }
                apply_mask(&mut bytes[1..length + 1], key, offset);
                assert_eq!(bytes, expected, "offset={offset} length={length}");
            }
        }
    }

    #[test]
    fn masking_is_symmetric_and_offset_aware() {
        let key = [0xa1, 0xb2, 0xc3, 0xd4];
        let plain = b"hello, masked world".to_vec();
        let mut masked = plain.clone();
        apply_mask(&mut masked, key, 0);
        assert_ne!(masked, plain);
        apply_mask(&mut masked, key, 0);
        assert_eq!(masked, plain);

        let mut pieces = plain.clone();
        apply_mask(&mut pieces[..4], key, 0);
        apply_mask(&mut pieces[4..], key, 4);
        let mut whole = plain;
        apply_mask(&mut whole, key, 0);
        assert_eq!(pieces, whole);
    }

    #[test]
    fn close_bodies_roundtrip_and_guard_reserved_codes() {
        let body = CloseBody::decode(&[]).unwrap();
        assert_eq!(
            body,
            CloseBody {
                code: None,
                reason: String::new()
            }
        );
        assert_eq!(
            CloseBody::decode(&[0x03]).unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );

        let body = CloseBody::decode(&[0x03, 0xe8, b'b', b'y', b'e']).unwrap();
        assert_eq!(
            body,
            CloseBody {
                code: Some(1000),
                reason: "bye".to_string()
            }
        );
        assert_eq!(body.encode(), [0x03, 0xe8, b'b', b'y', b'e']);
        assert!(CloseBody::decode(&[0x03, 0xe8, 0xff]).is_err());

        assert_eq!(
            close_response(&body),
            CloseBody {
                code: Some(1000),
                reason: String::new()
            }
        );
        assert_eq!(
            close_response(&CloseBody {
                code: Some(1005),
                reason: String::new()
            })
            .code,
            Some(1002)
        );
        assert_eq!(
            close_response(&CloseBody {
                code: Some(4000),
                reason: "x".into()
            })
            .code,
            Some(4000)
        );
        assert_eq!(
            close_response(&CloseBody {
                code: None,
                reason: String::new()
            })
            .code,
            None
        );
        assert!(
            !is_valid_close_code(999) && !is_valid_close_code(1016) && !is_valid_close_code(2000)
        );
        assert!(is_valid_close_code(1000) && is_valid_close_code(4999));
    }

    #[test]
    fn extra_length_matches_the_header() {
        for second in [0u8, 1, 125, 126, 127, 0xfe, 0xff, 0x80] {
            let extra = header_extra(second);
            let length = match second & 0x7f {
                126 => 126,
                127 => 65536,
                value => u64::from(value),
            };
            let mut bytes = Vec::new();
            encode_header(
                true,
                OP_BINARY,
                (second & 0x80 != 0).then_some([0; 4]),
                length,
                &mut bytes,
            );
            assert_eq!(bytes.len(), 2 + extra, "second byte {second:#04x}");
        }
    }
}
