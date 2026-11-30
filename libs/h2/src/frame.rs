//! HTTP/2 frames (RFC 9113, sections 4 and 6): the 9-octet header, types, flags, error codes
//! and the payloads of control frames. Encoders append whole frames to a buffer.
use std::ops::Range;

pub const HEADER_LEN: usize = 9;
pub const PREFACE: &[u8; 24] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";
pub const DEFAULT_MAX_FRAME_SIZE: u32 = 16_384;
pub const MAX_MAX_FRAME_SIZE: u32 = (1 << 24) - 1;
pub const DEFAULT_WINDOW: u32 = 65_535;
pub const MAX_WINDOW: u32 = (1 << 31) - 1;

pub const DATA: u8 = 0x0;
pub const HEADERS: u8 = 0x1;
pub const PRIORITY: u8 = 0x2;
pub const RST_STREAM: u8 = 0x3;
pub const SETTINGS: u8 = 0x4;
pub const PUSH_PROMISE: u8 = 0x5;
pub const PING: u8 = 0x6;
pub const GOAWAY: u8 = 0x7;
pub const WINDOW_UPDATE: u8 = 0x8;
pub const CONTINUATION: u8 = 0x9;

pub const END_STREAM: u8 = 0x1;
pub const ACK: u8 = 0x1;
pub const END_HEADERS: u8 = 0x4;
pub const PADDED: u8 = 0x8;
pub const PRIORITY_FLAG: u8 = 0x20;

/// An error code of RST_STREAM and GOAWAY.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Reason(pub u32);

impl Reason {
    pub const NO_ERROR: Reason = Reason(0x0);
    pub const PROTOCOL_ERROR: Reason = Reason(0x1);
    pub const INTERNAL_ERROR: Reason = Reason(0x2);
    pub const FLOW_CONTROL_ERROR: Reason = Reason(0x3);
    pub const STREAM_CLOSED: Reason = Reason(0x5);
    pub const FRAME_SIZE_ERROR: Reason = Reason(0x6);
    pub const REFUSED_STREAM: Reason = Reason(0x7);
    pub const CANCEL: Reason = Reason(0x8);
    pub const COMPRESSION_ERROR: Reason = Reason(0x9);
    pub const ENHANCE_YOUR_CALM: Reason = Reason(0xb);
    pub const HTTP_1_1_REQUIRED: Reason = Reason(0xd);
}

impl std::fmt::Display for Reason {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let name = match self.0 {
            0x0 => "NO_ERROR",
            0x1 => "PROTOCOL_ERROR",
            0x2 => "INTERNAL_ERROR",
            0x3 => "FLOW_CONTROL_ERROR",
            0x4 => "SETTINGS_TIMEOUT",
            0x5 => "STREAM_CLOSED",
            0x6 => "FRAME_SIZE_ERROR",
            0x7 => "REFUSED_STREAM",
            0x8 => "CANCEL",
            0x9 => "COMPRESSION_ERROR",
            0xa => "CONNECT_ERROR",
            0xb => "ENHANCE_YOUR_CALM",
            0xc => "INADEQUATE_SECURITY",
            0xd => "HTTP_1_1_REQUIRED",
            other => return write!(f, "error code {other:#x}"),
        };
        f.write_str(name)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Head {
    pub len: u32,
    pub kind: u8,
    pub flags: u8,
    pub stream: u32,
}

impl Head {
    pub fn parse(bytes: &[u8; HEADER_LEN]) -> Head {
        Head {
            len: u32::from_be_bytes([0, bytes[0], bytes[1], bytes[2]]),
            kind: bytes[3],
            flags: bytes[4],
            // The reserved bit is ignored on receipt.
            stream: u32::from_be_bytes([bytes[5], bytes[6], bytes[7], bytes[8]]) & MAX_WINDOW,
        }
    }

    pub fn encode(&self) -> [u8; HEADER_LEN] {
        let len = self.len.to_be_bytes();
        let stream = self.stream.to_be_bytes();
        [
            len[1], len[2], len[3], self.kind, self.flags, stream[0], stream[1], stream[2],
            stream[3],
        ]
    }

    pub fn put(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&self.encode());
    }
}

/// The part of a DATA or HEADERS payload that is content: after the pad length and, for HEADERS
/// with PRIORITY, the priority fields; before the padding.
pub fn content(kind: u8, flags: u8, payload: &[u8]) -> Result<Range<usize>, Reason> {
    let mut start = 0;
    let mut end = payload.len();
    if flags & PADDED != 0 {
        let pad = usize::from(*payload.first().ok_or(Reason::FRAME_SIZE_ERROR)?);
        start = 1;
        // Padding as long as the rest of the payload, or longer, is a protocol error.
        end = end
            .checked_sub(pad)
            .filter(|&end| end >= start)
            .ok_or(Reason::PROTOCOL_ERROR)?;
    }
    if kind == HEADERS && flags & PRIORITY_FLAG != 0 {
        start += 5;
        if start > end {
            return Err(Reason::FRAME_SIZE_ERROR);
        }
    }
    Ok(start..end)
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Settings {
    pub header_table_size: Option<u32>,
    pub enable_push: Option<u32>,
    pub max_concurrent_streams: Option<u32>,
    pub initial_window_size: Option<u32>,
    pub max_frame_size: Option<u32>,
    pub max_header_list_size: Option<u32>,
    pub enable_connect_protocol: Option<u32>,
}

impl Settings {
    /// The payload of a SETTINGS frame without ACK. Unknown settings are ignored.
    pub fn parse(payload: &[u8]) -> Result<Settings, Reason> {
        if !payload.len().is_multiple_of(6) {
            return Err(Reason::FRAME_SIZE_ERROR);
        }
        let mut settings = Settings::default();
        for entry in payload.as_chunks::<6>().0 {
            let value = u32::from_be_bytes([entry[2], entry[3], entry[4], entry[5]]);
            match u16::from_be_bytes([entry[0], entry[1]]) {
                0x1 => settings.header_table_size = Some(value),
                0x2 if value > 1 => return Err(Reason::PROTOCOL_ERROR),
                0x2 => settings.enable_push = Some(value),
                0x3 => settings.max_concurrent_streams = Some(value),
                0x4 if value > MAX_WINDOW => return Err(Reason::FLOW_CONTROL_ERROR),
                0x4 => settings.initial_window_size = Some(value),
                0x5 if !(DEFAULT_MAX_FRAME_SIZE..=MAX_MAX_FRAME_SIZE).contains(&value) => {
                    return Err(Reason::PROTOCOL_ERROR);
                }
                0x5 => settings.max_frame_size = Some(value),
                0x6 => settings.max_header_list_size = Some(value),
                0x8 if value > 1 => return Err(Reason::PROTOCOL_ERROR),
                0x8 => settings.enable_connect_protocol = Some(value),
                _ => {}
            }
        }
        Ok(settings)
    }

    pub fn put(&self, out: &mut Vec<u8>) {
        let entries = [
            (0x1u16, self.header_table_size),
            (0x2, self.enable_push),
            (0x3, self.max_concurrent_streams),
            (0x4, self.initial_window_size),
            (0x5, self.max_frame_size),
            (0x6, self.max_header_list_size),
            (0x8, self.enable_connect_protocol),
        ];
        let count = entries.iter().filter(|(_, value)| value.is_some()).count();
        Head {
            len: (count * 6) as u32,
            kind: SETTINGS,
            flags: 0,
            stream: 0,
        }
        .put(out);
        for (id, value) in entries {
            if let Some(value) = value {
                out.extend_from_slice(&id.to_be_bytes());
                out.extend_from_slice(&value.to_be_bytes());
            }
        }
    }
}

pub fn put_settings_ack(out: &mut Vec<u8>) {
    Head {
        len: 0,
        kind: SETTINGS,
        flags: ACK,
        stream: 0,
    }
    .put(out);
}

pub fn put_ping(out: &mut Vec<u8>, ack: bool, opaque: [u8; 8]) {
    Head {
        len: 8,
        kind: PING,
        flags: if ack { ACK } else { 0 },
        stream: 0,
    }
    .put(out);
    out.extend_from_slice(&opaque);
}

pub fn put_window_update(out: &mut Vec<u8>, stream: u32, increment: u32) {
    Head {
        len: 4,
        kind: WINDOW_UPDATE,
        flags: 0,
        stream,
    }
    .put(out);
    out.extend_from_slice(&increment.to_be_bytes());
}

pub fn put_rst_stream(out: &mut Vec<u8>, stream: u32, reason: Reason) {
    Head {
        len: 4,
        kind: RST_STREAM,
        flags: 0,
        stream,
    }
    .put(out);
    out.extend_from_slice(&reason.0.to_be_bytes());
}

pub fn put_goaway(out: &mut Vec<u8>, last_stream: u32, reason: Reason) {
    Head {
        len: 8,
        kind: GOAWAY,
        flags: 0,
        stream: 0,
    }
    .put(out);
    out.extend_from_slice(&last_stream.to_be_bytes());
    out.extend_from_slice(&reason.0.to_be_bytes());
}

fn word(payload: &[u8], at: usize) -> u32 {
    u32::from_be_bytes([
        payload[at],
        payload[at + 1],
        payload[at + 2],
        payload[at + 3],
    ])
}

/// The increment of a WINDOW_UPDATE; zero is left to the caller, as its error depends on the
/// stream.
pub fn window_update(payload: &[u8]) -> Result<u32, Reason> {
    if payload.len() != 4 {
        return Err(Reason::FRAME_SIZE_ERROR);
    }
    Ok(word(payload, 0) & MAX_WINDOW)
}

pub fn rst_stream(payload: &[u8]) -> Result<Reason, Reason> {
    if payload.len() != 4 {
        return Err(Reason::FRAME_SIZE_ERROR);
    }
    Ok(Reason(word(payload, 0)))
}

/// The last stream and error code of a GOAWAY; debug data is ignored.
pub fn goaway(payload: &[u8]) -> Result<(u32, Reason), Reason> {
    if payload.len() < 8 {
        return Err(Reason::FRAME_SIZE_ERROR);
    }
    Ok((word(payload, 0) & MAX_WINDOW, Reason(word(payload, 4))))
}

pub fn ping(payload: &[u8]) -> Result<[u8; 8], Reason> {
    payload.try_into().map_err(|_| Reason::FRAME_SIZE_ERROR)
}

/// The stream that priority fields, a PRIORITY payload or those of HEADERS, depend on.
pub fn dependency(priority: &[u8]) -> u32 {
    word(priority, 0) & MAX_WINDOW
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn head_round_trips_and_ignores_the_reserved_bit() {
        let head = Head {
            len: 0x01_02_03,
            kind: HEADERS,
            flags: END_HEADERS | END_STREAM,
            stream: 7,
        };
        assert_eq!(Head::parse(&head.encode()), head);
        let mut bytes = head.encode();
        bytes[5] |= 0x80;
        assert_eq!(Head::parse(&bytes).stream, 7);
    }

    #[test]
    fn settings_round_trip_and_reject_bad_values() {
        let settings = Settings {
            initial_window_size: Some(256 * 1024),
            max_frame_size: Some(65_536),
            enable_push: Some(0),
            ..Default::default()
        };
        let mut out = Vec::new();
        settings.put(&mut out);
        let head = Head::parse(out[..HEADER_LEN].try_into().unwrap());
        assert_eq!(
            (head.kind, head.len as usize),
            (SETTINGS, out.len() - HEADER_LEN)
        );
        assert_eq!(Settings::parse(&out[HEADER_LEN..]), Ok(settings));
        let entry =
            |id: u16, value: u32| [id.to_be_bytes().as_slice(), &value.to_be_bytes()].concat();
        assert_eq!(Settings::parse(&entry(0x2, 2)), Err(Reason::PROTOCOL_ERROR));
        assert_eq!(
            Settings::parse(&entry(0x4, 1 << 31)),
            Err(Reason::FLOW_CONTROL_ERROR)
        );
        assert_eq!(
            Settings::parse(&entry(0x5, 16_383)),
            Err(Reason::PROTOCOL_ERROR)
        );
        assert_eq!(
            Settings::parse(&entry(0x5, 1 << 24)),
            Err(Reason::PROTOCOL_ERROR)
        );
        assert_eq!(
            Settings::parse(&entry(0x99, 5)),
            Ok(Settings::default()),
            "unknown ids are ignored"
        );
        assert_eq!(Settings::parse(&[0; 5]), Err(Reason::FRAME_SIZE_ERROR));
    }

    #[test]
    fn padding_and_priority_are_cut_away() {
        assert_eq!(content(DATA, 0, b"abc"), Ok(0..3));
        assert_eq!(content(DATA, PADDED, &[2, b'a', 0, 0]), Ok(1..2));
        assert_eq!(content(DATA, PADDED, &[3, b'a', 0, 0]), Ok(1..1));
        assert_eq!(
            content(DATA, PADDED, &[4, b'a', 0, 0]),
            Err(Reason::PROTOCOL_ERROR)
        );
        assert_eq!(content(DATA, PADDED, &[0]), Ok(1..1));
        assert_eq!(content(DATA, PADDED, &[]), Err(Reason::FRAME_SIZE_ERROR));
        assert_eq!(
            content(HEADERS, PRIORITY_FLAG, &[0, 0, 0, 1, 16, 0x82]),
            Ok(5..6)
        );
        assert_eq!(
            content(
                HEADERS,
                PRIORITY_FLAG | PADDED,
                &[1, 0, 0, 0, 1, 16, 0x82, 0]
            ),
            Ok(6..7)
        );
        assert_eq!(
            content(HEADERS, PRIORITY_FLAG, &[0, 0, 0]),
            Err(Reason::FRAME_SIZE_ERROR)
        );
    }

    #[test]
    fn control_frames_parse_what_they_encode() {
        let mut out = Vec::new();
        put_window_update(&mut out, 3, 1000);
        put_rst_stream(&mut out, 3, Reason::CANCEL);
        put_goaway(&mut out, 9, Reason::NO_ERROR);
        put_ping(&mut out, true, *b"12345678");
        let mut frames = Vec::new();
        let mut at = 0;
        while at < out.len() {
            let head = Head::parse(out[at..at + HEADER_LEN].try_into().unwrap());
            frames.push((
                head,
                &out[at + HEADER_LEN..at + HEADER_LEN + head.len as usize],
            ));
            at += HEADER_LEN + head.len as usize;
        }
        assert_eq!(window_update(frames[0].1), Ok(1000));
        assert_eq!(rst_stream(frames[1].1), Ok(Reason::CANCEL));
        assert_eq!(goaway(frames[2].1), Ok((9, Reason::NO_ERROR)));
        assert_eq!(
            (frames[3].0.flags, ping(frames[3].1)),
            (ACK, Ok(*b"12345678"))
        );
        assert_eq!(window_update(&[0; 3]), Err(Reason::FRAME_SIZE_ERROR));
        assert_eq!(goaway(&[0; 7]), Err(Reason::FRAME_SIZE_ERROR));
        assert_eq!(ping(&[0; 9]), Err(Reason::FRAME_SIZE_ERROR));
    }
}
