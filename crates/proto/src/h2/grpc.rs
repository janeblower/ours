//! gRPC-lite message framing: each message is one protobuf field 1 of bytes.
use ours_bufpool::Buf;
use ours_transport_api::GRPC_MAX_MESSAGE_LEN;
use std::io;

/// Room in front of a payload for its message prefix: 5 bytes of gRPC framing, the field tag
/// and a length of up to 10 bytes.
pub const HEADROOM: usize = 16;

fn bad(s: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, s.to_owned())
}

/// Makes the data of `buf` one message, writing its prefix into the headroom.
pub fn frame(buf: &mut Buf) -> io::Result<()> {
    let (prefix, len) = prefix(buf.len());
    buf.prepend(&prefix[..len]).map_err(io::Error::other)
}

/// The prefix of a message of `payload` bytes, and its length.
pub fn prefix(payload: usize) -> ([u8; HEADROOM], usize) {
    let mut varint = [0u8; 10];
    let mut value = payload;
    let mut len = 0;
    loop {
        varint[len] = (value & 127) as u8;
        value >>= 7;
        if value != 0 {
            varint[len] |= 128;
        }
        len += 1;
        if value == 0 {
            break;
        }
    }
    let mut prefix = [0u8; HEADROOM];
    prefix[1..5].copy_from_slice(&((1 + len + payload) as u32).to_be_bytes());
    prefix[5] = 0x0a;
    prefix[6..6 + len].copy_from_slice(&varint[..len]);
    (prefix, 6 + len)
}

/// Streaming message decoding; lengths never allocate a peer-sized buffer, except for a
/// compressed message, which is gathered whole up to [`GRPC_MAX_MESSAGE_LEN`].
///
/// A message is a protobuf message whose fields 1 are bytes: one in Xray's and sing-box's
/// `Hunk`, any number in Xray's `MultiHunk`.
#[derive(Default)]
pub struct Decoder {
    header: [u8; 5],
    header_len: usize,
    /// What is left of the current message after its header.
    message: usize,
    /// The current field's tag was read.
    tag: bool,
    varint: u64,
    var_len: u32,
    /// Payload bytes of the current field still to pass on.
    remaining: usize,
    /// The peer said `grpc-encoding: gzip`, so its messages may be compressed.
    gzip: bool,
    /// A compressed message being gathered.
    compressed: Option<Vec<u8>>,
    /// The payload of a decompressed message, still to pass on.
    inflated: bytes::Bytes,
}

impl Decoder {
    /// A decoder for a peer whose messages are compressed as its `grpc-encoding` says.
    pub fn with_encoding(encoding: Option<&[u8]>) -> io::Result<Decoder> {
        match encoding {
            None | Some(b"identity") => Ok(Decoder::default()),
            Some(b"gzip") => Ok(Decoder {
                gzip: true,
                ..Decoder::default()
            }),
            Some(_) => Err(bad("unsupported gRPC message encoding")),
        }
    }

    /// Consumes framing at the front of `input`; returns how many bytes that was and how many
    /// payload bytes follow it there. The caller passes those on and reports them to `take`.
    /// A compressed message is consumed whole and comes out of [`Decoder::inflated`].
    pub fn step(&mut self, input: &[u8]) -> io::Result<(usize, usize)> {
        let mut at = 0;
        while self.remaining == 0 && self.inflated.is_empty() && at < input.len() {
            if self.header_len < 5 {
                self.header[self.header_len] = input[at];
                at += 1;
                self.header_len += 1;
                if self.header_len == 5 {
                    let len = u64::from(u32::from_be_bytes(self.header[1..5].try_into().unwrap()));
                    if len > GRPC_MAX_MESSAGE_LEN + 16 {
                        return Err(bad("invalid gRPC message length"));
                    }
                    self.message = len as usize;
                    match self.header[0] {
                        0 => {}
                        1 if self.gzip => {
                            self.compressed = Some(Vec::with_capacity(self.message.min(64 * 1024)))
                        }
                        _ => return Err(bad("unsupported gRPC message encoding")),
                    }
                    if self.message == 0 {
                        self.end()?;
                    }
                }
                continue;
            }
            if let Some(gathered) = &mut self.compressed {
                let n = self.message.min(input.len() - at);
                gathered.extend_from_slice(&input[at..at + n]);
                at += n;
                self.message -= n;
                if self.message == 0 {
                    self.end()?;
                }
                continue;
            }
            let b = input[at];
            at += 1;
            self.message -= 1;
            if !self.tag {
                if b != 0x0a {
                    return Err(bad("unsupported gRPC message field"));
                }
                self.tag = true;
            } else {
                if self.var_len >= 10 || (self.var_len == 9 && b > 1) {
                    return Err(bad("gRPC varint overflow"));
                }
                self.varint |= u64::from(b & 0x7f) << (self.var_len * 7);
                self.var_len += 1;
                if b < 128 {
                    if self.varint > self.message as u64 {
                        return Err(bad("invalid gRPC message length"));
                    }
                    self.remaining = self.varint as usize;
                    self.tag = false;
                    self.varint = 0;
                    self.var_len = 0;
                    if self.remaining == 0 && self.message == 0 {
                        self.header_len = 0;
                    }
                    continue;
                }
            }
            if self.message == 0 {
                return Err(bad("invalid gRPC message length"));
            }
        }
        Ok((at, self.remaining.min(input.len() - at)))
    }

    /// The end of a message's bytes: the next starts, after a compressed one is unpacked.
    fn end(&mut self) -> io::Result<()> {
        self.header_len = 0;
        if let Some(gathered) = self.compressed.take() {
            self.inflated = inflate(&gathered)?;
        }
        Ok(())
    }

    /// Accounts for `n` payload bytes passed on.
    pub fn take(&mut self, n: usize) {
        if n == 0 {
            return;
        }
        self.remaining -= n;
        self.message -= n;
        if self.remaining == 0 && self.message == 0 {
            self.header_len = 0;
        }
    }

    /// At most `max` bytes of a decompressed message's payload, if one is waiting.
    pub fn inflated(&mut self, max: usize) -> Option<bytes::Bytes> {
        (!self.inflated.is_empty()).then(|| self.inflated.split_to(max.min(self.inflated.len())))
    }

    /// Whether the input stopped inside a message.
    pub fn partial(&self) -> bool {
        self.header_len > 0 || !self.inflated.is_empty()
    }
}

/// The payload of a gzip-compressed message: its fields 1, one after another.
fn inflate(compressed: &[u8]) -> io::Result<bytes::Bytes> {
    use std::io::Read;
    let mut message = Vec::new();
    flate2::read::GzDecoder::new(compressed)
        .take(GRPC_MAX_MESSAGE_LEN + 17)
        .read_to_end(&mut message)
        .map_err(|_| bad("invalid gzip in a gRPC message"))?;
    if message.len() as u64 > GRPC_MAX_MESSAGE_LEN + 16 {
        return Err(bad("invalid gRPC message length"));
    }
    let mut decoder = Decoder::default();
    let mut payload = Vec::with_capacity(message.len());
    let mut header = [0u8; 5];
    header[1..].copy_from_slice(&(message.len() as u32).to_be_bytes());
    let mut at = decoder.step(&header)?.0;
    debug_assert_eq!(at, 5);
    at = 0;
    while at < message.len() {
        let (framing, n) = decoder.step(&message[at..])?;
        at += framing;
        payload.extend_from_slice(&message[at..at + n]);
        decoder.take(n);
        at += n;
    }
    if decoder.partial() {
        return Err(bad("invalid gRPC message length"));
    }
    Ok(payload.into())
}

/// The value of `grpc-message`: percent-encoded as grpc-go writes it.
pub fn status_message(message: &str) -> String {
    let mut out = String::with_capacity(message.len());
    for byte in message.bytes() {
        if (b' '..=b'~').contains(&byte) && byte != b'%' {
            out.push(byte as char);
        } else {
            use std::fmt::Write;
            let _ = write!(out, "%{byte:02X}");
        }
    }
    out
}

/// A `grpc-status` other than OK in `fields`, with its message decoded, as an error.
pub fn status_error(fields: &ours_h2::Fields) -> Option<io::Error> {
    let code = fields.get("grpc-status")?;
    if code == b"0" {
        return None;
    }
    let raw = fields.get("grpc-message").unwrap_or_default();
    let mut message = Vec::with_capacity(raw.len());
    let mut at = 0;
    while at < raw.len() {
        let hex = raw
            .get(at + 1..at + 3)
            .and_then(|h| std::str::from_utf8(h).ok())
            .and_then(|h| u8::from_str_radix(h, 16).ok());
        match (raw[at], hex) {
            (b'%', Some(byte)) => {
                message.push(byte);
                at += 3;
            }
            (byte, _) => {
                message.push(byte);
                at += 1;
            }
        }
    }
    Some(ours_api::stream::ServerStatus::error(
        io::ErrorKind::Other,
        format!(
            "gRPC status {}: {}",
            String::from_utf8_lossy(code),
            String::from_utf8_lossy(&message)
        ),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::ReadBuf;

    fn decode(decoder: &mut Decoder, input: &[u8], buf: &mut ReadBuf<'_>) -> io::Result<usize> {
        let mut at = 0;
        while buf.remaining() > 0 {
            if let Some(chunk) = decoder.inflated(buf.remaining()) {
                buf.put_slice(&chunk);
                continue;
            }
            if at == input.len() {
                break;
            }
            let (framing, payload) = decoder.step(&input[at..])?;
            at += framing;
            let n = payload.min(buf.remaining());
            buf.put_slice(&input[at..at + n]);
            decoder.take(n);
            at += n;
        }
        Ok(at)
    }

    fn decode_bytewise(bytes: &[u8]) -> io::Result<Vec<u8>> {
        let mut decoder = Decoder::default();
        let mut got = Vec::new();
        for b in bytes {
            let mut out = [0u8; 16];
            let mut buf = ReadBuf::new(&mut out);
            assert_eq!(decode(&mut decoder, std::slice::from_ref(b), &mut buf)?, 1);
            got.extend_from_slice(buf.filled());
        }
        if decoder.partial() {
            return Err(io::ErrorKind::UnexpectedEof.into());
        }
        Ok(got)
    }

    #[test]
    fn partial_headers_empty_messages_and_invalid_lengths() {
        let empty_then_three = [0, 0, 0, 0, 2, 10, 0, 0, 0, 0, 0, 5, 10, 3, 1, 2, 3];
        assert_eq!(decode_bytewise(&empty_then_three).unwrap(), [1, 2, 3]);
        for bytes in [
            &[1, 0, 0, 0, 2, 10, 0][..],
            &[0, 0, 0, 0, 8, 10, 3, 1, 2, 3],
            &[0, 0, 0, 0, 2, 10],
            // Lengths past 64 bits: by the tenth byte, and by an eleventh.
            &[
                0, 0, 0, 0, 11, 10, 128, 128, 128, 128, 128, 128, 128, 128, 128, 2,
            ],
            &[
                0, 0, 0, 0, 12, 10, 128, 128, 128, 128, 128, 128, 128, 128, 128, 128, 0,
            ],
        ] {
            assert!(
                decode_bytewise(bytes).is_err(),
                "{bytes:?} must be rejected"
            );
        }
    }

    fn encode(payload: &[u8]) -> Vec<u8> {
        let mut buf = Buf::new(HEADROOM + payload.len(), HEADROOM);
        buf.extend_from_slice(payload).unwrap();
        frame(&mut buf).unwrap();
        buf.to_vec()
    }

    #[test]
    fn framed_messages_decode_across_any_split() {
        let payload: Vec<u8> = (0..300u32).map(|i| i as u8).collect();
        let mut wire = encode(&payload);
        wire.extend_from_slice(&encode(&[]));
        wire.extend_from_slice(&encode(&payload[..1]));
        for split in [1, 2, 7, 64, wire.len()] {
            let mut decoder = Decoder::default();
            let mut got = Vec::new();
            for chunk in wire.chunks(split) {
                let mut at = 0;
                while at < chunk.len() {
                    let mut out = [0u8; 100];
                    let mut buf = ReadBuf::new(&mut out);
                    at += decode(&mut decoder, &chunk[at..], &mut buf).unwrap();
                    got.extend_from_slice(buf.filled());
                }
            }
            assert!(!decoder.partial(), "split {split}");
            assert_eq!(got.len(), 301, "split {split}");
            assert_eq!(&got[..300], &payload[..], "split {split}");
        }
    }

    /// A gzip body of `payload` as one field, in a message that says it is compressed.
    fn compressed(payload: usize) -> Vec<u8> {
        use std::io::Write;
        let (prefix, len) = prefix(payload);
        let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
        gz.write_all(&prefix[5..len]).unwrap();
        gz.write_all(&vec![7; payload]).unwrap();
        let body = gz.finish().unwrap();
        let mut wire = vec![1];
        wire.extend_from_slice(&(body.len() as u32).to_be_bytes());
        wire.extend_from_slice(&body);
        wire
    }

    #[test]
    fn a_message_past_the_limit_is_refused() {
        let limit = GRPC_MAX_MESSAGE_LEN as u32 + 16;
        for (length, taken) in [(limit, true), (limit + 1, false), (u32::MAX, false)] {
            let mut header = vec![0];
            header.extend_from_slice(&length.to_be_bytes());
            let step = Decoder::default().step(&header);
            assert_eq!(step.is_ok(), taken, "{length} bytes: {step:?}");
        }
        // A small message that unpacks to a large one is held to the same limit.
        let most = GRPC_MAX_MESSAGE_LEN as usize;
        for (payload, taken) in [(most, true), (most + 16, false), (4 * most, false)] {
            let wire = compressed(payload);
            assert!(wire.len() < most / 10);
            let mut decoder = Decoder::with_encoding(Some(b"gzip")).unwrap();
            let step = decoder.step(&wire);
            assert_eq!(step.is_ok(), taken, "{payload} bytes unpacked: {step:?}");
            let unpacked = decoder.inflated(usize::MAX).map(|payload| payload.len());
            assert_eq!(unpacked, taken.then_some(payload));
        }
    }

    #[test]
    fn a_message_may_carry_several_fields() {
        let multi = [0, 0, 0, 0, 8, 10, 2, 1, 2, 10, 2, 3, 4, 0, 0, 0, 0, 0];
        assert_eq!(decode_bytewise(&multi).unwrap(), [1, 2, 3, 4]);
        assert!(
            decode_bytewise(&[0, 0, 0, 0, 4, 10, 2, 1, 2, 10]).is_err(),
            "a field past its message"
        );
        assert!(
            decode_bytewise(&[0, 0, 0, 0, 3, 18, 1, 1]).is_err(),
            "a field other than 1"
        );
    }

    #[test]
    fn gzip_messages_are_unpacked_when_the_peer_said_so() {
        use std::io::Write;
        let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        gz.write_all(&[10, 3, b'a', b'b', b'c', 10, 1, b'd'])
            .unwrap();
        let body = gz.finish().unwrap();
        let mut wire = vec![1];
        wire.extend_from_slice(&(body.len() as u32).to_be_bytes());
        wire.extend_from_slice(&body);
        wire.extend_from_slice(&[0, 0, 0, 0, 3, 10, 1, b'e']);
        let mut decoder = Decoder::with_encoding(Some(b"gzip")).unwrap();
        let mut got = Vec::new();
        let mut at = 0;
        while at < wire.len() {
            let mut out = [0u8; 3];
            let mut buf = ReadBuf::new(&mut out);
            at += decode(&mut decoder, &wire[at..(at + 1).min(wire.len())], &mut buf).unwrap();
            got.extend_from_slice(buf.filled());
        }
        assert_eq!(got, b"abcde");
        assert!(!decoder.partial());
        assert!(
            decode_bytewise(&wire).is_err(),
            "compressed without grpc-encoding"
        );
        assert!(Decoder::with_encoding(Some(b"snappy")).is_err());
    }

    #[test]
    fn status_messages_are_percent_encoded_both_ways() {
        let text = "unknown service a/b 100%\n";
        let fields = ours_h2::Fields::new()
            .with("grpc-status", "12")
            .with("grpc-message", &status_message(text));
        assert_eq!(
            status_error(&fields).unwrap().to_string(),
            format!("gRPC status 12: {text}")
        );
        assert!(status_error(&ours_h2::Fields::new().with("grpc-status", "0")).is_none());
    }
}
