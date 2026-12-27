//! As much HTTP/3 (RFC 9114) as Hysteria2 and XHTTP take: the control stream with its settings,
//! and requests and responses as HEADERS frames with their bodies. QPACK (RFC 9204) is spoken
//! without its dynamic table, which a peer may not use unless this side allows one.

use std::io;

use quinn::{Connection, RecvStream, SendStream};
use tokio::io::AsyncReadExt;

use crate::varint;

pub const FRAME_DATA: u64 = 0x0;
pub const FRAME_HEADERS: u64 = 0x1;
const FRAME_SETTINGS: u64 = 0x4;
const FRAME_GOAWAY: u64 = 0x7;
const STREAM_CONTROL: u64 = 0x0;
/// The largest header block a peer may send.
pub const MAX_BLOCK: u64 = 64 * 1024;

pub type Fields = Vec<(String, String)>;

fn invalid(message: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, format!("HTTP/3: {message}"))
}

fn quic(error: impl std::fmt::Display) -> io::Error {
    io::Error::other(error.to_string())
}

/// QPACK's static table (RFC 9204 Appendix A).
const STATIC: [(&str, &str); 99] = [
    (":authority", ""),
    (":path", "/"),
    ("age", "0"),
    ("content-disposition", ""),
    ("content-length", "0"),
    ("cookie", ""),
    ("date", ""),
    ("etag", ""),
    ("if-modified-since", ""),
    ("if-none-match", ""),
    ("last-modified", ""),
    ("link", ""),
    ("location", ""),
    ("referer", ""),
    ("set-cookie", ""),
    (":method", "CONNECT"),
    (":method", "DELETE"),
    (":method", "GET"),
    (":method", "HEAD"),
    (":method", "OPTIONS"),
    (":method", "POST"),
    (":method", "PUT"),
    (":scheme", "http"),
    (":scheme", "https"),
    (":status", "103"),
    (":status", "200"),
    (":status", "304"),
    (":status", "404"),
    (":status", "503"),
    ("accept", "*/*"),
    ("accept", "application/dns-message"),
    ("accept-encoding", "gzip, deflate, br"),
    ("accept-ranges", "bytes"),
    ("access-control-allow-headers", "cache-control"),
    ("access-control-allow-headers", "content-type"),
    ("access-control-allow-origin", "*"),
    ("cache-control", "max-age=0"),
    ("cache-control", "max-age=2592000"),
    ("cache-control", "max-age=604800"),
    ("cache-control", "no-cache"),
    ("cache-control", "no-store"),
    ("cache-control", "public, max-age=31536000"),
    ("content-encoding", "br"),
    ("content-encoding", "gzip"),
    ("content-type", "application/dns-message"),
    ("content-type", "application/javascript"),
    ("content-type", "application/json"),
    ("content-type", "application/x-www-form-urlencoded"),
    ("content-type", "image/gif"),
    ("content-type", "image/jpeg"),
    ("content-type", "image/png"),
    ("content-type", "text/css"),
    ("content-type", "text/html; charset=utf-8"),
    ("content-type", "text/plain"),
    ("content-type", "text/plain;charset=utf-8"),
    ("range", "bytes=0-"),
    ("strict-transport-security", "max-age=31536000"),
    (
        "strict-transport-security",
        "max-age=31536000; includesubdomains",
    ),
    (
        "strict-transport-security",
        "max-age=31536000; includesubdomains; preload",
    ),
    ("vary", "accept-encoding"),
    ("vary", "origin"),
    ("x-content-type-options", "nosniff"),
    ("x-xss-protection", "1; mode=block"),
    (":status", "100"),
    (":status", "204"),
    (":status", "206"),
    (":status", "302"),
    (":status", "400"),
    (":status", "403"),
    (":status", "421"),
    (":status", "425"),
    (":status", "500"),
    ("accept-language", ""),
    ("access-control-allow-credentials", "FALSE"),
    ("access-control-allow-credentials", "TRUE"),
    ("access-control-allow-headers", "*"),
    ("access-control-allow-methods", "get"),
    ("access-control-allow-methods", "get, post, options"),
    ("access-control-allow-methods", "options"),
    ("access-control-expose-headers", "content-length"),
    ("access-control-request-headers", "content-type"),
    ("access-control-request-method", "get"),
    ("access-control-request-method", "post"),
    ("alt-svc", "clear"),
    ("authorization", ""),
    (
        "content-security-policy",
        "script-src 'none'; object-src 'none'; base-uri 'none'",
    ),
    ("early-data", "1"),
    ("expect-ct", ""),
    ("forwarded", ""),
    ("if-range", ""),
    ("origin", ""),
    ("purpose", "prefetch"),
    ("server", ""),
    ("timing-allow-origin", "*"),
    ("upgrade-insecure-requests", "1"),
    ("user-agent", ""),
    ("x-forwarded-for", ""),
    ("x-frame-options", "deny"),
    ("x-frame-options", "sameorigin"),
];

fn static_entry(index: u64) -> io::Result<(&'static str, &'static str)> {
    usize::try_from(index)
        .ok()
        .and_then(|index| STATIC.get(index))
        .copied()
        .ok_or_else(|| invalid("no such static table entry"))
}

/// An integer with a prefix of `bits` bits (RFC 7541 §5.1) at `block[*at]`.
fn integer(block: &[u8], at: &mut usize, bits: u8) -> io::Result<u64> {
    let mask = ((1u16 << bits) - 1) as u8;
    let mut value = u64::from(
        *block
            .get(*at)
            .ok_or_else(|| invalid("truncated field section"))?
            & mask,
    );
    *at += 1;
    if value < u64::from(mask) {
        return Ok(value);
    }
    let mut shift = 0;
    loop {
        let byte = *block
            .get(*at)
            .ok_or_else(|| invalid("truncated field section"))?;
        *at += 1;
        value = value
            .checked_add(u64::from(byte & 0x7f) << shift)
            .filter(|_| shift < 56)
            .ok_or_else(|| invalid("integer too large"))?;
        if byte & 0x80 == 0 {
            return Ok(value);
        }
        shift += 7;
    }
}

/// A string whose length has a prefix of `bits` bits, under the bit that says it is
/// Huffman-coded.
fn string(block: &[u8], at: &mut usize, bits: u8) -> io::Result<String> {
    let huffman = block
        .get(*at)
        .ok_or_else(|| invalid("truncated field section"))?
        & (1 << bits)
        != 0;
    let length =
        usize::try_from(integer(block, at, bits)?).map_err(|_| invalid("string too long"))?;
    let bytes = at
        .checked_add(length)
        .and_then(|end| block.get(*at..end))
        .ok_or_else(|| invalid("truncated field section"))?;
    *at += length;
    let bytes = match huffman {
        true => {
            let mut decoded = Vec::new();
            ours_h2::hpack::huffman::decode(bytes, &mut decoded)
                .map_err(|_| invalid("bad Huffman string"))?;
            decoded
        }
        false => bytes.to_vec(),
    };
    String::from_utf8(bytes).map_err(|_| invalid("field is not UTF-8"))
}

/// Decodes an encoded field section that refers to the static table only.
pub fn decode(block: &[u8]) -> io::Result<Fields> {
    let mut at = 0;
    if integer(block, &mut at, 8)? != 0 {
        return Err(invalid("the field section needs a dynamic table"));
    }
    integer(block, &mut at, 7)?;
    let mut fields = Fields::new();
    while let Some(&first) = block.get(at) {
        let (name, value) = if first & 0x80 != 0 {
            if first & 0x40 == 0 {
                return Err(invalid("the field section needs a dynamic table"));
            }
            let (name, value) = static_entry(integer(block, &mut at, 6)?)?;
            (name.to_string(), value.to_string())
        } else if first & 0x40 != 0 {
            if first & 0x10 == 0 {
                return Err(invalid("the field section needs a dynamic table"));
            }
            let name = static_entry(integer(block, &mut at, 4)?)?.0.to_string();
            (name, string(block, &mut at, 7)?)
        } else if first & 0x20 != 0 {
            let name = string(block, &mut at, 3)?;
            (name, string(block, &mut at, 7)?)
        } else {
            return Err(invalid("the field section needs a dynamic table"));
        };
        fields.push((name, value));
    }
    Ok(fields)
}

fn put_integer(out: &mut Vec<u8>, first: u8, bits: u8, value: usize) {
    let mask = (1usize << bits) - 1;
    if value < mask {
        out.push(first | value as u8);
        return;
    }
    out.push(first | mask as u8);
    let mut rest = value - mask;
    while rest >= 0x80 {
        out.push(rest as u8 | 0x80);
        rest >>= 7;
    }
    out.push(rest as u8);
}

/// Encodes `fields` as literals, names in lower case as HTTP/3 requires.
pub fn encode<V: AsRef<[u8]>>(fields: &[(&str, V)]) -> Vec<u8> {
    let mut block = vec![0, 0];
    for (name, value) in fields {
        let value = value.as_ref();
        put_integer(&mut block, 0x20, 3, name.len());
        block.extend(name.bytes().map(|byte| byte.to_ascii_lowercase()));
        put_integer(&mut block, 0, 7, value.len());
        block.extend_from_slice(value);
    }
    block
}

/// A frame of `kind` carrying `payload`.
pub fn frame(kind: u64, payload: &[u8]) -> Vec<u8> {
    let mut frame = Vec::with_capacity(payload.len() + 16);
    ours_wire::varint::quic::put(&mut frame, kind);
    ours_wire::varint::quic::put(&mut frame, payload.len() as u64);
    frame.extend_from_slice(payload);
    frame
}

/// Opens this side's control stream and sends its settings: none, so no dynamic table. The
/// stream must live as long as the connection, which closing it would end.
pub async fn open_control(connection: &Connection) -> io::Result<SendStream> {
    send_control(connection, &[]).await
}

/// The settings quic-go's HTTP/3 server sends: `SETTINGS_MAX_FIELD_SECTION_SIZE` of Go's
/// default 1 MiB and `SETTINGS_ENABLE_CONNECT_PROTOCOL`. Still no dynamic table.
pub const SERVER_SETTINGS: [u8; 7] = [0x06, 0x80, 0x10, 0x00, 0x00, 0x08, 0x01];

/// [`open_control`] for a server, which says what quic-go's server says.
pub async fn open_server_control(connection: &Connection) -> io::Result<SendStream> {
    send_control(connection, &SERVER_SETTINGS).await
}

/// The settings quic-go's HTTP/3 client sends: `SETTINGS_MAX_FIELD_SECTION_SIZE` of its default
/// 10 MiB. Still no dynamic table.
pub const CLIENT_SETTINGS: [u8; 5] = [0x06, 0x80, 0xa0, 0x00, 0x00];

/// [`open_control`] for a client that says what quic-go's client says.
pub async fn open_client_control(connection: &Connection) -> io::Result<SendStream> {
    send_control(connection, &CLIENT_SETTINGS).await
}

async fn send_control(connection: &Connection, settings: &[u8]) -> io::Result<SendStream> {
    let mut control = connection.open_uni().await.map_err(quic)?;
    let mut opening = Vec::new();
    ours_wire::varint::quic::put(&mut opening, STREAM_CONTROL);
    opening.extend_from_slice(&frame(FRAME_SETTINGS, settings));
    control.write_all(&opening).await.map_err(quic)?;
    Ok(control)
}

/// Takes the peer's unidirectional streams, its control stream and QPACK's, and reads them to
/// nowhere until the connection ends: nothing they carry changes what this module does.
pub async fn drain_uni(connection: Connection) {
    while let Ok(mut stream) = connection.accept_uni().await {
        tokio::spawn(async move {
            let mut sink = [0u8; 1024];
            while let Ok(Some(_)) = stream.read(&mut sink).await {}
        });
    }
}

/// Reads frames until a HEADERS frame, whose fields are returned; `kind` is the type of the
/// first frame when the caller already read it.
pub async fn read_headers(stream: &mut RecvStream, mut kind: Option<u64>) -> io::Result<Fields> {
    loop {
        let this = match kind.take() {
            Some(kind) => kind,
            None => varint::read(stream).await?,
        };
        let length = varint::read(stream).await?;
        if length > MAX_BLOCK {
            return Err(invalid("frame too large"));
        }
        let mut payload = vec![0; length as usize];
        stream.read_exact(&mut payload).await.map_err(quic)?;
        if this == FRAME_HEADERS {
            return decode(&payload);
        }
    }
}

/// [`drain_uni`] for a client that keeps the connection for further requests: `going` is called once
/// the server says with GOAWAY that it takes no more of them.
pub async fn watch_uni(connection: Connection, going: impl Fn() + Clone + Send + 'static) {
    while let Ok(mut stream) = connection.accept_uni().await {
        let going = going.clone();
        tokio::spawn(async move {
            if let Ok(STREAM_CONTROL) = varint::read(&mut stream).await {
                while let (Ok(kind), Ok(length)) = (
                    varint::read(&mut stream).await,
                    varint::read(&mut stream).await,
                ) {
                    if kind == FRAME_GOAWAY {
                        going();
                    }
                    let mut payload = (&mut stream).take(length);
                    if tokio::io::copy(&mut payload, &mut tokio::io::sink())
                        .await
                        .is_err()
                    {
                        return;
                    }
                }
            }
            let _ = tokio::io::copy(&mut stream, &mut tokio::io::sink()).await;
        });
    }
}

/// Sends a request of `fields` without a body and returns the fields of the response.
pub async fn request(connection: &Connection, fields: &[(&str, &str)]) -> io::Result<Fields> {
    let (mut send, mut receive) = connection.open_bi().await.map_err(quic)?;
    send.write_all(&frame(FRAME_HEADERS, &encode(fields)))
        .await
        .map_err(quic)?;
    send.finish().map_err(quic)?;
    read_headers(&mut receive, None).await
}

/// Answers a request with `fields` and `body` and ends the stream.
pub async fn respond(
    send: &mut SendStream,
    fields: &[(&str, &str)],
    body: &[u8],
) -> io::Result<()> {
    let mut response = frame(FRAME_HEADERS, &encode(fields));
    if !body.is_empty() {
        response.extend_from_slice(&frame(FRAME_DATA, body));
    }
    send.write_all(&response).await.map_err(quic)?;
    send.finish().map_err(quic)
}

/// Sends the head of a response; its body follows as [`send_data`] frames.
pub async fn respond_head<V: AsRef<[u8]>>(
    send: &mut SendStream,
    fields: &[(&str, V)],
) -> io::Result<()> {
    send.write_all(&frame(FRAME_HEADERS, &encode(fields)))
        .await
        .map_err(quic)
}

/// Sends a piece of a body.
pub async fn send_data(send: &mut SendStream, data: &[u8]) -> io::Result<()> {
    if data.is_empty() {
        return Ok(());
    }
    let mut head = Vec::with_capacity(16);
    ours_wire::varint::quic::put(&mut head, FRAME_DATA);
    ours_wire::varint::quic::put(&mut head, data.len() as u64);
    send.write_all(&head).await.map_err(quic)?;
    send.write_all(data).await.map_err(quic)
}

/// Reads the body of a request to the end of its stream, up to `limit` bytes. Frames other than
/// DATA, trailers among them, are passed over.
pub async fn read_body(stream: &mut RecvStream, limit: usize) -> io::Result<Vec<u8>> {
    let mut body = Vec::new();
    loop {
        let mut first = [0u8; 1];
        match stream.read(&mut first).await.map_err(quic)? {
            Some(0) => continue,
            Some(_) => {}
            None => return Ok(body),
        }
        let mut kind = vec![first[0]];
        for _ in 1..1usize << (first[0] >> 6) {
            let mut byte = [0u8; 1];
            stream.read_exact(&mut byte).await.map_err(quic)?;
            kind.push(byte[0]);
        }
        let (kind, _) =
            ours_wire::varint::quic::get(&kind).ok_or_else(|| invalid("truncated frame"))?;
        let length =
            usize::try_from(varint::read(stream).await?).map_err(|_| invalid("frame too large"))?;
        if kind == FRAME_DATA && body.len() + length > limit {
            return Err(invalid("request body too large"));
        }
        if kind != FRAME_DATA && length as u64 > MAX_BLOCK {
            return Err(invalid("frame too large"));
        }
        // Taken as it arrives: a length alone, with nothing after it, holds no memory.
        let mut left = length;
        while left > 0 {
            let chunk = stream
                .read_chunk(left, true)
                .await
                .map_err(quic)?
                .ok_or_else(|| invalid("truncated frame"))?;
            left -= chunk.bytes.len();
            if kind == FRAME_DATA {
                body.extend_from_slice(&chunk.bytes);
            }
        }
    }
}

/// The value of `name` among `fields`.
pub fn field<'a>(fields: &'a Fields, name: &str) -> Option<&'a str> {
    fields
        .iter()
        .find(|(field, _)| field.eq_ignore_ascii_case(name))
        .map(|(_, value)| value.as_str())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn literals_survive_a_round_trip() {
        let long = "x".repeat(300);
        let block = encode(&[
            (":method", "POST"),
            ("Hysteria-Auth", "secret"),
            ("hysteria-padding", &long),
        ]);
        let fields = decode(&block).unwrap();
        assert_eq!(field(&fields, ":method"), Some("POST"));
        assert_eq!(field(&fields, "hysteria-auth"), Some("secret"));
        assert_eq!(field(&fields, "Hysteria-Padding"), Some(long.as_str()));
    }

    /// The request of RFC 9204 §B.1, and a response whose status is a literal under a static
    /// name with a Huffman value, as quic-go's encoder writes one.
    #[test]
    fn static_references_and_huffman_values_are_read() {
        let block = [
            0x00, 0x00, 0x51, 0x0b, 0x2f, 0x69, 0x6e, 0x64, 0x65, 0x78, 0x2e, 0x68, 0x74, 0x6d,
            0x6c,
        ];
        assert_eq!(
            decode(&block).unwrap(),
            [(":path".to_string(), "/index.html".to_string())]
        );
        let block = [0x00, 0x00, 0xd4, 0xd7, 0x50 | 0x0f, 0x09, 0x82, 0x10, 0x03];
        let fields = decode(&block).unwrap();
        assert_eq!(field(&fields, ":method"), Some("POST"));
        assert_eq!(field(&fields, ":scheme"), Some("https"));
        assert_eq!(field(&fields, ":status"), Some("201"));
        assert!(
            decode(&[0x01, 0x00, 0x80]).is_err(),
            "a dynamic table is refused"
        );
        let block = [0x00, 0x00, 0xdf, 0x5f, 0x50, 0x03, b'a', b'b', b'c'];
        let fields = decode(&block).unwrap();
        assert_eq!(
            fields,
            [
                (
                    "accept-encoding".to_string(),
                    "gzip, deflate, br".to_string()
                ),
                ("user-agent".to_string(), "abc".to_string())
            ]
        );
        assert!(
            decode(&[0x00, 0x00, 0xff, 0x24]).is_err(),
            "index 99 is past the table"
        );
    }

    /// A request as quic-go's encoder writes it: static names with literal values, for headers
    /// past the pseudo-headers as well.
    #[test]
    fn static_names_of_ordinary_headers_are_read() {
        // Referer (13) and content-type (44, a full match for application/dns-message).
        let block = [0x00, 0x00, 0x5d, 0x03, b'a', b'/', b'b', 0xc0 | 44];
        let fields = decode(&block).unwrap();
        assert_eq!(field(&fields, "referer"), Some("a/b"));
        assert_eq!(
            field(&fields, "content-type"),
            Some("application/dns-message")
        );
    }
}
