//! The HTTP/1.1 handshake: the client's upgrade request, the server's `101`, and the checks each
//! side makes of the other.
//!
//! The wire form follows `github.com/sagernet/ws` as sing-box 1.14.4 calls it: the client writes
//! `GET` with `Upgrade`, `Connection`, `Sec-WebSocket-Version: 13` and a 16-byte random nonce,
//! and the server answers `101` with `Sec-WebSocket-Accept`. No extension is ever offered, so
//! permessage-deflate is never negotiated.

use std::io;

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use sha1::{Digest, Sha1};

const GUID: &str = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";

/// `http.DefaultMaxHeaderBytes`, which sing-box's ws server sets.
pub const MAX_HEADERS: usize = 1 << 20;

/// The `Sec-WebSocket-Accept` value for a client's `Sec-WebSocket-Key`.
pub fn accept_key(key: &str) -> String {
    let mut hasher = Sha1::new();
    hasher.update(key.as_bytes());
    hasher.update(GUID.as_bytes());
    STANDARD.encode(hasher.finalize())
}

/// A fresh 16-byte nonce, base64-encoded as RFC 6455 section 4.1 requires.
pub fn generate_key() -> String {
    let mut nonce = [0u8; 16];
    rand_core::Rng::fill_bytes(&mut rand_core::UnwrapErr(getrandom::SysRng), &mut nonce);
    STANDARD.encode(nonce)
}

/// One parsed header line, its name kept as sent.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HeaderLine {
    pub name: String,
    pub value: String,
}

impl HeaderLine {
    fn is(&self, name: &str) -> bool {
        self.name.eq_ignore_ascii_case(name)
    }
}

/// A parsed request or response head.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Head {
    pub method: String,
    pub target: String,
    pub status: u16,
    pub headers: Vec<HeaderLine>,
}

impl Head {
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|line| line.is(name))
            .map(|line| line.value.as_str())
    }
}

impl From<&ours_proto::http1::Head> for Head {
    fn from(request: &ours_proto::http1::Head) -> Head {
        let mut first = request.first.split(' ');
        Head {
            method: first.next().unwrap_or("").to_owned(),
            target: first.next().unwrap_or("").to_owned(),
            status: 0,
            headers: request
                .headers
                .iter()
                .map(|(name, value)| HeaderLine {
                    name: name.as_str().to_owned(),
                    value: value.to_str().unwrap_or("").to_owned(),
                })
                .collect(),
        }
    }
}

fn bad(message: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message.into())
}

/// Splits a head into its first line and headers, the head ending at a blank line.
fn parse_head(bytes: &[u8]) -> io::Result<Head> {
    let text = std::str::from_utf8(bytes).map_err(|_| bad("handshake head is not utf-8"))?;
    let mut lines = text.split("\r\n");
    let first = lines.next().ok_or_else(|| bad("empty handshake head"))?;
    let mut head = Head::default();
    let version = if first.starts_with("HTTP/") {
        let mut parts = first.split(' ');
        parts.next();
        head.status = parts
            .next()
            .and_then(|code| code.parse().ok())
            .ok_or_else(|| bad("bad status line"))?;
        first
    } else {
        let mut parts = first.split(' ');
        head.method = parts
            .next()
            .ok_or_else(|| bad("bad request line"))?
            .to_string();
        head.target = parts
            .next()
            .ok_or_else(|| bad("bad request line"))?
            .to_string();
        parts.next().ok_or_else(|| bad("bad request line"))?
    };
    // RFC 6455 section 4.1: at least HTTP/1.1, so 1.0 is refused and a later major version is
    // not.
    if version == "HTTP/1.0" || !version.starts_with("HTTP/1.") {
        return Err(bad("websocket requires HTTP/1.1"));
    }
    for line in lines {
        if line.is_empty() {
            continue;
        }
        let (name, value) = line
            .split_once(':')
            .ok_or_else(|| bad("header line without a colon"))?;
        if name.is_empty() || name.bytes().any(|byte| byte <= b' ' || byte == b':') {
            return Err(bad("bad header name"));
        }
        head.headers.push(HeaderLine {
            name: name.to_string(),
            value: value.trim().to_string(),
        });
    }
    Ok(head)
}

/// A head as read from a stream: the parsed fields and the bytes that followed it, which belong
/// to the frames.
pub struct ReadHead {
    pub head: Head,
    pub leftover: Vec<u8>,
}

/// Reads a handshake head from `read`, which yields whatever the stream has.
///
/// `read` is called until the blank line, so a peer cannot make this allocate past [`MAX_HEADERS`].
pub async fn read_head<R>(read: &mut R) -> io::Result<ReadHead>
where
    R: tokio::io::AsyncRead + Unpin,
{
    use tokio::io::AsyncReadExt;

    let mut bytes = Vec::with_capacity(1024);
    let mut chunk = [0u8; 2048];
    // Where the search for the blank line resumes: what was searched holds none.
    let mut searched = 0;
    loop {
        if let Some(end) = find_head_end(&bytes[searched..]).map(|end| searched + end) {
            let head = parse_head(&bytes[..end])?;
            return Ok(ReadHead {
                head,
                leftover: bytes[end..].to_vec(),
            });
        }
        if bytes.len() > MAX_HEADERS {
            return Err(bad("handshake head over 1 MiB"));
        }
        let read = read.read(&mut chunk).await?;
        if read == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "connection closed in the handshake",
            ));
        }
        searched = bytes.len().saturating_sub(3);
        bytes.extend_from_slice(&chunk[..read]);
    }
}

/// Index just past the blank line that ends a head.
fn find_head_end(bytes: &[u8]) -> Option<usize> {
    bytes
        .windows(4)
        .position(|window| window == b"\r\n\r\n")
        .map(|index| index + 4)
}

/// The request a client sends for `path`, with `headers` after the required ones.
///
/// `host` is the `Host` header; `path` is written as the request target, already escaped.
pub fn client_request(
    host: &str,
    target: &str,
    key: &str,
    headers: &[(String, String)],
) -> io::Result<Vec<u8>> {
    let mut text = format!("GET {target} HTTP/1.1\r\n");
    text.push_str(&format!("Host: {}\r\n", header_value(host, "Host")?));
    text.push_str("Upgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Version: 13\r\n");
    text.push_str(&format!("Sec-WebSocket-Key: {key}\r\n"));
    for (name, value) in headers {
        text.push_str(&header_line(name, value)?);
    }
    text.push_str("\r\n");
    Ok(text.into_bytes())
}

fn header_line(name: &str, value: &str) -> io::Result<String> {
    if name.is_empty() || name.bytes().any(|byte| !is_token_byte(byte)) {
        return Err(bad(format!("bad header name: {name:?}")));
    }
    Ok(format!("{name}: {}\r\n", header_value(value, name)?))
}

fn header_value<'a>(value: &'a str, name: &str) -> io::Result<&'a str> {
    if value
        .bytes()
        .any(|byte| byte == b'\r' || byte == b'\n' || byte == 0)
    {
        return Err(bad(format!("header {name} carries a line break")));
    }
    Ok(value)
}

fn is_token_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&byte)
}

/// The `101` response for a request that carried `key`.
pub fn server_response(key: &str) -> Vec<u8> {
    format!(
        "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\
         Sec-WebSocket-Accept: {}\r\n\r\n",
        accept_key(key)
    )
    .into_bytes()
}

/// Checks the server's answer to our request: status, upgrade headers and the accept key.
pub fn check_response(head: &Head, key: &str, protocols: &[String]) -> io::Result<()> {
    if head.status != 101 {
        return Err(bad(format!(
            "websocket upgrade refused with status {}",
            head.status
        )));
    }
    if !head
        .header("Upgrade")
        .is_some_and(|value| value.eq_ignore_ascii_case("websocket"))
    {
        return Err(bad("the server did not answer Upgrade: websocket"));
    }
    if !head
        .header("Connection")
        .is_some_and(|value| value.eq_ignore_ascii_case("upgrade"))
    {
        return Err(bad("the server did not answer Connection: Upgrade"));
    }
    match head.header("Sec-WebSocket-Accept") {
        Some(accept) if accept == accept_key(key) => {}
        _ => {
            return Err(bad(
                "the server's Sec-WebSocket-Accept does not match the key",
            ));
        }
    }
    if head.header("Sec-WebSocket-Extensions").is_some() {
        return Err(bad(
            "the server negotiated an extension that was not offered",
        ));
    }
    if let Some(protocol) = head.header("Sec-WebSocket-Protocol")
        && !protocols.iter().any(|offered| offered == protocol)
    {
        return Err(bad(
            "the server selected a subprotocol that was not offered",
        ));
    }
    Ok(())
}

/// What gobwas/ws, sing-box's WebSocket library, answers a request it will not upgrade with,
/// after the transport's own path check, and why; `None` for a request it upgrades. The checks
/// are its own, in its order: the method, the version, the host, the upgrade headers, the key's
/// length and the version header.
pub fn refusal(head: &Head, http10: bool) -> Option<(Vec<u8>, String)> {
    let (status, what, extra) = if head.method != "GET" {
        (405, "bad HTTP request method", "")
    } else if http10 {
        (505, "bad HTTP protocol version", "")
    } else if head.header("Host").is_none_or(str::is_empty) {
        (400, r#"bad "Host" header"#, "")
    } else if !head
        .header("Upgrade")
        .is_some_and(|value| value.eq_ignore_ascii_case("websocket"))
    {
        (400, r#"bad "Upgrade" header"#, "")
    } else if !head.header("Connection").is_some_and(|value| {
        value
            .split(',')
            .any(|item| item.trim().eq_ignore_ascii_case("upgrade"))
    }) {
        (400, r#"bad "Connection" header"#, "")
    } else if head
        .header("Sec-WebSocket-Key")
        .is_none_or(|key| key.len() != 24)
    {
        (400, r#"bad "Sec-WebSocket-Key" header"#, "")
    } else {
        match head.header("Sec-WebSocket-Version") {
            Some("13") => return None,
            Some(version) if !version.is_empty() => (
                426,
                r#"bad "Sec-WebSocket-Version" header"#,
                "Sec-WebSocket-Version: 13\r\n",
            ),
            _ => (400, r#"bad "Sec-WebSocket-Version" header"#, ""),
        }
    };
    let body = format!("handshake error: {what}");
    let answer = format!(
        "HTTP/1.1 {status} {}\r\nContent-Type: text/plain; charset=utf-8\r\n{extra}Content-Length: {}\r\n\r\n{body}",
        ours_proto::http1::reason(status),
        body.len()
    );
    Some((answer.into_bytes(), body))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn generic_decode(text: &str) -> Option<Vec<u8>> {
        STANDARD.decode(text).ok()
    }

    #[test]
    fn accept_key_matches_rfc6455() {
        // RFC 6455 section 1.3's example.
        assert_eq!(
            accept_key("dGhlIHNhbXBsZSBub25jZQ=="),
            "s3pPLMBiTxaQ9kYGzzhZRbK+xOo="
        );
    }

    #[test]
    fn generated_keys_are_24_base64_characters() {
        let first = generate_key();
        let second = generate_key();
        assert_eq!(first.len(), 24);
        assert_ne!(first, second);
        assert!(generic_decode(&first).is_some_and(|bytes| bytes.len() == 16));
    }

    #[test]
    fn client_request_has_the_required_headers() {
        let request = client_request(
            "example.com:443",
            "/ws",
            "abc",
            &[("X-Test".into(), "1".into())],
        )
        .unwrap();
        let text = String::from_utf8(request).unwrap();
        assert!(text.starts_with("GET /ws HTTP/1.1\r\nHost: example.com:443\r\n"));
        assert!(text.contains("Upgrade: websocket\r\n"));
        assert!(text.contains("Connection: Upgrade\r\n"));
        assert!(text.contains("Sec-WebSocket-Version: 13\r\n"));
        assert!(text.contains("Sec-WebSocket-Key: abc\r\n"));
        assert!(text.contains("X-Test: 1\r\n"));
        assert!(text.ends_with("\r\n\r\n"));
    }

    #[test]
    fn header_injection_is_refused() {
        assert!(
            client_request(
                "example.com",
                "/ws",
                "abc",
                &[("X".into(), "1\r\nEvil: 1".into())]
            )
            .is_err()
        );
        assert!(
            client_request(
                "example.com",
                "/ws",
                "abc",
                &[("Bad Name".into(), "1".into())]
            )
            .is_err()
        );
        assert!(client_request("exam\r\nple.com", "/ws", "abc", &[]).is_err());
    }

    #[test]
    fn response_check_accepts_a_correct_101() {
        let key = "dGhlIHNhbXBsZSBub25jZQ==";
        let answer = server_response(key);
        let head_end = find_head_end(&answer).unwrap();
        let head = parse_head(&answer[..head_end]).unwrap();
        assert_eq!(head.status, 101);
        check_response(&head, key, &[]).unwrap();

        let wrong = String::from_utf8(answer).unwrap().replace(
            "s3pPLMBiTxaQ9kYGzzhZRbK+xOo=",
            "AAAAAAAAAAAAAAAAAAAAAAAAAAA=",
        );
        let head = parse_head(wrong.as_bytes()).unwrap();
        assert!(check_response(&head, key, &[]).is_err());
    }

    #[test]
    fn response_check_refuses_a_lower_status_and_extensions() {
        let key = generate_key();
        let head = parse_head(
            format!("HTTP/1.1 200 OK\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {}\r\n\r\n", accept_key(&key))
                .as_bytes(),
        )
        .unwrap();
        assert!(check_response(&head, &key, &[]).is_err());

        let head = parse_head(
            format!(
                "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\
                 Sec-WebSocket-Accept: {}\r\nSec-WebSocket-Extensions: permessage-deflate\r\n\r\n",
                accept_key(&key)
            )
            .as_bytes(),
        )
        .unwrap();
        assert!(check_response(&head, &key, &[]).is_err());

        let head = parse_head(
            format!(
                "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\
                 Sec-WebSocket-Accept: {}\r\nSec-WebSocket-Protocol: other\r\n\r\n",
                accept_key(&key)
            )
            .as_bytes(),
        )
        .unwrap();
        assert!(check_response(&head, &key, &["chat".to_string()]).is_err());
        check_response(&head, &key, &["other".to_string()]).unwrap();
    }

    #[test]
    fn requests_are_refused_as_gobwas_refuses_them() {
        let request = "GET /ws HTTP/1.1\r\nHost: example.com\r\nUpgrade: websocket\r\nConnection: keep-alive, Upgrade\r\n\
             Sec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n";
        let refused = |request: &str, http10| {
            refusal(&parse_head(request.as_bytes()).unwrap(), http10)
                .map(|(answer, _)| String::from_utf8(answer).unwrap())
        };
        assert_eq!(refused(request, false), None);
        let cases = [
            (
                request.replace("GET ", "POST "),
                "405 Method Not Allowed",
                "",
                "bad HTTP request method",
            ),
            (
                request.to_owned(),
                "505 HTTP Version Not Supported",
                "",
                "bad HTTP protocol version",
            ),
            (
                request.replace("Host: example.com\r\n", ""),
                "400 Bad Request",
                "",
                r#"bad "Host" header"#,
            ),
            (
                request.replace("Upgrade: websocket\r\n", ""),
                "400 Bad Request",
                "",
                r#"bad "Upgrade" header"#,
            ),
            (
                request.replace("keep-alive, Upgrade", "keep-alive"),
                "400 Bad Request",
                "",
                r#"bad "Connection" header"#,
            ),
            (
                request.replace("dGhlIHNhbXBsZSBub25jZQ==", "abc"),
                "400 Bad Request",
                "",
                r#"bad "Sec-WebSocket-Key" header"#,
            ),
            (
                request.replace("Version: 13", "Version: 8"),
                "426 Upgrade Required",
                "Sec-WebSocket-Version: 13\r\n",
                r#"bad "Sec-WebSocket-Version" header"#,
            ),
            (
                request.replace("Sec-WebSocket-Version: 13\r\n", ""),
                "400 Bad Request",
                "",
                r#"bad "Sec-WebSocket-Version" header"#,
            ),
        ];
        for (n, (request, status, extra, what)) in cases.iter().enumerate() {
            let body = format!("handshake error: {what}");
            let want = format!(
                "HTTP/1.1 {status}\r\nContent-Type: text/plain; charset=utf-8\r\n{extra}Content-Length: {}\r\n\r\n{body}",
                body.len()
            );
            assert_eq!(
                refused(request, n == 1).as_deref(),
                Some(want.as_str()),
                "case {n}"
            );
        }
    }

    #[tokio::test]
    async fn a_blank_line_split_across_reads_ends_the_head() {
        let bytes = b"HTTP/1.1 101 OK\r\nA: b\r\n\r\nframe";
        for split in 1..bytes.len() {
            let (first, second) = bytes.split_at(split);
            let mut read = tokio_test_reader(first, second);
            let head = read_head(&mut read).await.unwrap();
            assert_eq!(head.head.header("a"), Some("b"), "split at {split}");
            // What came in the read that ended the head, and no more.
            let end = bytes.len() - b"frame".len();
            let expected = if split < end {
                &bytes[end..]
            } else {
                &bytes[end..split]
            };
            assert_eq!(head.leftover, expected, "split at {split}");
        }
    }

    /// A reader that gives `first`, then `second`, each in its own read.
    fn tokio_test_reader(first: &[u8], second: &[u8]) -> impl tokio::io::AsyncRead + Unpin {
        use tokio::io::AsyncReadExt;
        std::io::Cursor::new(first.to_vec()).chain(std::io::Cursor::new(second.to_vec()))
    }

    #[test]
    fn heads_split_at_the_blank_line_and_keep_what_follows() {
        let bytes = b"HTTP/1.1 101 OK\r\nA: b\r\n\r\nframe bytes";
        let end = find_head_end(bytes).unwrap();
        let head = parse_head(&bytes[..end]).unwrap();
        assert_eq!(head.status, 101);
        assert_eq!(head.header("a"), Some("b"));
        assert_eq!(&bytes[end..], b"frame bytes");
        assert!(find_head_end(b"HTTP/1.1 101 OK\r\nA: b\r\n").is_none());
    }
}
