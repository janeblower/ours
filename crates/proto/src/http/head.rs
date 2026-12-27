//! Reading an HTTP/1.x request head from a client, as `net/http.readRequest` reads one.

use std::fmt;

/// The most a request head may take, as `maxHeaderBytes` in sing-box's `transport/http`.
pub const MAX_HEADER_BYTES: usize = 1 << 20;

/// The longest request line or header line accepted, as Go's `DefaultMaxHeaderBytes` per line
/// bound (`MaxHeaderBytes` for the whole head plus slack for the line itself).
const MAX_LINE: usize = MAX_HEADER_BYTES;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum HeadError {
    /// The peer closed before a complete head arrived.
    Closed,
    /// The head or one of its lines was longer than allowed.
    TooLarge,
    /// The head is not HTTP/1.x.
    BadVersion(String),
    /// The request line is not `METHOD TARGET VERSION`.
    BadRequestLine(String),
    /// A header line is not `Name: value`.
    BadHeader(String),
    /// The head arrived, but something in it cannot be a request: a target with no host, a
    /// method with a control character, a `Content-Length` that is not a number.
    Invalid(String),
}

impl fmt::Display for HeadError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            HeadError::Closed => f.write_str("connection closed before the request head"),
            HeadError::TooLarge => f.write_str("request header too large"),
            HeadError::BadVersion(version) => {
                write!(f, "unsupported protocol version {}", version.escape_debug())
            }
            HeadError::BadRequestLine(line) => write!(f, "malformed HTTP request {line:?}"),
            HeadError::BadHeader(line) => {
                write!(f, "malformed MIME header line: {}", line.escape_debug())
            }
            HeadError::Invalid(message) => f.write_str(message),
        }
    }
}

impl std::error::Error for HeadError {}

/// The outcome of [`ReadRequest`].
pub enum Read<T> {
    /// A complete head; `rest` is what followed it, already read off the stream.
    Done { request: T, rest: Vec<u8> },
    /// The head is only partly here: feed more bytes.
    More,
    /// The error is fatal whatever follows.
    Failed(HeadError),
}

impl<T> Read<T> {
    pub(crate) fn fail(error: HeadError) -> Read<T> {
        Read::Failed(error)
    }
}

/// A request head as the inbound needs it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Request {
    pub method: String,
    /// The request target as written: an absolute URI for a forward request, an authority for
    /// `CONNECT`, or a path for a request to the proxy itself.
    pub target: String,
    pub major: u8,
    pub minor: u8,
    /// Header fields in arrival order, names as sent; a value is bytes, in any encoding.
    pub headers: Vec<(String, Vec<u8>)>,
    /// `Host`, which for `CONNECT` names where the tunnel goes.
    pub host: String,
}

impl Request {
    /// The first value of a header, named in any case.
    pub fn header(&self, name: &str) -> Option<&[u8]> {
        self.headers
            .iter()
            .find(|(key, _)| key.eq_ignore_ascii_case(name))
            .map(|(_, value)| value.as_slice())
    }

    /// Every value of a header, in order.
    pub fn header_all<'a>(&'a self, name: &'a str) -> impl Iterator<Item = &'a [u8]> + 'a {
        self.headers
            .iter()
            .filter(move |(key, _)| key.eq_ignore_ascii_case(name))
            .map(|(_, value)| value.as_slice())
    }

    /// Whether any value of `name` names `token` in its comma-separated list, as
    /// `httpguts.HeaderValuesContainsToken` does.
    pub fn has_token(&self, name: &str, token: &str) -> bool {
        self.header_all(name).any(|value| {
            value.split(|&byte| byte == b',').any(|candidate| {
                candidate
                    .trim_ascii()
                    .eq_ignore_ascii_case(token.as_bytes())
            })
        })
    }

    /// `Connection: close`, or `Proxy-Connection: close`, for HTTP/1.1; Go's `Request.Close`.
    pub fn close(&self) -> bool {
        self.has_token("connection", "close") || self.has_token("proxy-connection", "close")
    }

    /// Whether the connection stays open after this request: the client asked for it, and the
    /// body has no other framing that a front end could have gone by (RFC 9112, section 6.1).
    pub fn keep_alive(&self) -> bool {
        let http10 = self.major == 1 && self.minor == 0;
        if self.header("transfer-encoding").is_some()
            && (http10 || self.header("content-length").is_some())
        {
            return false;
        }
        if http10 {
            return self.has_token("connection", "keep-alive")
                || self.has_token("proxy-connection", "keep-alive");
        }
        !self.close()
    }

    /// A `Connection: upgrade` with an `Upgrade` header, as `requestIsUpgrade` in sing-box.
    pub fn is_upgrade(&self) -> bool {
        self.header("upgrade")
            .is_some_and(|value| !value.is_empty())
            && self.has_token("connection", "upgrade")
    }
}

/// Reads one request head off `buffer`. A leading empty line is skipped, as Go skips it in
/// `readRequest`.
pub fn parse(buffer: &[u8], from: usize) -> Read<Request> {
    let mut start = from;
    loop {
        if buffer.len() - start >= 2 && &buffer[start..start + 2] == b"\r\n" {
            start += 2;
            continue;
        }
        break;
    }
    if buffer.len() - start >= MAX_HEADER_BYTES {
        return Read::fail(HeadError::TooLarge);
    }
    let Some((first_line, next)) = line(buffer, start) else {
        return line_too_long(buffer, start);
    };
    let Some((method, target, version)) = parse_request_line(first_line) else {
        // A line that does name an HTTP version the proxy does not speak is answered as that,
        // as Go answers `HTTP/2.0` with 505 rather than 400.
        let unsupported = std::str::from_utf8(first_line)
            .ok()
            .and_then(|line| line.rsplit(' ').next())
            .is_some_and(|version| {
                version.starts_with("HTTP/")
                    && version.len() > 5
                    && parse_version(version).is_none()
            });
        return Read::fail(match unsupported {
            true => HeadError::BadVersion(String::from_utf8_lossy(first_line).into_owned()),
            false => HeadError::BadRequestLine(String::from_utf8_lossy(first_line).into_owned()),
        });
    };
    let (major, minor) = match parse_version(version) {
        Some(version) => version,
        None => return Read::fail(HeadError::BadVersion(version.to_string())),
    };
    let mut headers: Vec<(String, Vec<u8>)> = Vec::new();
    let mut host = String::new();
    let mut end = next;
    loop {
        if buffer.len() - start >= MAX_HEADER_BYTES {
            return Read::fail(HeadError::TooLarge);
        }
        let Some((field_line, next)) = line(buffer, end) else {
            return line_too_long(buffer, end);
        };
        end = next;
        let line = field_line;
        if line.is_empty() {
            break;
        }
        // A folded line: `net/http` does not accept continuations, and neither does this.
        if line[0] == b' ' || line[0] == b'\t' {
            return Read::fail(HeadError::BadHeader(
                String::from_utf8_lossy(line).into_owned(),
            ));
        }
        let Some((name, value)) = line.split_once(|&byte| byte == b':') else {
            return Read::fail(HeadError::BadHeader(
                String::from_utf8_lossy(line).into_owned(),
            ));
        };
        if name.is_empty() || name.iter().any(|&byte| !is_token_byte(byte)) {
            return Read::fail(HeadError::BadHeader(
                String::from_utf8_lossy(line).into_owned(),
            ));
        }
        let value = trim(value);
        if value
            .iter()
            .any(|&byte| byte.is_ascii_control() && byte != b'\t')
        {
            return Read::fail(HeadError::BadHeader(
                String::from_utf8_lossy(line).into_owned(),
            ));
        }
        let name = match std::str::from_utf8(name) {
            Ok(name) => name.to_string(),
            Err(_) => {
                return Read::fail(HeadError::BadHeader(
                    String::from_utf8_lossy(line).into_owned(),
                ));
            }
        };
        if name.eq_ignore_ascii_case("host") {
            if host.is_empty() {
                host = String::from_utf8_lossy(value).into_owned();
            }
            // A second `Host` is a request smuggling vector; Go's server refuses it, and the
            // inbound does too because routing would otherwise follow whichever came first.
            let count = headers
                .iter()
                .filter(|(key, _)| key.eq_ignore_ascii_case("host"))
                .count();
            if count >= 1 {
                return Read::fail(HeadError::Invalid("duplicate Host header".to_string()));
            }
        }
        headers.push((name, value.to_vec()));
    }
    let request = Request {
        method,
        target,
        major,
        minor,
        headers,
        host,
    };
    Read::Done {
        request,
        rest: buffer[end..].to_vec(),
    }
}

/// One line and the index past its line ending; `None` while the line ending is not here yet.
fn line(buffer: &[u8], from: usize) -> Option<(&[u8], usize)> {
    let window = &buffer[from..];
    let newline = window.iter().position(|&byte| byte == b'\n')?;
    let mut content = &window[..newline];
    if content.last() == Some(&b'\r') {
        content = &content[..content.len() - 1];
    }
    // A bare `\n` is a line ending too, as Go's reader accepts it (`textproto` strips one CR).
    Some((content, from + newline + 1))
}

/// `line` found no ending: an unended line already longer than any may be is an error, a shorter
/// one needs more bytes.
fn line_too_long<T>(buffer: &[u8], from: usize) -> Read<T> {
    if buffer.len() - from > MAX_LINE {
        Read::fail(HeadError::TooLarge)
    } else {
        Read::More
    }
}

fn parse_request_line(line: &[u8]) -> Option<(String, String, &str)> {
    let mut parts = line.split(|&byte| byte == b' ');
    let method = parts.next()?;
    let target = parts.next()?;
    let version = std::str::from_utf8(parts.next()?).ok()?;
    if parts.next().is_some() || method.is_empty() || target.is_empty() {
        return None;
    }
    if !method.iter().all(|&byte| is_token_byte(byte))
        || target.iter().any(|&byte| byte < 0x21 || byte == 0x7f)
    {
        return None;
    }
    let method = String::from_utf8_lossy(method).into_owned();
    let target = match std::str::from_utf8(target) {
        Ok(target) => target.to_string(),
        // Go's `URL.RequestURI` percent-encodes such a path too.
        Err(_) => target
            .iter()
            .map(|&byte| match byte.is_ascii() {
                true => char::from(byte).to_string(),
                false => format!("%{byte:02X}"),
            })
            .collect(),
    };
    Some((method, target, version))
}

fn parse_version(text: &str) -> Option<(u8, u8)> {
    let rest = text.strip_prefix("HTTP/")?;
    let (major, minor) = rest.split_once('.')?;
    if major.len() != 1 || minor.len() != 1 {
        return None;
    }
    let major = major.parse().ok()?;
    let minor = minor.parse().ok()?;
    // Only HTTP/1.x: HTTP/0.9 has no head, and HTTP/2 is a binary protocol.
    (major == 1).then_some((major, minor))
}

/// RFC 9110 `tchar`.
fn is_token_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&byte)
}

/// Strips the spaces and tabs around a header value.
fn trim(mut value: &[u8]) -> &[u8] {
    while let [b' ' | b'\t', rest @ ..] | [rest @ .., b' ' | b'\t'] = value {
        value = rest;
    }
    value
}

#[cfg(test)]
mod tests {
    use super::*;

    fn done(buffer: &[u8]) -> (Request, usize) {
        match parse(buffer, 0) {
            Read::Done { request, rest } => (request, rest.len()),
            Read::More => panic!("incomplete: {buffer:?}"),
            Read::Failed(error) => panic!("failed: {error}"),
        }
    }

    #[test]
    fn reads_a_connect_head() {
        let (request, rest) = done(b"CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\nProxy-Connection: Keep-Alive\r\n\r\n");
        assert_eq!(request.method, "CONNECT");
        assert_eq!(request.target, "example.com:443");
        assert_eq!((request.major, request.minor), (1, 1));
        assert_eq!(request.host, "example.com:443");
        assert_eq!(request.header("proxy-connection"), Some(&b"Keep-Alive"[..]));
        assert_eq!(rest, 0);
    }

    #[test]
    fn reads_an_absolute_uri() {
        let (request, _) =
            done(b"GET http://example.com/path?q=1 HTTP/1.1\r\nHost: example.com\r\n\r\n");
        assert_eq!(request.method, "GET");
        assert_eq!(request.target, "http://example.com/path?q=1");
    }

    #[test]
    fn keeps_the_bytes_after_the_head() {
        let (request, rest) = done(b"CONNECT a:1 HTTP/1.1\r\n\r\n\x16\x03\x01\x00");
        assert_eq!(request.target, "a:1");
        assert_eq!(rest, 4);
        match parse(b"CONNECT a:1 HTTP/1.1\r\n\r\n\x16\x03\x01\x00", 0) {
            Read::Done { rest, .. } => assert_eq!(rest, b"\x16\x03\x01\x00"),
            _ => unreachable!(),
        }
    }

    #[test]
    fn an_incomplete_head_asks_for_more() {
        for partial in [
            &b""[..],
            b"CONN",
            b"CONNECT a:1 HTTP/1.1\r\n",
            b"CONNECT a:1 HTTP/1.1\r\nHost: a:1\r\n",
            b"CONNECT a:1 HTTP/1.1\r\nHost: a:1\r\n\r",
        ] {
            assert!(matches!(parse(partial, 0), Read::More), "{partial:?}");
        }
    }

    #[test]
    fn skips_leading_empty_lines() {
        let (request, _) = done(b"\r\n\r\nGET / HTTP/1.1\r\nHost: a\r\n\r\n");
        assert_eq!(request.target, "/");
    }

    #[test]
    fn refuses_what_is_not_http_1() {
        assert!(matches!(
            parse(b"GET / HTTP/2.0\r\n\r\n", 0),
            Read::Failed(HeadError::BadVersion(_))
        ));
        assert!(matches!(
            parse(b"GET / HTTP/0.9\r\n\r\n", 0),
            Read::Failed(HeadError::BadVersion(_))
        ));
        assert!(matches!(
            parse(b"GET /\r\n\r\n", 0),
            Read::Failed(HeadError::BadRequestLine(_))
        ));
        for line in [
            "GET / HTTP/1.1 extra",
            "GET  HTTP/1.1",
            " / HTTP/1.1",
            "GET /\x01 HTTP/1.1",
            "GET /\t HTTP/1.1",
            "GET /\x7f HTTP/1.1",
        ] {
            assert!(
                matches!(
                    parse(format!("{line}\r\n\r\n").as_bytes(), 0),
                    Read::Failed(HeadError::BadRequestLine(_))
                ),
                "{line:?}"
            );
        }
        for version in ["HTTP/1.10", "HTTP/11.1", "HTTP/1", "http/1.1"] {
            let head = format!("GET / {version}\r\n\r\n");
            assert!(
                matches!(
                    parse(head.as_bytes(), 0),
                    Read::Failed(HeadError::BadVersion(_))
                ),
                "{version}"
            );
        }
    }

    #[test]
    fn refuses_malformed_headers() {
        assert!(matches!(
            parse(b"GET / HTTP/1.1\r\nno colon\r\n\r\n", 0),
            Read::Failed(HeadError::BadHeader(_))
        ));
        assert!(matches!(
            parse(b"GET / HTTP/1.1\r\nBad Name: x\r\n\r\n", 0),
            Read::Failed(HeadError::BadHeader(_))
        ));
        assert!(matches!(
            parse(b"GET / HTTP/1.1\r\n: x\r\n\r\n", 0),
            Read::Failed(HeadError::BadHeader(_))
        ));
        for value in ["\x0bchunked", "chunked\x0c", "a\rb", "a\0"] {
            let head = format!("GET / HTTP/1.1\r\nTransfer-Encoding: {value}\r\n\r\n");
            assert!(
                matches!(
                    parse(head.as_bytes(), 0),
                    Read::Failed(HeadError::BadHeader(_))
                ),
                "{head:?}"
            );
        }
        // A continuation line, which HTTP/1.1 no longer allows and which smuggling relies on.
        assert!(matches!(
            parse(b"GET / HTTP/1.1\r\nA: b\r\n c\r\n\r\n", 0),
            Read::Failed(HeadError::BadHeader(_))
        ));
    }

    #[test]
    fn values_and_targets_are_bytes() {
        let (request, _) =
            done(b"GET http://a/\xe9?b HTTP/1.1\r\nX: \xe9\xff\r\nY: \xc3\xa9\r\n\r\n");
        assert_eq!(request.target, "http://a/%E9?b");
        assert_eq!(request.header("x"), Some(&b"\xe9\xff"[..]));
        assert_eq!(request.header("y"), Some("é".as_bytes()));
        for head in [
            &b"G\xe9T / HTTP/1.1\r\n\r\n"[..],
            b"GET / HTTP/1.1\r\nX\xe9: a\r\n\r\n",
        ] {
            assert!(matches!(parse(head, 0), Read::Failed(_)), "{head:?}");
        }
        let Read::Failed(error) = parse(b"GET / HTTP/1.1\r\nX: \x1b[2J\r\n\r\n", 0) else {
            panic!("a control character passed");
        };
        assert!(!error.to_string().contains('\x1b'), "{error}");
    }

    #[test]
    fn refuses_a_second_host() {
        assert!(matches!(
            parse(b"GET / HTTP/1.1\r\nHost: a\r\nHost: b\r\n\r\n", 0),
            Read::Failed(HeadError::Invalid(_))
        ));
    }

    #[test]
    fn refuses_an_oversized_head() {
        let mut head = b"GET / HTTP/1.1\r\n".to_vec();
        while head.len() < MAX_HEADER_BYTES {
            head.extend_from_slice(b"X: y\r\n");
        }
        head.extend_from_slice(b"\r\n");
        assert!(matches!(parse(&head, 0), Read::Failed(HeadError::TooLarge)));
    }

    #[test]
    fn header_values_are_trimmed_and_kept_in_order() {
        let (request, _) = done(b"GET / HTTP/1.1\r\nX:  one \t\r\nX: two\r\n\r\n");
        assert_eq!(
            request.header_all("x").collect::<Vec<_>>(),
            [b"one", b"two"]
        );
    }

    #[test]
    fn token_lists_are_case_insensitive() {
        let (request, _) =
            done(b"GET / HTTP/1.1\r\nConnection: Upgrade, X\r\nUpgrade: websocket\r\n\r\n");
        assert!(request.is_upgrade());
        assert!(request.has_token("connection", "upgrade"));
        assert!(request.has_token("connection", "x"));
        assert!(!request.has_token("connection", "close"));
        for fields in [
            "Connection: Upgrade",
            "Upgrade: websocket",
            "Connection: Upgrade\r\nUpgrade: ",
        ] {
            let (request, _) = done(format!("GET / HTTP/1.1\r\n{fields}\r\n\r\n").as_bytes());
            assert!(!request.is_upgrade(), "{fields:?}");
        }
    }

    #[test]
    fn keep_alive_follows_the_version() {
        let (http11, _) = done(b"GET / HTTP/1.1\r\n\r\n");
        assert!(http11.keep_alive());
        let (closed, _) = done(b"GET / HTTP/1.1\r\nConnection: close\r\n\r\n");
        assert!(!closed.keep_alive());
        let (http10, _) = done(b"GET / HTTP/1.0\r\n\r\n");
        assert!(!http10.keep_alive());
        let (kept, _) = done(b"GET / HTTP/1.0\r\nProxy-Connection: keep-alive\r\n\r\n");
        assert!(kept.keep_alive());
        for (head, expected) in [
            ("1.1\r\nTransfer-Encoding: chunked", true),
            (
                "1.1\r\nTransfer-Encoding: chunked\r\nContent-Length: 5",
                false,
            ),
            (
                "1.0\r\nConnection: keep-alive\r\nTransfer-Encoding: chunked",
                false,
            ),
        ] {
            let (request, _) = done(format!("POST / HTTP/{head}\r\n\r\n").as_bytes());
            assert_eq!(request.keep_alive(), expected, "{head:?}");
        }
    }

    #[test]
    fn a_bare_newline_ends_a_line() {
        let (request, _) = done(b"GET / HTTP/1.1\nHost: a\n\n");
        assert_eq!(request.host, "a");
    }
}
