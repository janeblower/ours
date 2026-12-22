//! Bounded HTTP/1 handshake parsing shared by the transparent HTTP transports.
use ours_api::Stream;
use ours_api::stream::{ReadForm, Splice, WriteForm, WriteFrom, WriteRecords};
use std::{
    io,
    pin::Pin,
    task::{Context, Poll},
};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};

/// Limits handshake headers independently of any peer-declared body length.
pub const MAX_HEAD: usize = 64 * 1024;
/// A request or response head, preserving repeated headers.
pub struct Head {
    pub first: String,
    pub headers: http::HeaderMap,
}
impl Head {
    pub fn get(&self, name: &str) -> &str {
        self.headers
            .get(name)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("")
    }
    pub fn status(&self) -> Option<u16> {
        let mut p = self.first.split(' ');
        if p.next() != Some("HTTP/1.1") {
            return None;
        }
        let code = p.next()?;
        if code.len() != 3 || !code.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        code.parse().ok()
    }
    pub fn request(&self) -> io::Result<(&str, &str)> {
        let mut p = self.first.split(' ');
        let method = p.next().unwrap_or("");
        let target = p.next().unwrap_or("");
        if method.is_empty()
            || target.is_empty()
            || p.next().and_then(version).is_none()
            || p.next().is_some()
        {
            return Err(bad("invalid HTTP/1.1 request line"));
        }
        Ok((method, target))
    }
}
pub fn bad(message: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message.to_owned())
}
/// Reads bounded chunks and retains coalesced tunnel bytes in the returned stream.
pub async fn read_head(stream: Stream) -> io::Result<(Head, Stream)> {
    let (data, stream) = read_raw(stream).await?;
    Ok((parse_head(&data)?, stream))
}
/// A complete head as it came, and the stream holding what followed it.
async fn read_raw(mut stream: Stream) -> io::Result<(Vec<u8>, Stream)> {
    let mut data = Vec::with_capacity(1024);
    let mut chunk = [0; 2048];
    let end = loop {
        let search = data.len().saturating_sub(2);
        let n = stream.read(&mut chunk).await?;
        if n == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "EOF in HTTP head",
            ));
        }
        data.extend_from_slice(&chunk[..n]);
        if let Some(end) = head_end(&data, search) {
            if end > MAX_HEAD {
                return Err(bad("HTTP head exceeds 64 KiB"));
            }
            break end;
        }
        if data.len() >= MAX_HEAD {
            return Err(bad("HTTP head exceeds 64 KiB"));
        }
    };
    let rest = data.split_off(end);
    Ok((data, Prefixed::wrap(stream, rest)))
}
/// Where a head ends, just past its blank line, searching from `from`: lines end in CRLF or,
/// as Go's `textproto` also takes them, a lone LF.
pub fn head_end(data: &[u8], from: usize) -> Option<usize> {
    let mut at = from;
    while let Some(found) = data.get(at..)?.iter().position(|&byte| byte == b'\n') {
        let line_end = at + found + 1;
        match data.get(line_end..) {
            Some([b'\n', ..]) => return Some(line_end + 1),
            Some([b'\r', b'\n', ..]) => return Some(line_end + 2),
            _ => at = line_end,
        }
    }
    None
}

/// Parses a complete head, its blank line included.
pub fn parse_head(data: &[u8]) -> io::Result<Head> {
    let text = std::str::from_utf8(data).map_err(|_| bad("invalid HTTP head encoding"))?;
    let mut lines = text
        .split('\n')
        .map(|line| line.strip_suffix('\r').unwrap_or(line));
    let first = lines.next().unwrap_or("").to_owned();
    let mut headers = http::HeaderMap::new();
    for line in lines.take_while(|l| !l.is_empty()) {
        let (name, value) = line
            .split_once(':')
            .ok_or_else(|| bad("invalid HTTP header"))?;
        let name = http::HeaderName::from_bytes(name.as_bytes())
            .map_err(|_| bad("invalid HTTP header name"))?;
        let value = http::HeaderValue::from_str(value.trim())
            .map_err(|_| bad("invalid HTTP header value"))?;
        headers.append(name, value);
    }
    Ok(Head { first, headers })
}
// The servers these transports talk to are Go's `net/http`, so a request the transport turns
// down is answered as that server answers it: an active prober compares the answers.

/// What Go's server answers a request it cannot parse with, before it closes the connection.
pub const MALFORMED: &[u8] = b"HTTP/1.1 400 Bad Request\r\nContent-Type: text/plain; charset=utf-8\r\nConnection: close\r\n\r\n400 Bad Request";
const NO_HOST: &[u8] = b"HTTP/1.1 400 Bad Request: missing required Host header\r\nContent-Type: text/plain; charset=utf-8\r\nConnection: close\r\n\r\n400 Bad Request: missing required Host header";
const BAD_HOST: &[u8] = b"HTTP/1.1 400 Bad Request: malformed Host header\r\nContent-Type: text/plain; charset=utf-8\r\nConnection: close\r\n\r\n400 Bad Request: malformed Host header";
const UNSUPPORTED_VERSION: &[u8] = b"HTTP/1.1 505 HTTP Version Not Supported: unsupported protocol version\r\nContent-Type: text/plain; charset=utf-8\r\nConnection: close\r\n\r\n505 HTTP Version Not Supported: unsupported protocol version";
const UNSUPPORTED_ENCODING: &[u8] = b"HTTP/1.1 501 Not Implemented\r\nContent-Type: text/plain; charset=utf-8\r\nConnection: close\r\n\r\nUnsupported transfer encoding";
/// Go's server skips up to this much of a body its handler left unread to keep the
/// connection; past it, it closes the connection.
const SKIPPED_BODY: u64 = 256 << 10;

/// A request the transport turns down, and why, for the log.
pub enum Refusal {
    /// A status with an empty body, as a Go handler's `WriteHeader` sends it; the headers
    /// come before `Date`.
    Status(u16, Vec<(String, String)>, String),
    /// An answer written as it is on a connection taken over from Go's server, which then
    /// neither reads from nor closes it.
    Hijacked(Vec<u8>, String),
}

/// Go's `http.StatusText` for the statuses the transports and the HTTP inbound answer with.
pub fn reason(code: u16) -> &'static str {
    match code {
        200 => "OK",
        400 => "Bad Request",
        401 => "Unauthorized",
        404 => "Not Found",
        405 => "Method Not Allowed",
        407 => "Proxy Authentication Required",
        408 => "Request Timeout",
        409 => "Conflict",
        413 => "Request Entity Too Large",
        426 => "Upgrade Required",
        431 => "Request Header Fields Too Large",
        500 => "Internal Server Error",
        502 => "Bad Gateway",
        503 => "Service Unavailable",
        505 => "HTTP Version Not Supported",
        _ => "",
    }
}

/// The time of `clock` as `http.TimeFormat` writes it: `Mon, 02 Jan 2006 15:04:05 GMT`.
pub fn date(clock: &ours_clock::Clock) -> String {
    ours_clock::http_date(clock.unix_seconds())
}

/// `textproto.CanonicalMIMEHeaderKey`: `x-padding` as `X-Padding`.
pub fn canonical(name: &str) -> String {
    let mut upper = true;
    name.chars()
        .map(|c| {
            let c = if upper {
                c.to_ascii_uppercase()
            } else {
                c.to_ascii_lowercase()
            };
            upper = c == '-';
            c
        })
        .collect()
}

/// A response head as Go writes it for a handler's headers: those sorted by name, then
/// `Date` by `clock`, then `tail` (lines with their CRLF).
pub fn head(
    code: u16,
    headers: &[(String, String)],
    tail: &str,
    clock: &ours_clock::Clock,
) -> String {
    let mut sorted: Vec<(String, &str)> = headers
        .iter()
        .map(|(name, value)| (canonical(name), value.as_str()))
        .collect();
    sorted.sort_by(|a, b| a.0.cmp(&b.0));
    let mut out = format!("HTTP/1.1 {code} {}\r\n", reason(code));
    for (name, value) in sorted {
        out.push_str(&format!("{name}: {value}\r\n"));
    }
    out.push_str(&format!("Date: {}\r\n{tail}\r\n", date(clock)));
    out
}

/// Checks a head as Go's server does before any handler sees it; `Err` is its answer.
pub fn screen(head: &Head) -> Result<(), &'static [u8]> {
    if !request_line(&head.first) {
        return Err(MALFORMED);
    }
    let (method, _) = head.request().map_err(|_| MALFORMED)?;
    // In the order Go's `readRequest`, `readTransfer` and `conn.readRequest` check them.
    let mut hosts = head.headers.get_all("host").iter();
    let host = hosts.next();
    if hosts.next().is_some() {
        return Err(MALFORMED);
    }
    let version = head
        .first
        .rsplit(' ')
        .next()
        .and_then(version)
        .unwrap_or_default();
    // Go's `transfer.go`: one coding, and that `chunked`; below HTTP/1.1 there is none, but it
    // takes HTTP/0.0 for a version not given.
    let mut chunked = false;
    if version >= (1, 1) || version == (0, 0) {
        let mut codings = head.headers.get_all("transfer-encoding").iter();
        if let Some(coding) = codings.next() {
            if codings.next().is_some() || !coding.as_bytes().eq_ignore_ascii_case(b"chunked") {
                return Err(UNSUPPORTED_ENCODING);
            }
            chunked = true;
        }
    }
    let lengths: Option<Vec<&str>> = head
        .headers
        .get_all("content-length")
        .iter()
        .map(|value| value.to_str().ok())
        .collect();
    if lengths.is_none_or(|lengths| content_length(lengths.into_iter()).is_err()) {
        return Err(MALFORMED);
    }
    if chunked && head.headers.get_all("trailer").iter().any(bad_trailer) {
        return Err(MALFORMED);
    }
    if version.0 != 1 && head.first != H2_PREFACE {
        return Err(UNSUPPORTED_VERSION);
    }
    if version >= (1, 1) && host.is_none() && !h2_upgrade(head) && method != "CONNECT" {
        return Err(NO_HOST);
    }
    if host.is_some_and(|host| !valid_host(host.as_bytes())) {
        return Err(BAD_HOST);
    }
    Ok(())
}

/// Whether a `Trailer` names a field that Go's `fixTrailer` refuses there.
fn bad_trailer(value: &http::HeaderValue) -> bool {
    value.as_bytes().split(|&byte| byte == b',').any(|name| {
        [&b"transfer-encoding"[..], b"trailer", b"content-length"]
            .iter()
            .any(|framing| name.trim_ascii().eq_ignore_ascii_case(framing))
    })
}

/// A `Content-Length` from its field values as Go reads it: differing duplicates, a sign or a
/// value past `i64::MAX` are errors.
pub fn content_length<'a>(values: impl Iterator<Item = &'a str>) -> Result<Option<u64>, String> {
    let values: Vec<&str> = values.map(str::trim).collect();
    let Some(first) = values.first() else {
        return Ok(None);
    };
    if values.iter().any(|value| value != first) {
        return Err("message cannot contain multiple Content-Length headers".to_string());
    }
    let length = if first.is_empty() {
        Err("invalid empty Content-Length".to_string())
    } else if !first.bytes().all(|byte| byte.is_ascii_digit()) {
        // Go's ParseUint: no sign.
        Err(format!("bad Content-Length {first:?}"))
    } else {
        first
            .parse::<u64>()
            .map_err(|_| format!("bad Content-Length {first:?}"))
    };
    let length = length?;
    if length > i64::MAX as u64 {
        return Err(format!("bad Content-Length {first:?}"));
    }
    Ok(Some(length))
}

/// Whether `host` passes Go's `httpguts.ValidHostHeader`: only bytes of a host, port, IPv6
/// zone or escape. Go's clients refuse to send any other Host and its server answers 400.
pub fn valid_host(host: &[u8]) -> bool {
    host.iter()
        .all(|b| b.is_ascii_alphanumeric() || b"!$%&'()*+,-.:;=[]_~".contains(b))
}

/// Whether Go's server takes `line` for a request line, before it reads the headers. A version
/// past 1.x is taken here and refused by [`screen`].
pub fn request_line(line: &str) -> bool {
    let mut parts = line.split(' ');
    let (method, target, protocol) = (
        parts.next().unwrap_or(""),
        parts.next().unwrap_or(""),
        parts.next().unwrap_or(""),
    );
    let token = !method.is_empty()
        && method
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b));
    // Go's `url.ParseRequestURI`, CONNECT's authority form put behind `http://` first.
    let target_ok = match target {
        "*" => true,
        _ if target.starts_with('/') => path(target).is_ok(),
        _ if method == "CONNECT" => !target.is_empty(),
        _ => scheme(target).is_some() && path(target).is_ok(),
    };
    parts.next().is_none() && token && target_ok && version(protocol).is_some()
}

/// `HTTP/d.d` as Go's `ParseHTTPVersion` reads it.
fn version(protocol: &str) -> Option<(u8, u8)> {
    match protocol.strip_prefix("HTTP/")?.as_bytes() {
        &[major, b'.', minor] if major.is_ascii_digit() && minor.is_ascii_digit() => {
            Some((major - b'0', minor - b'0'))
        }
        _ => None,
    }
}

/// The scheme an absolute target begins with (RFC 3986 §3.1).
fn scheme(target: &str) -> Option<&str> {
    let (scheme, _) = target.split_once(':')?;
    let mut bytes = scheme.bytes();
    (bytes.next()?.is_ascii_alphabetic()
        && bytes.all(|b| b.is_ascii_alphanumeric() || b"+-.".contains(&b)))
    .then_some(scheme)
}

const H2_PREFACE: &str = "PRI * HTTP/2.0";

/// Go's `isH2Upgrade`: the HTTP/2 preface read as a request, which its server answers and closes.
fn h2_upgrade(head: &Head) -> bool {
    head.first == H2_PREFACE && head.headers.is_empty()
}

/// `OPTIONS *`, which Go's server answers itself, whatever the handler.
fn options_star(head: &Head) -> bool {
    head.request()
        .is_ok_and(|request| request == ("OPTIONS", "*"))
}

/// Reads a request, answering one Go's server would not hand to a handler as it does.
pub async fn read_request(stream: Stream) -> io::Result<(Head, Stream)> {
    let (data, mut stream) = read_raw(stream).await?;
    let answer = match parse_head(&data) {
        Ok(head) => match screen(&head) {
            Ok(()) => return Ok((head, stream)),
            Err(answer) => answer,
        },
        Err(_) => MALFORMED,
    };
    stream.write_all(answer).await?;
    let _ = stream.shutdown().await;
    Err(bad("malformed HTTP request"))
}

fn has_token(head: &Head, name: &str, token: &str) -> bool {
    head.headers
        .get_all(name)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .any(|v| {
            v.split(',')
                .any(|item| item.trim().eq_ignore_ascii_case(token))
        })
}

/// What Go's server writes after a handler that only set `code` and `headers`; whether it then
/// closes the connection, and the length of the body it skips otherwise.
pub fn empty_answer(
    request: &Head,
    code: u16,
    headers: &[(String, String)],
    clock: &ours_clock::Clock,
) -> (String, bool, u64) {
    let old = request.first.ends_with("HTTP/1.0");
    let length = content_length(std::iter::once(request.get("content-length")))
        .ok()
        .flatten()
        .unwrap_or(0);
    let chunked = !old && request.headers.contains_key("transfer-encoding");
    let too_big = chunked || length > SKIPPED_BODY;
    // A body behind `Expect: 100-continue` was never asked for: Go closes rather than read it.
    let unasked = !old && (length > 0 || chunked) && has_token(request, "expect", "100-continue");
    // A CONNECT's body runs to the end of the connection, which Go will not read through.
    let connect = request.first.starts_with("CONNECT ");
    let close = too_big
        || unasked
        || connect
        || h2_upgrade(request)
        || if old {
            !has_token(request, "connection", "keep-alive")
        } else {
            has_token(request, "connection", "close")
        };
    let global;
    let (code, headers, length_line) = if options_star(request) {
        global = [("Content-Length".to_string(), "0".to_string())];
        (200, &global[..], "")
    } else if request.first.starts_with("HEAD ") {
        // Go sets no length for a body a HEAD answer never has.
        (code, headers, "")
    } else {
        (code, headers, "Content-Length: 0\r\n")
    };
    let close_line = if close && !old {
        "Connection: close\r\n"
    } else {
        ""
    };
    let mut answer = head(code, headers, &format!("{length_line}{close_line}"), clock);
    if old {
        answer.replace_range(..8, "HTTP/1.0");
    }
    (answer, close, length)
}

/// Answers a request turned down with `code` and an empty body, as Go's server does after a
/// handler that only wrote the status. The stream comes back for the next request, unless the
/// request asked to close it or left a body too large to skip, which Go closes the connection
/// after.
pub async fn refuse(
    mut stream: Stream,
    request: &Head,
    code: u16,
    headers: &[(String, String)],
    clock: &ours_clock::Clock,
) -> io::Result<Option<Stream>> {
    let (answer, close, length) = empty_answer(request, code, headers, clock);
    stream.write_all(answer.as_bytes()).await?;
    stream.flush().await?;
    if close {
        let _ = stream.shutdown().await;
        return Ok(None);
    }
    let skipped = tokio::io::copy(&mut (&mut stream).take(length), &mut tokio::io::sink()).await?;
    Ok((skipped == length).then_some(stream))
}

/// Reads requests until `check` takes one, answering the others as Go's server does. Once the
/// peer gives up, the error is why the last request was refused. Answers are dated by `clock`.
pub async fn serve<F>(
    mut stream: Stream,
    clock: &ours_clock::Clock,
    mut check: F,
) -> io::Result<(Head, Stream)>
where
    F: FnMut(&Head) -> Result<(), Refusal>,
{
    let mut refused: Option<String> = None;
    loop {
        let (request, mut rest) = match read_request(stream).await {
            Ok(read) => read,
            Err(error) => return Err(refused.map_or(error, |why| bad(&why))),
        };
        match check(&request) {
            Ok(()) => return Ok((request, rest)),
            Err(Refusal::Status(code, headers, why)) => {
                match refuse(rest, &request, code, &headers, clock).await? {
                    Some(kept) => (stream, refused) = (kept, Some(why)),
                    None => return Err(bad(&why)),
                }
            }
            Err(Refusal::Hijacked(answer, why)) => {
                rest.write_all(&answer).await?;
                rest.flush().await?;
                let mut sink = [0u8; 2048];
                while rest.read(&mut sink).await.is_ok_and(|n| n > 0) {}
                return Err(bad(&why));
            }
        }
    }
}
/// Validates configured headers at construction, before any connection is opened.
pub fn headers(config: &ours_codec::types::HttpHeader) -> Result<http::HeaderMap, String> {
    let mut result = http::HeaderMap::new();
    for (name, values) in config {
        let name = http::HeaderName::from_bytes(name.as_bytes()).map_err(|e| e.to_string())?;
        for value in values.iter() {
            result.append(
                name.clone(),
                http::HeaderValue::from_str(value).map_err(|e| e.to_string())?,
            );
        }
    }
    Ok(result)
}
/// Normalizes a configured target and rejects request-line injection.
pub fn target(path: &str) -> Result<String, String> {
    let path = if path.starts_with('/') {
        path.to_owned()
    } else {
        format!("/{path}")
    };
    let mut result = String::with_capacity(path.len());
    let bytes = path.as_bytes();
    let mut n = 0;
    while n < bytes.len() {
        let c = bytes[n];
        if c == b'%' {
            let pair = bytes.get(n + 1..n + 3).ok_or("invalid path escape")?;
            if !pair.iter().all(|b| b.is_ascii_hexdigit()) {
                return Err("invalid path escape".into());
            }
            result.push('%');
            result.push(pair[0] as char);
            result.push(pair[1] as char);
            n += 3;
            continue;
        }
        if c.is_ascii_control() {
            return Err("control character in transport path".into());
        }
        if c.is_ascii_alphanumeric() || b"-_.~/:@&=+$;,!'()*".contains(&c) {
            result.push(c as char);
        } else {
            use std::fmt::Write;
            let _ = write!(&mut result, "%{c:02X}");
        }
        n += 1;
    }
    Ok(result)
}
/// Percent-escapes a path the way Go's `URL.RequestURI` writes `Path` when it differs from the
/// encoded form: everything outside the unreserved and sub-delimiter sets, plus `%`, `?` and
/// `#`, which would otherwise end the target or start a new component.
pub fn escape_path(path: &str) -> String {
    let mut out = String::with_capacity(path.len());
    for byte in path.bytes() {
        let keep = matches!(byte,
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9'
            | b'-' | b'.' | b'_' | b'~' | b'/' | b':' | b'@'
            | b'!' | b'$' | b'&' | b'\'' | b'(' | b')' | b'*' | b'+' | b',' | b';' | b'='
        );
        if keep {
            out.push(char::from(byte));
        } else {
            out.push('%');
            out.push_str(&format!("{byte:02X}"));
        }
    }
    out
}
/// The path and query of a request target as Go's `URL` takes them apart: an absolute target
/// gives what follows its authority, an authority (CONNECT) or opaque one nothing.
pub fn origin(target: &str) -> &str {
    match target {
        _ if target.starts_with('/') || target == "*" => target,
        _ => match scheme(target).map(|scheme| &target[scheme.len() + 1..]) {
            Some(rest) => match rest.strip_prefix("//") {
                Some(rest) => rest.find(['/', '?']).map_or("", |at| &rest[at..]),
                None => "",
            },
            None => "",
        },
    }
}

/// Decodes the request path for comparisons against the configured unescaped path: Go's
/// `URL.Path`.
pub fn path(target: &str) -> io::Result<String> {
    let target = origin(target);
    let raw = target.split('?').next().unwrap_or(target).as_bytes();
    let mut out = Vec::with_capacity(raw.len());
    let mut n = 0;
    while n < raw.len() {
        if raw[n] == b'%' {
            let pair = raw
                .get(n + 1..n + 3)
                .ok_or_else(|| bad("bad path escape"))?;
            let text = std::str::from_utf8(pair).map_err(|_| bad("bad path escape"))?;
            out.push(u8::from_str_radix(text, 16).map_err(|_| bad("bad path escape"))?);
            n += 3;
        } else {
            out.push(raw[n]);
            n += 1;
        }
    }
    String::from_utf8(out).map_err(|_| bad("invalid path encoding"))
}
pub fn append_headers(out: &mut String, headers: &http::HeaderMap, skip: &[&str]) {
    for (name, value) in headers {
        if skip.iter().any(|s| name.as_str().eq_ignore_ascii_case(s)) {
            continue;
        }
        out.push_str(name.as_str());
        out.push_str(": ");
        out.push_str(value.to_str().unwrap_or(""));
        out.push_str("\r\n");
    }
}
/// A transparent stream with any consumed request body returned before the socket.
pub struct Prefixed {
    pub stream: Stream,
    pub prefix: Vec<u8>,
    pub offset: usize,
}
impl Prefixed {
    pub fn wrap(stream: Stream, prefix: Vec<u8>) -> Stream {
        if prefix.is_empty() {
            stream
        } else {
            Stream::Spliced(Box::new(Self {
                stream,
                prefix,
                offset: 0,
            }))
        }
    }
}
impl AsyncRead for Prefixed {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if this.offset < this.prefix.len() {
            let n = buf.remaining().min(this.prefix.len() - this.offset);
            buf.put_slice(&this.prefix[this.offset..this.offset + n]);
            this.offset += n;
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut this.stream).poll_read(cx, buf)
    }
}
impl AsyncWrite for Prefixed {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.get_mut().stream).poll_write(cx, data)
    }
    fn poll_write_vectored(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.get_mut().stream).poll_write_vectored(cx, bufs)
    }
    fn is_write_vectored(&self) -> bool {
        self.stream.is_write_vectored()
    }
    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().stream).poll_flush(cx)
    }
    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().stream).poll_shutdown(cx)
    }
}
impl Splice for Prefixed {
    fn read_form(&mut self) -> ReadForm<'_> {
        let held = self.offset < self.prefix.len();
        match self.stream.read_form() {
            ReadForm::Pieces(_) => ReadForm::Copy,
            form if held => form.raw_only(),
            form => form,
        }
    }
    fn write_form(&mut self) -> WriteForm<'_> {
        if matches!(self.stream.write_form(), WriteForm::Records(_)) {
            return WriteForm::Records(self);
        }
        self.stream.write_form().raw_only()
    }
    fn take_read_pending(&mut self) -> Vec<u8> {
        let mut p = self.prefix.split_off(self.offset);
        self.prefix.clear();
        self.offset = 0;
        p.extend(self.stream.take_read_pending());
        p
    }
    fn take_write_head(&mut self) -> Vec<u8> {
        self.stream.take_write_head()
    }
    fn put_back(&mut self, mut data: Vec<u8>) {
        data.extend_from_slice(&self.prefix[self.offset..]);
        self.prefix = data;
        self.offset = 0;
    }
}
impl WriteRecords for Prefixed {
    fn record_room(&mut self) -> ours_bufpool::RecordRoom {
        match self.stream.write_form() {
            WriteForm::Records(records) => records.record_room(),
            _ => unreachable!("records pass through while the stream takes them"),
        }
    }
    fn poll_write_records(
        &mut self,
        cx: &mut Context<'_>,
        buf: &mut Option<ours_bufpool::Buf>,
        records: &[std::ops::Range<usize>],
    ) -> Poll<io::Result<()>> {
        match self.stream.write_form() {
            WriteForm::Records(writer) => writer.poll_write_records(cx, buf, records),
            _ => Poll::Ready(Err(io::ErrorKind::Unsupported.into())),
        }
    }
    // A relay writes here by copy: only the record layout h2 lays out passes through.
    fn write_from(&mut self) -> Option<&mut dyn WriteFrom> {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn paths_are_escaped_as_go_escapes_them() {
        assert_eq!(escape_path("/ws"), "/ws");
        assert_eq!(escape_path("/a b"), "/a%20b");
        assert_eq!(escape_path("/a?b"), "/a%3Fb");
        assert_eq!(escape_path("/a#b"), "/a%23b");
        assert_eq!(escape_path("/a%b"), "/a%25b");
        assert_eq!(escape_path("/ü"), "/%C3%BC");
    }

    #[test]
    fn a_target_s_path_is_go_s_url_path() {
        assert_eq!(path("/ws?ed=1").unwrap(), "/ws");
        assert_eq!(path("http://example.com/ws?ed=1").unwrap(), "/ws");
        assert_eq!(path("http://example.com").unwrap(), "");
        assert_eq!(path("example.com:443").unwrap(), "");
        assert_eq!(path("*").unwrap(), "*");
    }

    /// Answers Go's server gives a handler that only answers 404, as sing-box 1.13.13 (Go
    /// 1.25.10) answered them on its ws inbound (`REVIEW.d/scratch-21/sb-ws.txt`); whether the
    /// connection stays is told by a second request.
    #[tokio::test]
    async fn requests_are_answered_as_go_answers_them() {
        const NOT_FOUND: &str =
            "HTTP/1.1 404 Not Found\r\nDate: <date>\r\nContent-Length: 0\r\n\r\n";
        const BAD_REQUEST: &str = "HTTP/1.1 400 Bad Request\r\nContent-Type: text/plain; charset=utf-8\r\nConnection: close\r\n\r\n400 Bad Request";
        const NO_HOST: &str = "HTTP/1.1 400 Bad Request: missing required Host header\r\nContent-Type: text/plain; charset=utf-8\r\nConnection: close\r\n\r\n400 Bad Request: missing required Host header";
        const BAD_VERSION: &str = "HTTP/1.1 505 HTTP Version Not Supported: unsupported protocol version\r\nContent-Type: text/plain; charset=utf-8\r\nConnection: close\r\n\r\n505 HTTP Version Not Supported: unsupported protocol version";
        const BAD_TE: &str = "HTTP/1.1 501 Not Implemented\r\nContent-Type: text/plain; charset=utf-8\r\nConnection: close\r\n\r\nUnsupported transfer encoding";
        let cases: [(&str, &[u8], &str, bool); 21] = [
            ("head", b"HEAD / HTTP/1.1\r\nHost: example.com\r\n\r\n", "HTTP/1.1 404 Not Found\r\nDate: <date>\r\n\r\n", true),
            ("options-star", b"OPTIONS * HTTP/1.1\r\nHost: example.com\r\n\r\n", "HTTP/1.1 200 OK\r\nContent-Length: 0\r\nDate: <date>\r\n\r\n", true),
            ("absolute", b"GET http://example.com/ HTTP/1.1\r\nHost: example.com\r\n\r\n", NOT_FOUND, true),
            ("connect", b"CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n", "HTTP/1.1 404 Not Found\r\nDate: <date>\r\nContent-Length: 0\r\nConnection: close\r\n\r\n", false),
            ("http12", b"GET / HTTP/1.2\r\nHost: example.com\r\n\r\n", NOT_FOUND, true),
            ("lf-only", b"GET / HTTP/1.1\nHost: example.com\n\n", NOT_FOUND, true),
            ("http30", b"GET / HTTP/3.0\r\nHost: example.com\r\n\r\n", BAD_VERSION, false),
            ("pri", b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n", "HTTP/1.1 404 Not Found\r\nDate: <date>\r\nContent-Length: 0\r\nConnection: close\r\n\r\n", false),
            ("expect", b"POST / HTTP/1.1\r\nHost: example.com\r\nContent-Length: 5\r\nExpect: 100-continue\r\n\r\n", "HTTP/1.1 404 Not Found\r\nDate: <date>\r\nContent-Length: 0\r\nConnection: close\r\n\r\n", false),
            ("bad-te", b"POST / HTTP/1.1\r\nHost: example.com\r\nTransfer-Encoding: gzip\r\n\r\n", "HTTP/1.1 501 Not Implemented\r\nContent-Type: text/plain; charset=utf-8\r\nConnection: close\r\n\r\nUnsupported transfer encoding", false),
            ("two-host", b"GET / HTTP/1.1\r\nHost: a\r\nHost: b\r\n\r\n", "HTTP/1.1 400 Bad Request\r\nContent-Type: text/plain; charset=utf-8\r\nConnection: close\r\n\r\n400 Bad Request", false),
            ("http30-bad-te", b"GET / HTTP/3.0\r\nHost: example.com\r\nTransfer-Encoding: gzip\r\n\r\n", BAD_TE, false),
            ("two-host-bad-te", b"GET / HTTP/1.1\r\nHost: a\r\nHost: b\r\nTransfer-Encoding: gzip\r\n\r\n", BAD_REQUEST, false),
            ("signed-length", b"POST / HTTP/1.1\r\nHost: example.com\r\nContent-Length: +0\r\n\r\n", BAD_REQUEST, false),
            ("length-past-i64", b"POST / HTTP/1.1\r\nHost: example.com\r\nContent-Length: 9223372036854775808\r\n\r\n", BAD_REQUEST, false),
            ("http09-bad-te", b"GET / HTTP/0.9\r\nTransfer-Encoding: gzip\r\n\r\n", BAD_VERSION, false),
            ("http00-bad-te", b"GET / HTTP/0.0\r\nTransfer-Encoding: gzip\r\n\r\n", BAD_TE, false),
            ("http30-bad-length", b"GET / HTTP/3.0\r\nContent-Length: x\r\n\r\n", BAD_REQUEST, false),
            ("http30-bad-trailer", b"GET / HTTP/3.0\r\nTransfer-Encoding: chunked\r\nTrailer: X-Sum, content-length\r\n\r\n", BAD_REQUEST, false),
            ("trailer-not-chunked", b"GET / HTTP/1.1\r\nHost: example.com\r\nTrailer: Content-Length\r\n\r\n", NOT_FOUND, true),
            ("pri-with-header", b"PRI * HTTP/2.0\r\nAccept: */*\r\n\r\n", NO_HOST, false),
        ];
        let mask = |text: String| match text.find("Date: ") {
            Some(at) => format!("{}Date: <date>{}", &text[..at], &text[at + 35..]),
            None => text,
        };
        for (name, request, expected, open) in cases {
            let (mut client, server) = tokio::io::duplex(4096);
            let serving = ours_api::task::spawn(async move {
                let clock = ours_clock::Clock::default();
                serve(Stream::Boxed(Box::new(server)), &clock, |_| {
                    Err(Refusal::Status(404, Vec::new(), "not found".into()))
                })
                .await
                .map(drop)
            });
            client.write_all(request).await.unwrap();
            let mut answer = Vec::new();
            let mut byte = [0u8; 1];
            // An answer that keeps the connection ends with its head; the others with the end.
            while !(open && answer.ends_with(b"\r\n\r\n")) {
                let read =
                    tokio::time::timeout(std::time::Duration::from_secs(2), client.read(&mut byte))
                        .await;
                match read {
                    Ok(Ok(1)) => answer.push(byte[0]),
                    _ => break,
                }
            }
            assert_eq!(
                mask(String::from_utf8_lossy(&answer).into_owned()),
                expected,
                "{name}"
            );
            let _ = client
                .write_all(b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n")
                .await;
            let mut more = [0u8; 16];
            let again =
                tokio::time::timeout(std::time::Duration::from_secs(2), client.read(&mut more))
                    .await;
            assert_eq!(
                matches!(again, Ok(Ok(n)) if n > 0),
                open,
                "{name}: open after the answer"
            );
            drop(client);
            let _ = serving.await;
        }
    }
}
