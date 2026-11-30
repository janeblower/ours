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
            || !target.starts_with('/')
            || !matches!(p.next(), Some("HTTP/1.1" | "HTTP/1.0"))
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
        let search = data.len().saturating_sub(3);
        let n = stream.read(&mut chunk).await?;
        if n == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "EOF in HTTP head",
            ));
        }
        data.extend_from_slice(&chunk[..n]);
        if let Some(end) = data[search..]
            .windows(4)
            .position(|w| w == b"\r\n\r\n")
            .map(|i| search + i + 4)
        {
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
/// Parses a complete head, its blank line included.
pub fn parse_head(data: &[u8]) -> io::Result<Head> {
    let text = std::str::from_utf8(data).map_err(|_| bad("invalid HTTP head encoding"))?;
    let mut lines = text.split("\r\n");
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

/// Go's `http.StatusText` for the statuses the transports answer with.
pub fn reason(code: u16) -> &'static str {
    match code {
        200 => "OK",
        400 => "Bad Request",
        404 => "Not Found",
        405 => "Method Not Allowed",
        408 => "Request Timeout",
        409 => "Conflict",
        413 => "Request Entity Too Large",
        426 => "Upgrade Required",
        500 => "Internal Server Error",
        503 => "Service Unavailable",
        505 => "HTTP Version Not Supported",
        _ => "",
    }
}

/// The current time as `http.TimeFormat` writes it: `Mon, 02 Jan 2006 15:04:05 GMT`.
pub fn date() -> String {
    const DAYS: [&str; 7] = ["Thu", "Fri", "Sat", "Sun", "Mon", "Tue", "Wed"];
    const MONTHS: [&str; 12] = [
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    ];
    let seconds = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    let (days, rest) = (seconds / 86_400, seconds % 86_400);
    // Howard Hinnant's `civil_from_days`.
    let z = days + 719_468;
    let (era, doe) = (z / 146_097, z % 146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + u64::from(month <= 2);
    format!(
        "{}, {day:02} {} {year:04} {:02}:{:02}:{:02} GMT",
        DAYS[(days % 7) as usize],
        MONTHS[(month - 1) as usize],
        rest / 3600,
        rest % 3600 / 60,
        rest % 60
    )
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
/// `Date`, then `tail` (lines with their CRLF).
pub fn head(code: u16, headers: &[(String, String)], tail: &str) -> String {
    let mut sorted: Vec<(String, &str)> = headers
        .iter()
        .map(|(name, value)| (canonical(name), value.as_str()))
        .collect();
    sorted.sort_by(|a, b| a.0.cmp(&b.0));
    let mut out = format!("HTTP/1.1 {code} {}\r\n", reason(code));
    for (name, value) in sorted {
        out.push_str(&format!("{name}: {value}\r\n"));
    }
    out.push_str(&format!("Date: {}\r\n{tail}\r\n", date()));
    out
}

/// Checks a head as Go's server does before any handler sees it; `Err` is its answer.
pub fn screen(head: &Head) -> Result<(), &'static [u8]> {
    if !request_line(&head.first) {
        return Err(MALFORMED);
    }
    let mut lengths = head.headers.get_all("content-length").iter();
    if let Some(first) = lengths.next()
        && (first
            .to_str()
            .ok()
            .and_then(|v| v.parse::<u64>().ok())
            .is_none()
            || lengths.any(|other| other != first))
    {
        return Err(MALFORMED);
    }
    let mut hosts = head.headers.get_all("host").iter();
    let host = hosts.next();
    if hosts.next().is_some() {
        return Err(MALFORMED);
    }
    if head.first.ends_with(" HTTP/1.1") && host.is_none() {
        return Err(NO_HOST);
    }
    if host.is_some_and(|host| !valid_host(host.as_bytes())) {
        return Err(BAD_HOST);
    }
    Ok(())
}

/// Whether `host` passes Go's `httpguts.ValidHostHeader`: only bytes of a host, port, IPv6
/// zone or escape. Go's clients refuse to send any other Host and its server answers 400.
pub fn valid_host(host: &[u8]) -> bool {
    host.iter()
        .all(|b| b.is_ascii_alphanumeric() || b"!$%&'()*+,-.:;=[]_~".contains(b))
}

/// Whether Go's server takes `line` for a request line, before it reads the headers.
pub fn request_line(line: &str) -> bool {
    let mut parts = line.split(' ');
    let (method, target, version) = (
        parts.next().unwrap_or(""),
        parts.next().unwrap_or(""),
        parts.next().unwrap_or(""),
    );
    let token = !method.is_empty()
        && method
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b));
    parts.next().is_none()
        && token
        && target.starts_with('/')
        && path(target).is_ok()
        && matches!(version, "HTTP/1.1" | "HTTP/1.0")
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
) -> (String, bool, u64) {
    let old = request.first.ends_with("HTTP/1.0");
    let length = request.get("content-length").parse::<u64>().unwrap_or(0);
    let too_big = request.headers.contains_key("transfer-encoding") || length > SKIPPED_BODY;
    let close = too_big
        || if old {
            !has_token(request, "connection", "keep-alive")
        } else {
            has_token(request, "connection", "close")
        };
    let mut answer = head(
        code,
        headers,
        if close && !old {
            "Content-Length: 0\r\nConnection: close\r\n"
        } else {
            "Content-Length: 0\r\n"
        },
    );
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
) -> io::Result<Option<Stream>> {
    let (answer, close, length) = empty_answer(request, code, headers);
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
/// peer gives up, the error is why the last request was refused.
pub async fn serve<F>(mut stream: Stream, mut check: F) -> io::Result<(Head, Stream)>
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
                match refuse(rest, &request, code, &headers).await? {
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
/// Decodes the request path for comparisons against the configured unescaped path.
pub fn path(target: &str) -> io::Result<String> {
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
}
