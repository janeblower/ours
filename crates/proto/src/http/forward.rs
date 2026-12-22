//! Forward (non-`CONNECT`) proxy requests, as `transport/http/forward.go` serves them.
//!
//! The client's request target is an absolute URI. The head is rewritten the way Go's
//! `Request.Write` rewrites one for an origin server: the request line carries the origin form,
//! `Host` names the URI's authority, hop-by-hop fields are dropped, and the body is reframed
//! (`Content-Length` kept, chunked kept as chunked). The response is read with Go's `ReadResponse`
//! framing rules and written back in the client's version, without buffering the body.

use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};

use tokio::io::{
    AsyncBufRead, AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf,
    ReadHalf, WriteHalf,
};

use crate::http::head::Request;
use crate::http::response;

/// The longest chunk-size or trailer line accepted from either side.
const MAX_LINE: usize = 1 << 20;

/// The most `Trailer` bytes copied before the body is refused as malformed.
const MAX_TRAILER: usize = 1 << 20;

/// How a message body is delimited.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Framing {
    /// No body at all.
    None,
    /// Exactly this many bytes.
    Length(u64),
    /// The chunked transfer coding, copied as it came.
    Chunked,
    /// The chunked coding, decoded: what an HTTP/1.0 client can be sent.
    ChunkedDecoded,
    /// Until the peer closes: only a response can be delimited so.
    UntilEof,
}

/// The client's bytes: what was read past the head, then the connection.
pub struct Source {
    data: Vec<u8>,
    at: usize,
    read: ReadHalf<ours_api::Stream>,
}

impl Source {
    pub fn new(data: Vec<u8>, read: ReadHalf<ours_api::Stream>) -> Source {
        Source { data, at: 0, read }
    }

    /// What has not been given to a body reader, taken out: the next request's bytes.
    pub fn take_rest(&mut self) -> Vec<u8> {
        let at = self.at.min(self.data.len());
        self.at = 0;
        self.data.drain(..at);
        std::mem::take(&mut self.data)
    }

    /// One line, its ending included. Reading is done in chunks and whatever followed the line
    /// stays in `data`, so a pipelined request is not lost.
    pub async fn read_line(&mut self, line: &mut Vec<u8>) -> io::Result<()> {
        loop {
            if let Some(end) = self.data[self.at.min(self.data.len())..]
                .iter()
                .position(|&byte| byte == b'\n')
            {
                let end = self.at + end + 1;
                line.extend_from_slice(&self.data[self.at..end]);
                self.at = end;
                if self.at == self.data.len() {
                    self.data.clear();
                    self.at = 0;
                }
                return Ok(());
            }
            if self.at > 0 {
                self.data.drain(..self.at);
                self.at = 0;
            }
            if self.data.len() > MAX_LINE {
                return Err(invalid("line too long"));
            }
            let mut chunk = [0u8; 512];
            let read = self.read.read(&mut chunk).await?;
            if read == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "line ended early",
                ));
            }
            self.data.extend_from_slice(&chunk[..read]);
        }
    }

    /// Copies a request body to `writer` in its framing.
    pub async fn copy_body<W>(&mut self, writer: &mut W, framing: Framing) -> io::Result<()>
    where
        W: AsyncWrite + Unpin,
    {
        match framing {
            Framing::None => Ok(()),
            Framing::Length(length) => self.copy_exact_to(writer, length).await,
            Framing::Chunked => self.copy_chunks_to(writer, true).await,
            Framing::ChunkedDecoded => self.copy_chunks_to(writer, false).await,
            Framing::UntilEof => Err(invalid(
                "a request body cannot be delimited by the end of the connection",
            )),
        }
    }

    /// Exactly `length` bytes from the client.
    pub async fn copy_exact_to<W>(&mut self, writer: &mut W, mut length: u64) -> io::Result<()>
    where
        W: AsyncWrite + Unpin,
    {
        let mut buffer = ours_bufpool::stream_pool().get();
        while length > 0 {
            let want = buffer.capacity().min(length as usize);
            let read = self.read(&mut buffer.spare_mut()[..want]).await?;
            if read == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "body ended early",
                ));
            }
            buffer.commit(read);
            writer.write_all(&buffer).await?;
            buffer.reset(0);
            length -= read as u64;
        }
        Ok(())
    }

    async fn copy_chunks_to<W>(&mut self, writer: &mut W, keep_framing: bool) -> io::Result<()>
    where
        W: AsyncWrite + Unpin,
    {
        let mut line = Vec::new();
        loop {
            line.clear();
            self.read_line(&mut line).await?;
            let size = chunk_size(&line)?;
            if keep_framing {
                write_line(writer, &line).await?;
            }
            if size == 0 {
                if keep_framing {
                    let mut trailer = 0usize;
                    loop {
                        line.clear();
                        self.read_line(&mut line).await?;
                        trailer += line.len();
                        if trailer > MAX_TRAILER {
                            return Err(invalid("chunked trailer too large"));
                        }
                        write_line(writer, &line).await?;
                        if line == b"\r\n" || line == b"\n" {
                            return Ok(());
                        }
                    }
                }
                return Ok(());
            }
            self.copy_exact_to(writer, size).await?;
            line.clear();
            self.read_line(&mut line).await?;
            if line != b"\r\n" && line != b"\n" {
                return Err(invalid("malformed chunk"));
            }
            if keep_framing {
                write_line(writer, &line).await?;
            }
        }
    }
}

/// Writes a line of chunked framing that ended in a bare `\n` the way a strict reader takes it.
async fn write_line<W: AsyncWrite + Unpin>(writer: &mut W, line: &[u8]) -> io::Result<()> {
    match line.strip_suffix(b"\n") {
        Some(text) if !text.ends_with(b"\r") => {
            writer.write_all(text).await?;
            writer.write_all(b"\r\n").await
        }
        _ => writer.write_all(line).await,
    }
}

impl AsyncRead for Source {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if this.at < this.data.len() {
            let take = buf.remaining().min(this.data.len() - this.at);
            buf.put_slice(&this.data[this.at..this.at + take]);
            this.at += take;
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut this.read).poll_read(cx, buf)
    }
}

/// The client connection one forward exchange answers on, and what came past its request head.
///
/// The connection is split once, when the exchange starts, and reunited once, when it ends: the
/// halves in [`Replay::take_stream`] are always the pair [`Replay::new`] made. Nothing stands in
/// for a half that is out, because a stand-in would belong to another split and could never be
/// united with the real one. Both halves are `None` only after the connection was given back, and
/// then [`Replay::take_stream`] answers `None` rather than panicking.
pub struct Replay {
    source: Option<Source>,
    write: Option<WriteHalf<ours_api::Stream>>,
}

impl Replay {
    /// Splits `stream` for one exchange; `data` is what was read past the request head.
    pub fn new(data: Vec<u8>, stream: ours_api::Stream) -> Replay {
        let (read, write) = tokio::io::split(stream);
        Replay {
            source: Some(Source::new(data, read)),
            write: Some(write),
        }
    }

    /// The client's bytes, for a body reader running beside the response reader. The half comes
    /// back through [`Replay::put_source`], so it is reunited with its pair by `take_stream`.
    pub fn take_source(&mut self) -> Option<Source> {
        self.source.take()
    }

    pub fn put_source(&mut self, source: Source) {
        self.source = Some(source);
    }

    fn write_half(&mut self) -> io::Result<&mut WriteHalf<ours_api::Stream>> {
        self.write
            .as_mut()
            .ok_or_else(|| io::Error::other("forward: the connection was already given back"))
    }

    pub async fn write(&mut self, bytes: &[u8]) -> io::Result<()> {
        self.write_half()?.write_all(bytes).await
    }

    pub async fn write_flush(&mut self) -> io::Result<()> {
        self.write_half()?.flush().await
    }

    /// Where a response body is copied.
    pub fn writer(&mut self) -> io::Result<&mut WriteHalf<ours_api::Stream>> {
        self.write_half()
    }

    /// The connection back, for a request after this one or a tunnel: what the client sent past
    /// the request, and the connection the client is on. `None` once it was given back, or while
    /// the request body still holds the read half.
    pub fn take_stream(&mut self) -> Option<(Vec<u8>, ours_api::Stream)> {
        let rest = self.source.as_mut()?.take_rest();
        let (read, write) = (self.source.take()?, self.write.take()?);
        Some((rest, read.read.unsplit(write)))
    }
}

/// The request body's framing, as Go's `readTransfer` reads it from the parsed head.
pub fn request_framing(request: &Request) -> Result<Framing, String> {
    let values: Vec<&str> = request.header_all("transfer-encoding").collect();
    let chunked = match values.as_slice() {
        [] => false,
        // Go ignores `Transfer-Encoding` on HTTP/1.0 requests.
        _ if (request.major, request.minor) < (1, 1) => false,
        [value] if value.trim().eq_ignore_ascii_case("chunked") => true,
        _ => return Err("unsupported transfer encoding".to_string()),
    };
    if chunked {
        return Ok(Framing::Chunked);
    }
    match content_length(request.header_all("content-length"))? {
        Some(length) => Ok(Framing::Length(length)),
        None => Ok(Framing::None),
    }
}

/// A `Content-Length` from its field values, refusing differing duplicates as Go does.
fn content_length<'a>(values: impl Iterator<Item = &'a str>) -> Result<Option<u64>, String> {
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

/// The authority of an absolute request target, as Go's `URL.Host` keeps it.
pub fn target_authority(target: &str) -> Option<&str> {
    let (_, rest) = target.split_once("://")?;
    let end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    (!rest[..end].is_empty()).then_some(&rest[..end])
}

/// The origin form of an absolute target: Go's `URL.RequestURI`.
pub fn origin_form(target: &str) -> String {
    let rest = match target.split_once("://") {
        Some((_, rest)) => {
            let end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
            &rest[end..]
        }
        None => target,
    };
    let rest = rest.split('#').next().unwrap_or(rest);
    match rest {
        "" => "/".to_string(),
        rest if rest.starts_with('?') => format!("/{rest}"),
        rest => rest.to_string(),
    }
}

/// The head an origin server receives, as Go's `Request.Write` writes it. `headers` are the
/// client's fields in arrival order.
pub fn request_head(request: &Request, framing: Framing, upgrade: Option<&str>) -> Vec<u8> {
    let authority = remove_zone(target_authority(&request.target).unwrap_or(&request.host));
    let origin = origin_form(&request.target);
    let user_agent = request.header("user-agent").map(str::to_string);
    let mut headers = request.headers.clone();
    let trailer: Vec<String> = request
        .header_all("trailer")
        .flat_map(|value| value.split(','))
        .map(|key| canonical_header(key.trim()))
        .filter(|key| {
            !key.is_empty()
                && !matches!(
                    key.as_str(),
                    "Transfer-Encoding" | "Trailer" | "Content-Length"
                )
        })
        .collect();
    remove_hop_by_hop(&mut headers);
    if let Some(protocol) = upgrade {
        headers.push(("Connection".to_string(), "Upgrade".to_string()));
        headers.push(("Upgrade".to_string(), protocol.to_string()));
    }

    let mut text = format!(
        "{} {} HTTP/1.1\r\nHost: {authority}\r\n",
        request.method, origin
    );
    if let Some(user_agent) = user_agent.filter(|value| !value.is_empty()) {
        text.push_str("User-Agent: ");
        text.push_str(&header_value(&user_agent));
        text.push_str("\r\n");
    }
    match framing {
        Framing::Chunked => text.push_str("Transfer-Encoding: chunked\r\n"),
        Framing::Length(length)
            if length > 0 || !matches!(request.method.as_str(), "GET" | "HEAD") =>
        {
            text.push_str("Content-Length: ");
            text.push_str(length.format_into(&mut std::fmt::NumBuffer::new()));
            text.push_str("\r\n");
        }
        _ => {}
    }
    if !trailer.is_empty() {
        let mut keys = trailer;
        keys.sort();
        keys.dedup();
        text.push_str("Trailer: ");
        text.push_str(&keys.join(","));
        text.push_str("\r\n");
    }
    write_headers(
        &mut text,
        &headers,
        &[
            "Host",
            "User-Agent",
            "Content-Length",
            "Transfer-Encoding",
            "Trailer",
        ],
    );
    text.push_str("\r\n");
    text.into_bytes()
}

/// Whether a response status carries a body, as Go's `bodyAllowedForStatus`.
pub fn body_allowed(status: u16) -> bool {
    !(100..200).contains(&status) && status != 204 && status != 304
}

/// What to do with one final response: the framing to copy and the fields to write.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ResponsePlan {
    /// How the upstream body is delimited, and how to copy it to the client.
    pub body: Framing,
    /// `Content-Length` to write, when it is written at all.
    pub content_length: Option<u64>,
    /// Write `Transfer-Encoding: chunked`.
    pub chunked: bool,
    /// Close the client connection after this response.
    pub close: bool,
}

/// The response head as Go's `ReadResponse` reads it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ResponseHead {
    pub major: u8,
    pub minor: u8,
    pub status: u16,
    /// The reason as sent; empty when the response had none.
    pub reason: String,
    pub headers: Vec<(String, String)>,
}

/// Reads a response head. `None` before the first byte when the upstream closed cleanly.
pub async fn read_head<R: AsyncBufRead + Unpin>(
    reader: &mut R,
) -> io::Result<Option<ResponseHead>> {
    let start = match reader.fill_buf().await {
        Ok(buffer) => buffer,
        Err(error) if is_closed(&error) => return Ok(None),
        Err(error) => return Err(error),
    };
    if start.is_empty() {
        return Ok(None);
    }
    let mut line = Vec::new();
    read_line(reader, &mut line).await?;
    let text = String::from_utf8(line.clone()).map_err(|_| invalid("malformed HTTP response"))?;
    let text = text.trim_end_matches(['\r', '\n']);
    let (version, status) = text
        .split_once(' ')
        .ok_or_else(|| invalid(format!("malformed HTTP response {text:?}")))?;
    let (major, minor) = parse_version(version)
        .ok_or_else(|| invalid(format!("malformed HTTP version {version:?}")))?;
    let status = status.trim_start();
    let code = status.split(' ').next().unwrap_or_default();
    if code.len() != 3 || !code.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err(invalid(format!("malformed HTTP status code {code:?}")));
    }
    let status_code: u16 = code
        .parse()
        .map_err(|_| invalid(format!("malformed HTTP status code {code:?}")))?;
    let reason = status[code.len()..].trim().to_string();
    let mut headers: Vec<(String, String)> = Vec::new();
    let mut total = line.len();
    loop {
        let mut line = Vec::new();
        read_line(reader, &mut line).await?;
        total += line.len();
        if total > crate::http::head::MAX_HEADER_BYTES {
            return Err(invalid("response header too large"));
        }
        let trimmed = line.trim_ascii_end();
        if trimmed.is_empty() {
            break;
        }
        let text =
            String::from_utf8(trimmed.to_vec()).map_err(|_| invalid("malformed MIME header"))?;
        let (name, value) = text
            .split_once(':')
            .ok_or_else(|| invalid(format!("malformed MIME header line: {text}")))?;
        headers.push((name.trim().to_string(), value.trim().to_string()));
    }
    Ok(Some(ResponseHead {
        major,
        minor,
        status: status_code,
        reason,
        headers,
    }))
}

/// Plans one final response for the client's request, applying Go's framing rules and the
/// rewrites `serveForward` makes.
pub fn plan_response(
    request: &Request,
    head: &ResponseHead,
    keep_alive: bool,
) -> Result<ResponsePlan, String> {
    let at_least_1_1 = (request.major, request.minor) >= (1, 1);
    let te: Vec<&str> = head
        .headers
        .iter()
        .filter(|(name, _)| name.eq_ignore_ascii_case("transfer-encoding"))
        .map(|(_, value)| value.as_str())
        .collect();
    let chunked = match te.as_slice() {
        [] => false,
        _ if (head.major, head.minor) < (1, 1) => false,
        [value] if value.trim().eq_ignore_ascii_case("chunked") => true,
        _ => return Err("unsupported transfer encoding".to_string()),
    };
    let length = if chunked {
        None
    } else {
        content_length(
            head.headers
                .iter()
                .filter(|(name, _)| name.eq_ignore_ascii_case("content-length"))
                .map(|(_, value)| value.as_str()),
        )?
    };
    let status_allows_body = body_allowed(head.status);
    let body_expected = status_allows_body && !request.method.eq_ignore_ascii_case("HEAD");

    if !body_expected {
        // `ReadResponse` reports 0 for a body it will not read; only a HEAD response keeps the
        // declared length of the body it describes.
        let content_length = match (request.method.eq_ignore_ascii_case("HEAD"), chunked) {
            (true, false) if status_allows_body => Some(length.unwrap_or(0)),
            (true, false) => None,
            _ => None,
        };
        return Ok(ResponsePlan {
            body: Framing::None,
            content_length,
            chunked: false,
            close: !keep_alive,
        });
    }
    if chunked {
        return Ok(ResponsePlan {
            body: if at_least_1_1 {
                Framing::Chunked
            } else {
                Framing::ChunkedDecoded
            },
            content_length: None,
            chunked: at_least_1_1,
            close: !keep_alive || !at_least_1_1,
        });
    }
    match length {
        Some(length) => Ok(ResponsePlan {
            body: if length == 0 {
                Framing::None
            } else {
                Framing::Length(length)
            },
            content_length: Some(length),
            chunked: false,
            close: !keep_alive,
        }),
        // Unbounded: the upstream ends it by closing. An HTTP/1.1 client gets it chunked.
        None => Ok(ResponsePlan {
            body: if at_least_1_1 {
                Framing::Chunked
            } else {
                Framing::UntilEof
            },
            content_length: None,
            chunked: at_least_1_1,
            // Without a length the upstream ends it by closing; the client can still be kept.
            close: !keep_alive || !at_least_1_1,
        }),
    }
}

/// The response head to write to the client, in the client's version.
pub fn response_head(
    request: &Request,
    head: &ResponseHead,
    plan: &ResponsePlan,
    keep_alive: bool,
) -> Vec<u8> {
    let mut text = format!(
        "HTTP/{}.{} {:03} {}\r\n",
        request.major,
        request.minor,
        head.status,
        status_text(head.status, &head.reason)
    );
    if plan.close {
        text.push_str("Connection: close\r\n");
    }
    if let Some(length) = plan.content_length {
        if length > 0
            || !matches!(request.method.as_str(), "GET" | "HEAD")
            || body_allowed(head.status)
        {
            text.push_str("Content-Length: ");
            text.push_str(length.format_into(&mut std::fmt::NumBuffer::new()));
            text.push_str("\r\n");
        }
    } else if plan.chunked {
        text.push_str("Transfer-Encoding: chunked\r\n");
    }
    let mut headers = head.headers.clone();
    remove_hop_by_hop(&mut headers);
    if keep_alive && !plan.close && (request.major, request.minor) == (1, 0) {
        headers.push(("Connection".to_string(), "keep-alive".to_string()));
        headers.push(("Proxy-Connection".to_string(), "keep-alive".to_string()));
    }
    write_headers(
        &mut text,
        &headers,
        &["Content-Length", "Transfer-Encoding", "Trailer"],
    );
    text.push_str("\r\n");
    text.into_bytes()
}

/// An interim (1xx) response, as `writeInterimResponse` writes it.
pub fn interim_head(request: &Request, head: &ResponseHead) -> Vec<u8> {
    let mut text = format!(
        "HTTP/{}.{} {:03} {}\r\n",
        request.major,
        request.minor,
        head.status,
        status_text(head.status, &head.reason)
    );
    let mut headers = head.headers.clone();
    remove_hop_by_hop(&mut headers);
    write_headers(
        &mut text,
        &headers,
        &["Content-Length", "Transfer-Encoding", "Trailer"],
    );
    text.push_str("\r\n");
    text.into_bytes()
}

/// The final head of a switching-protocols response, kept as the upstream sent it.
pub fn upgrade_head(request: &Request, head: &ResponseHead) -> Vec<u8> {
    let mut text = format!(
        "HTTP/{}.{} {:03} {}\r\n",
        request.major,
        request.minor,
        head.status,
        status_text(head.status, &head.reason)
    );
    write_headers(
        &mut text,
        &head.headers,
        &["Content-Length", "Transfer-Encoding", "Trailer"],
    );
    text.push_str("\r\n");
    text.into_bytes()
}

fn status_text(status: u16, reason: &str) -> String {
    if !reason.is_empty() {
        return reason.to_string();
    }
    match response::reason(status) {
        "" => format!("status code {status}"),
        text => text.to_string(),
    }
}

/// Go's `removeHopByHopHeaders`.
pub fn remove_hop_by_hop(headers: &mut Vec<(String, String)>) {
    let mut named: Vec<String> = Vec::new();
    for (name, value) in headers.iter() {
        if !name.eq_ignore_ascii_case("connection") {
            continue;
        }
        for token in value.split(',') {
            let token = token.trim();
            if !token.is_empty() {
                named.push(token.to_ascii_lowercase());
            }
        }
    }
    headers.retain(|(name, _)| !named.contains(&name.to_ascii_lowercase()));
    headers.retain(|(name, _)| {
        !matches!(
            name.to_ascii_lowercase().as_str(),
            "connection"
                | "proxy-connection"
                | "proxy-authenticate"
                | "proxy-authorization"
                | "keep-alive"
                | "te"
                | "transfer-encoding"
                | "upgrade"
        )
    });
}

/// Writes the fields of `headers` sorted by canonical name, skipping the names in `exclude`.
fn write_headers(text: &mut String, headers: &[(String, String)], exclude: &[&str]) {
    let mut fields: Vec<(String, Vec<&str>)> = Vec::new();
    for (name, value) in headers {
        if !crate::http::wire::valid_header(name, value) {
            continue;
        }
        let key = canonical_header(name);
        if exclude
            .iter()
            .any(|excluded| key.eq_ignore_ascii_case(excluded))
        {
            continue;
        }
        match fields.iter_mut().find(|(known, _)| *known == key) {
            Some((_, values)) => values.push(value),
            None => fields.push((key, vec![value])),
        }
    }
    fields.sort_by(|(left, _), (right, _)| left.cmp(right));
    for (name, values) in fields {
        for value in values {
            text.push_str(&name);
            text.push_str(": ");
            text.push_str(&header_value(value));
            text.push_str("\r\n");
        }
    }
}

/// A header value cannot start a line of its own; Go replaces newlines with spaces.
fn header_value(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for character in value.chars() {
        out.push(if character == '\r' || character == '\n' {
            ' '
        } else {
            character
        });
    }
    out.trim_matches([' ', '\t']).to_string()
}

/// Go's `textproto.CanonicalMIMEHeaderKey`.
fn canonical_header(name: &str) -> String {
    let mut out = String::with_capacity(name.len());
    let mut upper = true;
    for character in name.chars() {
        if upper {
            out.extend(character.to_uppercase());
        } else {
            out.extend(character.to_lowercase());
        }
        upper = character == '-';
    }
    out
}

/// Drops an IPv6 zone identifier, as Go's `removeZone`.
fn remove_zone(authority: &str) -> String {
    if !authority.starts_with('[') {
        return authority.to_string();
    }
    let Some(end) = authority.rfind(']') else {
        return authority.to_string();
    };
    match authority[..end].rfind('%') {
        Some(zone) => format!("{}{}", &authority[..zone], &authority[end..]),
        None => authority.to_string(),
    }
}

/// Moves a message body to `writer` in `framing`, one pooled buffer at a time.
pub async fn copy_body<R, W>(reader: &mut R, writer: &mut W, framing: Framing) -> io::Result<()>
where
    R: AsyncBufRead + Unpin,
    W: AsyncWrite + Unpin,
{
    match framing {
        Framing::None => {}
        Framing::Length(length) => copy_exact(reader, writer, length).await?,
        Framing::Chunked => copy_chunks(reader, writer, true).await?,
        Framing::ChunkedDecoded => copy_chunks(reader, writer, false).await?,
        Framing::UntilEof => copy_until_eof(reader, writer).await?,
    }
    writer.flush().await
}

/// Copies exactly `length` bytes, failing when the peer sends fewer.
pub async fn copy_exact<R, W>(reader: &mut R, writer: &mut W, mut length: u64) -> io::Result<()>
where
    R: AsyncBufRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let mut buffer = ours_bufpool::stream_pool().get();
    while length > 0 {
        let want = buffer.capacity().min(length as usize);
        let read = reader.read(&mut buffer.spare_mut()[..want]).await?;
        if read == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "body ended early",
            ));
        }
        buffer.commit(read);
        writer.write_all(&buffer).await?;
        buffer.reset(0);
        length -= read as u64;
    }
    Ok(())
}

async fn copy_until_eof<R, W>(reader: &mut R, writer: &mut W) -> io::Result<()>
where
    R: AsyncBufRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let mut buffer = ours_bufpool::stream_pool().get();
    loop {
        let read = reader.read(&mut buffer.spare_mut()[..]).await?;
        if read == 0 {
            return Ok(());
        }
        buffer.commit(read);
        writer.write_all(&buffer).await?;
        buffer.reset(0);
    }
}

/// Copies a chunked body, keeping the coding when `keep_framing`, else its payload only.
async fn copy_chunks<R, W>(reader: &mut R, writer: &mut W, keep_framing: bool) -> io::Result<()>
where
    R: AsyncBufRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let mut line = Vec::new();
    loop {
        line.clear();
        read_line(reader, &mut line).await?;
        let size = chunk_size(&line)?;
        if keep_framing {
            write_line(writer, &line).await?;
        }
        if size == 0 {
            if keep_framing {
                let mut trailer = 0usize;
                loop {
                    line.clear();
                    read_line(reader, &mut line).await?;
                    trailer += line.len();
                    if trailer > MAX_TRAILER {
                        return Err(invalid("chunked trailer too large"));
                    }
                    write_line(writer, &line).await?;
                    if line == b"\r\n" || line == b"\n" {
                        return Ok(());
                    }
                }
            }
            return Ok(());
        }
        copy_exact(reader, writer, size).await?;
        line.clear();
        read_line(reader, &mut line).await?;
        if line != b"\r\n" && line != b"\n" {
            return Err(invalid("malformed chunk"));
        }
        if keep_framing {
            write_line(writer, &line).await?;
        }
    }
}

/// The size of a chunk from its line, ignoring extensions.
fn chunk_size(line: &[u8]) -> io::Result<u64> {
    let text = std::str::from_utf8(line).map_err(|_| invalid("malformed chunk size"))?;
    let size = text
        .trim_end_matches(['\r', '\n'])
        .split(';')
        .next()
        .unwrap_or_default()
        .trim();
    if size.is_empty() || size.len() > 16 || !size.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return Err(invalid("malformed chunk size"));
    }
    u64::from_str_radix(size, 16).map_err(|_| invalid("malformed chunk size"))
}

/// One line, its ending included, bounded by `MAX_LINE`.
pub async fn read_line<R: AsyncBufRead + Unpin>(
    reader: &mut R,
    line: &mut Vec<u8>,
) -> io::Result<()> {
    loop {
        let buffer = reader.fill_buf().await?;
        if buffer.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "line ended early",
            ));
        }
        let take = match buffer.iter().position(|&byte| byte == b'\n') {
            Some(index) => index + 1,
            None => buffer.len(),
        };
        if line.len() + take > MAX_LINE {
            return Err(invalid("line too long"));
        }
        line.extend_from_slice(&buffer[..take]);
        reader.consume(take);
        if line.last() == Some(&b'\n') {
            return Ok(());
        }
    }
}

fn parse_version(text: &str) -> Option<(u8, u8)> {
    let rest = text.strip_prefix("HTTP/")?;
    let (major, minor) = rest.split_once('.')?;
    if major.len() != 1 || minor.len() != 1 {
        return None;
    }
    Some((major.parse().ok()?, minor.parse().ok()?))
}

fn invalid(message: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message.into())
}

fn is_closed(error: &io::Error) -> bool {
    matches!(
        error.kind(),
        io::ErrorKind::UnexpectedEof | io::ErrorKind::ConnectionReset | io::ErrorKind::BrokenPipe
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;
    use tokio::io::BufReader;

    fn request(target: &str, headers: &[(&str, &str)]) -> Request {
        Request {
            method: "GET".into(),
            target: target.into(),
            major: 1,
            minor: 1,
            headers: headers
                .iter()
                .map(|(name, value)| (name.to_string(), value.to_string()))
                .collect(),
            host: String::new(),
        }
    }

    #[test]
    fn origin_forms() {
        assert_eq!(origin_form("http://example.com/a?b"), "/a?b");
        assert_eq!(origin_form("http://example.com"), "/");
        assert_eq!(origin_form("http://example.com?q"), "/?q");
        assert_eq!(origin_form("ws://example.com:9/x"), "/x");
        assert_eq!(
            target_authority("http://example.com:81/a"),
            Some("example.com:81")
        );
    }

    #[test]
    fn a_request_head_is_rewritten_for_the_origin() {
        let mut request = request(
            "http://example.com/a?b",
            &[
                ("Host", "ignored.example"),
                ("Proxy-Connection", "keep-alive"),
                ("X-Test", "1"),
                ("User-Agent", "curl/8"),
            ],
        );
        request.method = "POST".into();
        let head = String::from_utf8(request_head(&request, Framing::Length(3), None)).unwrap();
        assert_eq!(
            head,
            "POST /a?b HTTP/1.1\r\nHost: example.com\r\nUser-Agent: curl/8\r\nContent-Length: 3\r\nX-Test: 1\r\n\r\n"
        );
    }

    #[test]
    fn hop_by_hop_fields_named_by_connection_are_dropped() {
        let request = request(
            "http://example.com/",
            &[
                ("Connection", "X-Private, close"),
                ("X-Private", "1"),
                ("X-Kept", "2"),
            ],
        );
        let head = String::from_utf8(request_head(&request, Framing::None, None)).unwrap();
        assert!(!head.contains("X-Private"), "{head}");
        assert!(head.contains("X-Kept: 2\r\n"), "{head}");
        assert!(!head.contains("Connection"), "{head}");
    }

    #[test]
    fn a_chunked_request_is_forwarded_chunked() {
        let request = request("http://example.com/", &[("Transfer-Encoding", "chunked")]);
        let head = String::from_utf8(request_head(&request, Framing::Chunked, None)).unwrap();
        assert!(head.contains("Transfer-Encoding: chunked\r\n"), "{head}");
    }

    #[test]
    fn a_bodyless_get_gets_no_content_length() {
        let request = request("http://example.com/", &[("Content-Length", "0")]);
        let head = String::from_utf8(request_head(&request, Framing::None, None)).unwrap();
        assert!(!head.contains("Content-Length"), "{head}");
    }

    #[test]
    fn request_framing_follows_go() {
        let mut request = self::request("http://example.com/", &[("Content-Length", "5")]);
        assert_eq!(request_framing(&request).unwrap(), Framing::Length(5));
        request.headers = vec![
            ("Transfer-Encoding".into(), "chunked".into()),
            ("Content-Length".into(), "5".into()),
        ];
        assert_eq!(request_framing(&request).unwrap(), Framing::Chunked);
        request.headers = vec![("Transfer-Encoding".into(), "gzip".into())];
        assert!(request_framing(&request).is_err());
        request.headers = vec![
            ("Content-Length".into(), "1".into()),
            ("Content-Length".into(), "2".into()),
        ];
        assert!(request_framing(&request).is_err());
        request.headers = vec![("Content-Length".into(), "x".into())];
        assert!(request_framing(&request).is_err());
        request.headers = vec![("Transfer-Encoding".into(), "chunked".into())];
        request.minor = 0;
        assert_eq!(request_framing(&request).unwrap(), Framing::None);
    }

    async fn copied(framing: Framing, body: &[u8]) -> Vec<u8> {
        let mut reader = BufReader::new(Cursor::new(body.to_vec()));
        let mut out = Vec::new();
        copy_body(&mut reader, &mut out, framing).await.unwrap();
        out
    }

    #[tokio::test]
    async fn bodies_are_copied_by_framing() {
        assert_eq!(copied(Framing::Length(3), b"abcdef").await, b"abc");
        assert_eq!(copied(Framing::UntilEof, b"all").await, b"all");
        assert_eq!(
            copied(Framing::Chunked, b"3\r\nabc\r\n0\r\n\r\n").await,
            b"3\r\nabc\r\n0\r\n\r\n"
        );
        assert_eq!(
            copied(Framing::ChunkedDecoded, b"3\r\nabc\r\n2\r\nde\r\n0\r\n\r\n").await,
            b"abcde"
        );
        assert_eq!(
            copied(Framing::Chunked, b"3;x=y\r\nabc\r\n0\r\nX-T: 1\r\n\r\n").await,
            b"3;x=y\r\nabc\r\n0\r\nX-T: 1\r\n\r\n"
        );
        assert_eq!(
            copied(Framing::Chunked, b"3\nabc\n0\nX-T: 1\n\n").await,
            b"3\r\nabc\r\n0\r\nX-T: 1\r\n\r\n",
            "lines that end in a bare LF go on as CRLF"
        );
    }

    #[test]
    fn a_signed_content_length_is_refused_as_go_refuses_it() {
        assert!(content_length(["+5"].into_iter()).is_err());
        assert!(content_length(["-5"].into_iter()).is_err());
        assert_eq!(content_length(["5"].into_iter()), Ok(Some(5)));
    }

    #[tokio::test]
    async fn short_and_malformed_bodies_fail() {
        let mut reader = BufReader::new(Cursor::new(b"ab".to_vec()));
        let mut out = Vec::new();
        assert!(
            copy_body(&mut reader, &mut out, Framing::Length(3))
                .await
                .is_err()
        );
        let mut reader = BufReader::new(Cursor::new(b"zz\r\n".to_vec()));
        assert!(
            copy_body(&mut reader, &mut out, Framing::Chunked)
                .await
                .is_err()
        );
    }

    fn response(status: u16, headers: &[(&str, &str)]) -> ResponseHead {
        ResponseHead {
            major: 1,
            minor: 1,
            status,
            reason: String::new(),
            headers: headers
                .iter()
                .map(|(name, value)| (name.to_string(), value.to_string()))
                .collect(),
        }
    }

    #[test]
    fn content_length_keeps_the_full_decimal_range_in_both_directions() {
        let mut request = self::request("http://example.com/", &[]);
        request.method = "POST".into();
        let head = response(200, &[]);
        for length in [0, 9, 10, 65536, u64::MAX] {
            let expected = format!("Content-Length: {length}\r\n");
            let sent = request_head(&request, Framing::Length(length), None);
            assert!(
                String::from_utf8(sent).unwrap().contains(&expected),
                "request length {length}"
            );
            let plan = ResponsePlan {
                body: Framing::Length(length),
                content_length: Some(length),
                chunked: false,
                close: false,
            };
            let received = response_head(&request, &head, &plan, true);
            assert!(
                String::from_utf8(received).unwrap().contains(&expected),
                "response length {length}"
            );
        }
    }

    #[test]
    fn responses_are_planned_by_framing() {
        let request = self::request("http://example.com/", &[]);
        let plan =
            plan_response(&request, &response(200, &[("Content-Length", "5")]), true).unwrap();
        assert_eq!(
            (plan.body, plan.content_length, plan.chunked, plan.close),
            (Framing::Length(5), Some(5), false, false)
        );
        let plan = plan_response(
            &request,
            &response(200, &[("Transfer-Encoding", "chunked")]),
            true,
        )
        .unwrap();
        assert_eq!(
            (plan.body, plan.chunked, plan.close),
            (Framing::Chunked, true, false)
        );
        let plan = plan_response(&request, &response(200, &[]), true).unwrap();
        assert_eq!(
            (plan.body, plan.chunked, plan.close),
            (Framing::Chunked, true, false)
        );
        let plan = plan_response(&request, &response(204, &[]), true).unwrap();
        assert_eq!((plan.body, plan.content_length), (Framing::None, None));
        let mut head = self::request("http://example.com/", &[]);
        head.method = "HEAD".into();
        let plan = plan_response(&head, &response(200, &[("Content-Length", "7")]), true).unwrap();
        assert_eq!((plan.body, plan.content_length), (Framing::None, Some(7)));
    }

    #[test]
    fn an_http10_client_gets_decoded_chunks_and_a_close() {
        let mut request = self::request("http://example.com/", &[]);
        request.minor = 0;
        let plan = plan_response(
            &request,
            &response(200, &[("Transfer-Encoding", "chunked")]),
            true,
        )
        .unwrap();
        assert_eq!(
            (plan.body, plan.chunked, plan.close),
            (Framing::ChunkedDecoded, false, true)
        );
        let head =
            String::from_utf8(response_head(&request, &response(200, &[]), &plan, true)).unwrap();
        assert!(head.contains("Connection: close\r\n"), "{head}");
    }

    #[test]
    fn a_close_delimited_response_is_chunked_to_http11() {
        let request = self::request("http://example.com/", &[]);
        let head = response(200, &[("Connection", "close"), ("X-Test", "1")]);
        let plan = plan_response(&request, &head, true).unwrap();
        let text = String::from_utf8(response_head(&request, &head, &plan, true)).unwrap();
        assert!(text.starts_with("HTTP/1.1 200 OK\r\n"), "{text}");
        assert!(text.contains("Transfer-Encoding: chunked\r\n"), "{text}");
        assert!(text.contains("X-Test: 1\r\n"), "{text}");
        assert!(!text.contains("Connection: close"), "{text}");
    }

    #[test]
    fn reason_phrases_come_from_the_head_or_go() {
        assert_eq!(status_text(200, "Fine"), "Fine");
        assert_eq!(status_text(404, ""), "Not Found");
        assert_eq!(status_text(599, ""), "status code 599");
    }

    #[test]
    fn header_names_are_canonicalized() {
        assert_eq!(canonical_header("content-type"), "Content-Type");
        assert_eq!(canonical_header("X-Forwarded-For"), "X-Forwarded-For");
        assert_eq!(remove_zone("[fe80::1%eth0]:80"), "[fe80::1]:80");
    }

    #[tokio::test]
    async fn a_response_head_is_read_and_framed() {
        let data = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nX: y\r\n\r\nok".to_vec();
        let mut reader = BufReader::new(Cursor::new(data));
        let head = read_head(&mut reader).await.unwrap().unwrap();
        assert_eq!((head.status, head.reason.as_str()), (200, "OK"));
        assert_eq!(
            head.headers,
            vec![
                ("Content-Length".into(), "2".into()),
                ("X".into(), "y".into())
            ]
        );
        let mut body = Vec::new();
        copy_body(&mut reader, &mut body, Framing::Length(2))
            .await
            .unwrap();
        assert_eq!(body, b"ok");
    }

    #[tokio::test]
    async fn an_empty_upstream_is_not_a_head() {
        let mut reader = BufReader::new(Cursor::new(Vec::new()));
        assert!(read_head(&mut reader).await.unwrap().is_none());
    }

    #[tokio::test]
    async fn a_prefix_is_given_back_first() {
        let (near, mut far) = tokio::io::duplex(16);
        far.write_all(b"hello").await.unwrap();
        let stream = ours_api::Stream::Boxed(Box::new(near));
        let (read, _write) = tokio::io::split(stream);
        let mut source = BufReader::new(Source::new(b"abc".to_vec(), read));
        let mut data = [0u8; 8];
        let read = source.read(&mut data).await.unwrap();
        assert_eq!(&data[..read], b"abc");
        let read = source.read(&mut data).await.unwrap();
        assert_eq!(&data[..read], b"hello");
    }

    #[tokio::test]
    async fn a_pipelined_request_survives_a_body_read() {
        let (near, mut far) = tokio::io::duplex(64);
        far.write_all(b"next").await.unwrap();
        let stream = ours_api::Stream::Boxed(Box::new(near));
        let (read, _write) = tokio::io::split(stream);
        let mut source = Source::new(b"bodynext".to_vec(), read);
        let mut body = Vec::new();
        source
            .copy_body(&mut body, Framing::Length(4))
            .await
            .unwrap();
        assert_eq!(body, b"body");
        assert_eq!(source.take_rest(), b"next");
    }

    #[tokio::test]
    async fn a_connection_is_split_and_reunited_once_per_exchange() {
        let (near, mut far) = tokio::io::duplex(64);
        let stream = ours_api::Stream::Boxed(Box::new(near));
        let mut replay = Replay::new(Vec::new(), stream);
        // Each exchange takes the connection back; the second would panic if the first had
        // given back halves of different splits.
        for _ in 0..4 {
            let source = replay.take_source().unwrap();
            replay.put_source(source);
            let (rest, stream) = replay.take_stream().unwrap();
            assert!(rest.is_empty());
            replay = Replay::new(rest, stream);
        }
        // And the reunited connection is the one that was handed over: its write side still
        // reaches the peer.
        replay.write(b"out").await.unwrap();
        let mut back = [0u8; 3];
        far.read_exact(&mut back).await.unwrap();
        assert_eq!(&back, b"out");
    }
}
