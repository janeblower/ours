//! What the inbound answers an HTTP/3 request that is not a client's authentication
//! (`masquerade` in sing-box 1.14.4's `protocol/hysteria2/inbound.go`): a fixed answer, the files
//! of a directory as Go's `http.FileServer` serves them, or a site behind a reverse proxy as
//! `httputil.ReverseProxy` reaches it.

use std::io;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use ours_api::{Destination, Stream};
use ours_quic::{RecvStream, SendStream};
use ours_quinn_ext::h3::{self, Fields};
use tokio::io::AsyncReadExt;

use crate::options::Hysteria2InboundOptions;

/// The largest request body passed on to the site behind the proxy.
const MAX_REQUEST_BODY: usize = 1 << 20;
/// What a file or a proxied body is sent in.
const CHUNK: usize = 64 * 1024;
/// How long one step of an answer waits on the peer: one that stops reading or sending would
/// otherwise hold the answer's body, file or connection to the site for good.
const STALL: Duration = Duration::from_secs(30);

async fn timed<T>(step: impl Future<Output = io::Result<T>>) -> io::Result<T> {
    tokio::time::timeout(STALL, step)
        .await
        .map_err(|_| io::Error::from(io::ErrorKind::TimedOut))?
}

pub enum Masquerade {
    Fixed {
        status: String,
        headers: Vec<(String, String)>,
        body: Vec<u8>,
    },
    Directory(PathBuf),
    Proxy(Box<Proxy>),
}

pub struct Proxy {
    target: ours_http::Url,
    /// The path of the target, which every request's path is joined to.
    path: String,
    query: String,
    rewrite_host: bool,
    client: ours_http::Client,
}

impl Masquerade {
    pub fn new(
        options: &Hysteria2InboundOptions,
        services: &ours_api::Services,
    ) -> Result<Masquerade, String> {
        let Some(masquerade) = options
            .masquerade
            .as_ref()
            .filter(|masquerade| !masquerade.type_name.is_empty())
        else {
            // `http.NotFoundHandler`.
            return Ok(Masquerade::Fixed {
                status: "404".to_string(),
                headers: plain_text(),
                body: b"404 page not found\n".to_vec(),
            });
        };
        match masquerade.type_name.as_str() {
            "string" => {
                let options = &masquerade.string_options;
                Ok(Masquerade::Fixed {
                    status: match options.status_code {
                        0 => "200".to_string(),
                        code @ 100..=599 => code.to_string(),
                        code => {
                            return Err(format!("masquerade: status_code {code} is not 100–599"));
                        }
                    },
                    headers: options
                        .headers
                        .iter()
                        .flat_map(|(name, values)| {
                            values
                                .0
                                .iter()
                                .map(move |value| (name.to_ascii_lowercase(), value.clone()))
                        })
                        .collect(),
                    body: options.content.clone().into_bytes(),
                })
            }
            "file" => {
                let directory =
                    PathBuf::from(ours_config::expand_env(&masquerade.file_options.directory));
                match std::fs::read_dir(&directory) {
                    Err(error) if error.kind() != io::ErrorKind::NotFound => {
                        return Err(format!("read masquerade directory: {error}"));
                    }
                    _ => {}
                }
                Ok(Masquerade::Directory(directory))
            }
            "proxy" => Proxy::new(
                &masquerade.proxy_options.url,
                masquerade.proxy_options.rewrite_host,
                &ours_tls_options::Tls::of(services)?,
            )
            .map(|proxy| Masquerade::Proxy(Box::new(proxy))),
            kind => Err(format!("unknown masquerade type: {kind}")),
        }
    }

    /// Answers the request of `fields`, whose body is still on `receive`, and ends the stream;
    /// the answer is dated `now`.
    pub async fn serve(
        &self,
        fields: &Fields,
        send: &mut SendStream,
        receive: &mut RecvStream,
        now: SystemTime,
    ) -> io::Result<()> {
        match self {
            Masquerade::Fixed {
                status,
                headers,
                body,
            } => {
                let head_only = field(fields, ":method") == "HEAD";
                let mut response = vec![(":status".to_string(), status.clone())];
                response.extend(headers.iter().cloned());
                if !head_only
                    && !body.is_empty()
                    && !response.iter().any(|(name, _)| name == "content-type")
                {
                    response.push(("content-type".to_string(), sniff(body).to_string()));
                }
                finish(&mut response, Some(body.len()), now);
                let response: Vec<(&str, &str)> = response
                    .iter()
                    .map(|(name, value)| (name.as_str(), value.as_str()))
                    .collect();
                timed(h3::respond(
                    send,
                    &response,
                    if head_only { &[] } else { body },
                ))
                .await
            }
            Masquerade::Directory(directory) => serve_file(directory, fields, send, now).await,
            Masquerade::Proxy(proxy) => proxy.serve(fields, send, receive, now).await,
        }
    }
}

/// What quic-go's server adds to the head a handler wrote: `content-length` when the whole body
/// fit in what it holds back before sending the head, and `date`.
fn finish(head: &mut Vec<(String, String)>, body: Option<usize>, now: SystemTime) {
    const HELD_BACK: usize = 4096;
    let status = head
        .iter()
        .find(|(name, _)| name == ":status")
        .map_or("", |(_, value)| value.as_str());
    let bodiless = status.starts_with('1') || status == "204" || status == "304";
    if let Some(length) = body
        && length < HELD_BACK
        && !bodiless
        && !head.iter().any(|(name, _)| name == "content-length")
    {
        head.push(("content-length".to_string(), length.to_string()));
    }
    if !head.iter().any(|(name, _)| name == "date") {
        head.push(("date".to_string(), http_date(now)));
    }
}

fn plain_text() -> Vec<(String, String)> {
    vec![
        (
            "content-type".to_string(),
            "text/plain; charset=utf-8".to_string(),
        ),
        ("x-content-type-options".to_string(), "nosniff".to_string()),
    ]
}

fn field<'a>(fields: &'a Fields, name: &str) -> &'a str {
    h3::field(fields, name).unwrap_or_default()
}

/// The path of a request, percent-decoded, and its query.
pub fn split_target(target: &str) -> (String, &str) {
    let (path, query) = target.split_once('?').unwrap_or((target, ""));
    (percent_decode(path), query)
}

pub fn percent_decode(text: &str) -> String {
    let bytes = text.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut at = 0;
    while at < bytes.len() {
        let hex = |byte: u8| (byte as char).to_digit(16);
        if bytes[at] == b'%'
            && let (Some(high), Some(low)) = (
                bytes.get(at + 1).copied().and_then(hex),
                bytes.get(at + 2).copied().and_then(hex),
            )
        {
            out.push((high * 16 + low) as u8);
            at += 3;
            continue;
        }
        out.push(bytes[at]);
        at += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// Go's `path.Clean` of a path that starts with a slash.
pub fn clean(path: &str) -> String {
    let mut parts: Vec<&str> = Vec::new();
    for part in path.split('/') {
        match part {
            "" | "." => {}
            ".." => {
                parts.pop();
            }
            part => parts.push(part),
        }
    }
    format!("/{}", parts.join("/"))
}

/// `path.Base`.
fn base(path: &str) -> &str {
    match path.trim_end_matches('/') {
        "" => "/",
        trimmed => trimmed.rsplit('/').next().unwrap_or(trimmed),
    }
}

/// What a file request is answered with: a whole response, or a part of a file after a head.
pub enum Reply {
    Whole {
        head: Vec<(String, String)>,
        body: Vec<u8>,
    },
    File {
        head: Vec<(String, String)>,
        file: std::fs::File,
        start: u64,
        length: u64,
    },
}

impl Reply {
    fn whole(status: &str, headers: Vec<(String, String)>, body: impl Into<Vec<u8>>) -> Reply {
        let mut head = vec![(":status".to_string(), status.to_string())];
        head.extend(headers);
        Reply::Whole {
            head,
            body: body.into(),
        }
    }

    fn error(status: &str, message: &str) -> Reply {
        Reply::whole(status, plain_text(), format!("{message}\n"))
    }

    /// `localRedirect`: the location as given, relative, with the request's query.
    fn redirect(location: &str, query: &str) -> Reply {
        let location = if query.is_empty() {
            location.to_string()
        } else {
            format!("{location}?{query}")
        };
        Reply::whole("301", vec![("location".to_string(), location)], Vec::new())
    }

    fn failed(error: &io::Error) -> Reply {
        match error.kind() {
            io::ErrorKind::NotFound
            | io::ErrorKind::NotADirectory
            | io::ErrorKind::InvalidFilename => Reply::error("404", "404 page not found"),
            io::ErrorKind::PermissionDenied => Reply::error("403", "403 Forbidden"),
            _ => Reply::error("500", "500 Internal Server Error"),
        }
    }
}

/// `http.FileServer(http.Dir(directory))`: a file, the `index.html` of a directory, or the
/// directory's list, with `Last-Modified`, `If-Modified-Since` and a single `Range`.
async fn serve_file(
    directory: &Path,
    fields: &Fields,
    send: &mut SendStream,
    now: SystemTime,
) -> io::Result<()> {
    let (directory, request) = (directory.to_path_buf(), fields.clone());
    let reply = tokio::task::spawn_blocking(move || answer(&directory, &request))
        .await
        .map_err(io::Error::other)?;
    let head_only = field(fields, ":method") == "HEAD";
    match reply {
        Reply::Whole { mut head, body } => {
            finish(&mut head, Some(body.len()), now);
            let head: Vec<(&str, &str)> = head
                .iter()
                .map(|(name, value)| (name.as_str(), value.as_str()))
                .collect();
            timed(h3::respond(
                send,
                &head,
                if head_only { &[] } else { &body },
            ))
            .await
        }
        Reply::File {
            mut head,
            file,
            start,
            length,
        } => {
            finish(&mut head, None, now);
            let head: Vec<(&str, &str)> = head
                .iter()
                .map(|(name, value)| (name.as_str(), value.as_str()))
                .collect();
            timed(h3::respond_head(send, &head)).await?;
            let file = Arc::new(file);
            let mut sent = 0;
            while !head_only && sent < length {
                let (file, offset, want) = (
                    Arc::clone(&file),
                    start + sent,
                    (length - sent).min(CHUNK as u64) as usize,
                );
                let chunk = tokio::task::spawn_blocking(move || {
                    let mut chunk = vec![0u8; want];
                    let read = std::os::unix::fs::FileExt::read_at(&*file, &mut chunk, offset)?;
                    chunk.truncate(read);
                    Ok::<_, io::Error>(chunk)
                })
                .await
                .map_err(io::Error::other)??;
                if chunk.is_empty() {
                    break;
                }
                timed(h3::send_data(send, &chunk)).await?;
                sent += chunk.len() as u64;
            }
            send.finish().map_err(io::Error::other)
        }
    }
}

/// `serveFile` and `serveContent` up to the body.
pub fn answer(directory: &Path, fields: &Fields) -> Reply {
    let (path, query) = split_target(field(fields, ":path"));
    let url = if path.starts_with('/') {
        path
    } else {
        format!("/{path}")
    };
    if url.ends_with("/index.html") {
        return Reply::redirect("./", query);
    }
    let mut file = directory.join(clean(&url).trim_start_matches('/'));
    let mut metadata = match std::fs::metadata(&file) {
        Ok(metadata) => metadata,
        Err(error) => return Reply::failed(&error),
    };
    if metadata.is_dir() && !url.ends_with('/') {
        return Reply::redirect(&format!("{}/", base(&url)), query);
    }
    if !metadata.is_dir() && url.ends_with('/') {
        return Reply::redirect(&format!("../{}", base(&url)), query);
    }
    if metadata.is_dir() {
        let index = file.join("index.html");
        if let Ok(found) = std::fs::metadata(&index) {
            (file, metadata) = (index, found);
        }
    }
    let last_modified: Vec<(String, String)> = metadata
        .modified()
        .ok()
        .map(|modified| ("last-modified".to_string(), http_date(modified)))
        .into_iter()
        .collect();
    if not_modified(fields, metadata.modified().ok()) {
        return Reply::whole("304", last_modified, Vec::new());
    }
    if metadata.is_dir() {
        let Ok(list) = list(&file) else {
            return Reply::error("500", "Error reading directory");
        };
        let mut headers = vec![(
            "content-type".to_string(),
            "text/html; charset=utf-8".to_string(),
        )];
        headers.extend(last_modified);
        return Reply::whole("200", headers, list);
    }
    let content = match std::fs::File::open(&file) {
        Ok(content) => content,
        Err(error) => return Reply::failed(&error),
    };
    let size = metadata.len();
    let content_type = match content_type(&file) {
        Some(known) => known,
        None => {
            let mut start = vec![0u8; 512];
            let read = std::os::unix::fs::FileExt::read_at(&content, &mut start, 0).unwrap_or(0);
            sniff(&start[..read])
        }
    };
    let (status, start, length) = match range(field(fields, "range"), size) {
        Ok(Some((start, length))) => ("206", start, length),
        Ok(None) => ("200", 0, size),
        Err(()) => {
            let mut headers = vec![("content-range".to_string(), format!("bytes */{size}"))];
            headers.extend(plain_text());
            return Reply::whole("416", headers, "invalid range: failed to overlap\n");
        }
    };
    let mut head = vec![
        (":status".to_string(), status.to_string()),
        ("accept-ranges".to_string(), "bytes".to_string()),
        ("content-length".to_string(), length.to_string()),
        ("content-type".to_string(), content_type.to_string()),
    ];
    head.extend(last_modified);
    if status == "206" {
        head.push((
            "content-range".to_string(),
            format!("bytes {start}-{}/{size}", start + length - 1),
        ));
    }
    Reply::File {
        head,
        file: content,
        start,
        length,
    }
}

/// `dirList`: the entries by name, a directory's with a slash.
fn list(directory: &Path) -> io::Result<String> {
    let mut entries = Vec::new();
    for entry in std::fs::read_dir(directory)? {
        let entry = entry?;
        let mut name = entry.file_name().to_string_lossy().into_owned();
        if entry.file_type().is_ok_and(|kind| kind.is_dir()) {
            name.push('/');
        }
        entries.push(name);
    }
    entries.sort();
    let mut page = String::from(
        "<!doctype html>\n<meta name=\"viewport\" content=\"width=device-width\">\n<pre>\n",
    );
    for name in entries {
        page.push_str(&format!(
            "<a href=\"{}\">{}</a>\n",
            escape_path(&name),
            escape_html(&name)
        ));
    }
    page.push_str("</pre>\n");
    Ok(page)
}

/// A name as `url.URL{Path: name}.String()` writes it, with `./` before a first segment that
/// holds a colon.
pub fn escape_path(name: &str) -> String {
    let mut out = String::new();
    for byte in name.bytes() {
        match byte {
            b'A'..=b'Z'
            | b'a'..=b'z'
            | b'0'..=b'9'
            | b'-'
            | b'_'
            | b'.'
            | b'~'
            | b'$'
            | b'&'
            | b'+'
            | b','
            | b'/'
            | b':'
            | b';'
            | b'='
            | b'@'
            | b'!'
            | b'\''
            | b'('
            | b')'
            | b'*' => out.push(byte as char),
            byte => out.push_str(&format!("%{byte:02X}")),
        }
    }
    let first = out.split('/').next().unwrap_or_default();
    if first.contains(':') {
        out.insert_str(0, "./");
    }
    out
}

fn escape_html(text: &str) -> String {
    text.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&#34;")
        .replace('\'', "&#39;")
}

/// Go's built-in types by extension (`mime.TypeByExtension` without the system's tables).
fn content_type(file: &Path) -> Option<&'static str> {
    let extension = file.extension()?.to_str()?.to_ascii_lowercase();
    Some(match extension.as_str() {
        "avif" => "image/avif",
        "css" => "text/css; charset=utf-8",
        "gif" => "image/gif",
        "htm" | "html" => "text/html; charset=utf-8",
        "jpeg" | "jpg" => "image/jpeg",
        "js" | "mjs" => "text/javascript; charset=utf-8",
        "json" => "application/json",
        "pdf" => "application/pdf",
        "png" => "image/png",
        "svg" => "image/svg+xml",
        "wasm" => "application/wasm",
        "webp" => "image/webp",
        "xml" => "text/xml; charset=utf-8",
        _ => return None,
    })
}

/// As much of `http.DetectContentType` as tells a page and text from the rest.
fn sniff(start: &[u8]) -> &'static str {
    let text = start
        .iter()
        .position(|byte| !byte.is_ascii_whitespace())
        .map_or(&[][..], |at| &start[at..]);
    const PAGES: &[&[u8]] = &[
        b"<!DOCTYPE HTML",
        b"<HTML",
        b"<HEAD",
        b"<SCRIPT",
        b"<IFRAME",
        b"<H1",
        b"<DIV",
        b"<FONT",
        b"<TABLE",
        b"<A",
        b"<STYLE",
        b"<TITLE",
        b"<B",
        b"<BODY",
        b"<BR",
        b"<P",
        b"<!--",
    ];
    let page = PAGES.iter().any(|tag| {
        text.len() > tag.len()
            && text[..tag.len()].eq_ignore_ascii_case(tag)
            && (text[tag.len()] == b' ' || text[tag.len()] == b'>' || tag == b"<!--")
    });
    if page {
        return "text/html; charset=utf-8";
    }
    if start.starts_with(b"%PDF-") {
        return "application/pdf";
    }
    if start.starts_with(b"\x89PNG\x0D\x0A\x1A\x0A") {
        return "image/png";
    }
    if start.starts_with(b"\xFF\xD8\xFF") {
        return "image/jpeg";
    }
    if start.starts_with(b"GIF87a") || start.starts_with(b"GIF89a") {
        return "image/gif";
    }
    let binary = start
        .iter()
        .any(|&byte| matches!(byte, 0x00..=0x08 | 0x0B | 0x0E..=0x1A | 0x1C..=0x1F));
    if binary {
        "application/octet-stream"
    } else {
        "text/plain; charset=utf-8"
    }
}

/// `If-Modified-Since` of a GET or HEAD when no `If-None-Match` overrides it: whether the file
/// has not changed since.
fn not_modified(fields: &Fields, modified: Option<SystemTime>) -> bool {
    let method = field(fields, ":method");
    if (method != "GET" && method != "HEAD") || !field(fields, "if-none-match").is_empty() {
        return false;
    }
    let (Some(since), Some(modified)) = (
        parse_http_date(field(fields, "if-modified-since")),
        modified,
    ) else {
        return false;
    };
    let modified = modified
        .duration_since(UNIX_EPOCH)
        .map_or(0, |since_epoch| since_epoch.as_secs());
    modified <= since
}

/// A single range of `size` bytes: its start and length. `Ok(None)` for none, or for several,
/// which are sent as the whole; `Err` for one that does not overlap.
fn range(header: &str, size: u64) -> Result<Option<(u64, u64)>, ()> {
    let Some(spec) = header.strip_prefix("bytes=") else {
        return Ok(None);
    };
    if spec.contains(',') {
        return Ok(None);
    }
    let Some((first, last)) = spec.trim().split_once('-') else {
        return Ok(None);
    };
    let (first, last) = (first.trim(), last.trim());
    let (start, end) = if first.is_empty() {
        let Ok(suffix) = last.parse::<u64>() else {
            return Ok(None);
        };
        if suffix == 0 {
            return Err(());
        }
        (size.saturating_sub(suffix), size)
    } else {
        let Ok(start) = first.parse::<u64>() else {
            return Ok(None);
        };
        if start >= size {
            return Err(());
        }
        let end = match last {
            "" => size,
            last => match last.parse::<u64>() {
                Ok(last) if last >= start => last.saturating_add(1).min(size),
                _ => return Ok(None),
            },
        };
        (start, end)
    };
    if size == 0 {
        return Ok(None);
    }
    Ok(Some((start, end - start)))
}

const DAYS: [&str; 7] = ["Thu", "Fri", "Sat", "Sun", "Mon", "Tue", "Wed"];
const MONTHS: [&str; 12] = [
    "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
];

/// `http.TimeFormat`: `Mon, 02 Jan 2006 15:04:05 GMT`.
pub fn http_date(time: SystemTime) -> String {
    let seconds = time
        .duration_since(UNIX_EPOCH)
        .unwrap_or(Duration::ZERO)
        .as_secs();
    let (days, rest) = (seconds / 86_400, seconds % 86_400);
    let (year, month, day) = ours_clock::civil_from_days(days as i64);
    format!(
        "{}, {day:02} {} {year:04} {:02}:{:02}:{:02} GMT",
        DAYS[(days % 7) as usize],
        MONTHS[(month - 1) as usize],
        rest / 3600,
        rest % 3600 / 60,
        rest % 60
    )
}

pub fn parse_http_date(text: &str) -> Option<u64> {
    let mut parts = text.split_whitespace();
    let (_, day, month, year, time, zone) = (
        parts.next()?,
        parts.next()?,
        parts.next()?,
        parts.next()?,
        parts.next()?,
        parts.next()?,
    );
    if zone != "GMT" {
        return None;
    }
    let month = MONTHS.iter().position(|name| *name == month)? as u32 + 1;
    let (day, year) = (day.parse::<u32>().ok()?, year.parse::<i64>().ok()?);
    let mut clock = time.split(':').map(|part| part.parse::<u64>().ok());
    let (hour, minute, second) = (clock.next()??, clock.next()??, clock.next()??);
    if !(1..=31).contains(&day)
        || !(1970..=9999).contains(&year)
        || hour > 23
        || minute > 59
        || second > 60
    {
        return None;
    }
    let days = u64::try_from(ours_clock::days_from_civil(year, month, day)).ok()?;
    Some(days * 86_400 + hour * 3600 + minute * 60 + second)
}

async fn bad_gateway(send: &mut SendStream, now: SystemTime) -> io::Result<()> {
    let mut head = vec![(":status".to_string(), "502".to_string())];
    finish(&mut head, Some(0), now);
    let head: Vec<(&str, &str)> = head
        .iter()
        .map(|(name, value)| (name.as_str(), value.as_str()))
        .collect();
    timed(h3::respond(send, &head, &[])).await
}

/// Headers that belong to one connection, not to the request or response it carries.
const HOP_BY_HOP: &[&str] = &[
    "connection",
    "proxy-connection",
    "keep-alive",
    "proxy-authenticate",
    "proxy-authorization",
    "te",
    "trailer",
    "transfer-encoding",
    "upgrade",
];

/// Opens connections to the site directly, as Go's default transport does.
struct Direct;

impl ours_http::Dialer for Direct {
    fn dial(&self, destination: Destination) -> ours_http::BoxFuture<io::Result<Stream>> {
        Box::pin(async move {
            let stream = match destination {
                Destination::Socket(address) => tokio::net::TcpStream::connect(address).await?,
                Destination::Domain(host, port) => {
                    tokio::net::TcpStream::connect((host.as_ref(), port)).await?
                }
            };
            Ok(Stream::Tcp(stream))
        })
    }
}

impl Proxy {
    fn new(url: &str, rewrite_host: bool, tls: &ours_tls_options::Tls) -> Result<Proxy, String> {
        let target =
            ours_http::Url::parse(url).map_err(|error| format!("parse masquerade URL: {error}"))?;
        let (path, query) = target
            .target
            .split_once('?')
            .map_or((target.target.clone(), String::new()), |(path, query)| {
                (path.to_string(), query.to_string())
            });
        let options = ours_http::Options {
            version: ours_http::Version::Http1,
            max_body_size: u64::MAX,
            ..ours_http::Options::default()
        };
        let client = ours_http::Client::with_dialer(options, tls, Arc::new(Direct))
            .map_err(|error| error.to_string())?;
        Ok(Proxy {
            target,
            path,
            query,
            rewrite_host,
            client,
        })
    }

    /// The URL a request for `target` goes to: `ProxyRequest.SetURL`, the paths joined by one
    /// slash and the queries by an ampersand.
    fn url(&self, target: &str) -> ours_http::Url {
        let (path, query) = target.split_once('?').unwrap_or((target, ""));
        let path = match (self.path.ends_with('/'), path.starts_with('/')) {
            (true, true) => format!("{}{}", self.path, &path[1..]),
            (false, false) => format!("{}/{path}", self.path),
            _ => format!("{}{path}", self.path),
        };
        let query = match (self.query.is_empty(), query.is_empty()) {
            (true, _) => query.to_string(),
            (false, true) => self.query.clone(),
            (false, false) => format!("{}&{query}", self.query),
        };
        let target = if query.is_empty() {
            path
        } else {
            format!("{path}?{query}")
        };
        ours_http::Url {
            target,
            ..self.target.clone()
        }
    }

    async fn serve(
        &self,
        fields: &Fields,
        send: &mut SendStream,
        receive: &mut RecvStream,
        now: SystemTime,
    ) -> io::Result<()> {
        let Ok(method) = field(fields, ":method").parse::<http::Method>() else {
            return bad_gateway(send, now).await;
        };
        if method == http::Method::CONNECT {
            return bad_gateway(send, now).await;
        }
        let body = timed(h3::read_body(receive, MAX_REQUEST_BODY)).await?;
        let mut request = ours_http::RequestHead::new(method, self.url(field(fields, ":path")));
        if !self.rewrite_host {
            request.host =
                Some(field(fields, ":authority").to_string()).filter(|host| !host.is_empty());
        }
        let connection = field(fields, "connection").to_ascii_lowercase();
        for (name, value) in fields {
            let name = name.to_ascii_lowercase();
            let dropped = name.starts_with(':')
                || name == "host"
                || name == "content-length"
                || HOP_BY_HOP.contains(&name.as_str())
                || connection.split(',').any(|listed| listed.trim() == name)
                // `Rewrite` leaves the forwarding headers to the rewrite, which sets none.
                || matches!(name.as_str(), "forwarded" | "x-forwarded-for" | "x-forwarded-host" | "x-forwarded-proto");
            if !dropped {
                request.headers.push((name, value.clone()));
            }
        }
        if !body.is_empty()
            || matches!(
                request.method,
                http::Method::POST | http::Method::PUT | http::Method::PATCH
            )
        {
            request.body = Some(body);
        }
        let response = match self.client.send(&request).await {
            Ok(response) => response,
            Err(_) => return bad_gateway(send, now).await,
        };
        let status = response.status.to_string();
        let connection = response
            .header("connection")
            .unwrap_or_default()
            .to_ascii_lowercase();
        let mut head = vec![(":status", status.as_str())];
        head.extend(
            response
                .headers()
                .iter()
                .filter(|(name, _)| {
                    let name = name.to_ascii_lowercase();
                    !HOP_BY_HOP.contains(&name.as_str())
                        && !connection.split(',').any(|listed| listed.trim() == name)
                })
                .map(|(name, value)| (name.as_str(), value.as_str())),
        );
        let date = http_date(now);
        if !head
            .iter()
            .any(|(name, _)| name.eq_ignore_ascii_case("date"))
        {
            head.push(("date", date.as_str()));
        }
        timed(h3::respond_head(send, &head)).await?;
        let mut body = response.into_body();
        let mut chunk = vec![0u8; CHUNK];
        loop {
            let read = body.read(&mut chunk).await?;
            if read == 0 {
                break;
            }
            timed(h3::send_data(send, &chunk[..read])).await?;
        }
        send.finish().map_err(io::Error::other)
    }
}
