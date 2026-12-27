//! An HTTP client for what ours downloads and speaks itself: remote rule-sets and DNS over
//! HTTPS (a `GET` read in full), and the tunnels of `ws`, `httpupgrade` and `grpc-lite` (a
//! `CONNECT` tunnel or an HTTP/1.1 upgrade, both to a raw stream).
//!
//! HTTP/1.1 is the base: each request has a connection of its own, closed after the response.
//! HTTP/2 pools one connection to a server and carries every request and tunnel over it. The
//! version comes from `http_client`/`http_clients` options and is never silently lowered: an
//! explicitly chosen version fails where it cannot be spoken, `auto` falls back to HTTP/1.1.

mod h2;
mod options;

use ours_api::lock;
use ours_http_client::{error, http1, pool, url};

use std::collections::{HashMap, HashSet};
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};

use ours_api::tls::TlsClient;
use ours_api::{Destination, Metadata, Network, Outbound, Stream};
use ours_codec::types::Listable;
use ours_tls_options::Tls;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite};

pub use error::Error;
pub use options::{Options, Version};
pub use url::Url;

/// Product identifier for downloads initiated by ours.
pub const USER_AGENT: &str = concat!("ours/", env!("CARGO_PKG_VERSION"));

/// How many redirects a request follows, as Go's client does.
const MAX_REDIRECTS: usize = 10;

/// Whether a redirect left the host the request began at (a subdomain of it stays, as Go's
/// `shouldCopyHeaderOnRedirect` has it) or went from TLS to plain HTTP.
fn moved_away(first: &Url, to: &Url) -> bool {
    let (from, host) = (
        first.host.to_ascii_lowercase(),
        to.host.to_ascii_lowercase(),
    );
    let same = host == from || host.ends_with(&format!(".{from}"));
    !same || (first.https && !to.https)
}

/// How long [`Client::get`] waits for the response, and then for each piece of its body: a
/// server that took the request and went silent must not hold a periodic download forever.
const STALL: std::time::Duration = std::time::Duration::from_secs(30);

/// `scheme://host/…` of `url`: the path, query and user info of a subscription or a list URL
/// often carry the account token, and errors end up in logs and the Admin API.
pub fn redact(url: &str) -> String {
    let (scheme, rest) = url.split_once("://").unwrap_or(("", url));
    let host = rest.split(['/', '?', '#']).next().unwrap_or("");
    let host = host.rsplit_once('@').map_or(host, |(_, host)| host);
    format!("{scheme}://{host}/…")
}

fn stalled() -> std::io::Error {
    std::io::Error::new(
        std::io::ErrorKind::TimedOut,
        format!("timed out: nothing received for {}s", STALL.as_secs()),
    )
}

pub use ours_http_client::{BoxFuture, Io, Secured};

/// Opens TCP connections. Its destination is where the connection goes; a detour, a bind
/// address and the rest of the dialer options are the dialer's business, not the client's.
pub trait Dialer: Send + Sync {
    fn dial(&self, destination: Destination) -> BoxFuture<std::io::Result<Stream>>;
}

/// The dialer of an outbound, as `Context` builds it: a client reaches the server the way the
/// configuration says.
pub struct OutboundDialer(pub Arc<dyn Outbound>);

impl Dialer for OutboundDialer {
    fn dial(&self, destination: Destination) -> BoxFuture<std::io::Result<Stream>> {
        let outbound = Arc::clone(&self.0);
        Box::pin(async move {
            let unspecified = SocketAddr::from(([0, 0, 0, 0], 0));
            let metadata = Metadata::new("".into(), "", Network::Tcp, unspecified, destination);
            outbound.connect_stream(&metadata).await
        })
    }
}

/// A request as the client sends it.
pub struct RequestHead {
    pub method: http::Method,
    pub url: Url,
    /// The `Host` header, when it is not the URL's host.
    pub host: Option<String>,
    pub headers: Vec<(String, String)>,
    /// The body, sent in one go: a `CONNECT` tunnel and an upgrade write through the stream
    /// instead.
    pub body: Option<Vec<u8>>,
}

impl RequestHead {
    pub fn new(method: http::Method, url: Url) -> RequestHead {
        RequestHead {
            method,
            url,
            host: None,
            headers: Vec::new(),
            body: None,
        }
    }

    /// A `POST` of `url` with `body`, for a DNS query over HTTPS.
    pub fn post(url: &str, body: Vec<u8>) -> Result<RequestHead, Error> {
        let mut head = RequestHead::new(http::Method::POST, Url::parse(url)?);
        head.body = Some(body);
        Ok(head)
    }

    /// A `GET` of `url`.
    pub fn get(url: &str) -> Result<RequestHead, Error> {
        Ok(RequestHead::new(http::Method::GET, Url::parse(url)?))
    }

    pub fn header(mut self, name: &str, value: &str) -> RequestHead {
        self.headers.push((name.to_string(), value.to_string()));
        self
    }
}

/// A response head with its body still to be read.
pub struct ResponseStream {
    pub status: u16,
    /// The status line after the code, as Go's `Response.Status` has it: `404 Not Found`.
    pub status_text: String,
    headers: Vec<(String, Vec<u8>)>,
    body: Box<dyn Io>,
    /// Keeps an HTTP/2 stream counted against its connection, and its `max_concurrent_streams`
    /// reservation, for as long as the body lives.
    slot: Option<pool::Slot>,
    /// The largest body `read_all` accepts.
    max_body_size: u64,
}

impl ResponseStream {
    pub(crate) fn new(
        status: u16,
        status_text: String,
        headers: Vec<(String, Vec<u8>)>,
        body: Box<dyn Io>,
        slot: Option<pool::Slot>,
        max_body_size: u64,
    ) -> ResponseStream {
        ResponseStream {
            status,
            status_text,
            headers,
            body,
            slot,
            max_body_size,
        }
    }

    /// The first value of a header, named in any case; `None` also for one that is not UTF-8.
    pub fn header(&self, name: &str) -> Option<&str> {
        header(&self.headers, name)
    }

    /// Every header, in the order received.
    pub fn headers(&self) -> &[(String, Vec<u8>)] {
        &self.headers
    }

    /// The body, as a stream: it keeps its HTTP/2 connection busy, and its stream counted, until
    /// it ends. The guard travels with the body rather than dying with this head.
    pub fn into_body(self) -> Box<dyn Io> {
        let ResponseStream { body, slot, .. } = self;
        match slot {
            Some(slot) => Box::new(GuardedBody { body, slot }),
            None => body,
        }
    }

    /// The body, read to its end.
    pub async fn read_all(self) -> Result<FullResponse, Error> {
        let mut body = Vec::new();
        let max = self.max_body_size;
        self.body.take(max + 1).read_to_end(&mut body).await?;
        if body.len() as u64 > max {
            return Err(Error::Failed(format!(
                "response body exceeds the {max}-byte limit"
            )));
        }
        Ok(FullResponse {
            status: self.status,
            status_text: self.status_text,
            headers: self.headers,
            body,
        })
    }
}

impl ResponseStream {
    /// The body, read to its end, failing once the server sends nothing for [`STALL`].
    async fn read_all_stalling(mut self, max_bytes: u64) -> Result<FullResponse, Error> {
        let max = self.max_body_size.min(max_bytes);
        // Grown by doubling, a large body would be held twice over while it is copied.
        let length = self
            .header("Content-Length")
            .and_then(|length| length.parse().ok());
        let mut body = Vec::with_capacity(length.unwrap_or(0).min(max) as usize);
        let mut chunk = vec![0u8; 16 * 1024];
        loop {
            let read = match tokio::time::timeout(STALL, self.body.read(&mut chunk)).await {
                Ok(read) => read?,
                Err(_) => return Err(stalled().into()),
            };
            if read == 0 {
                break;
            }
            if body.len() as u64 + read as u64 > max {
                return Err(Error::Failed(format!(
                    "response body exceeds the {max}-byte limit"
                )));
            }
            body.extend_from_slice(&chunk[..read]);
        }
        Ok(FullResponse {
            status: self.status,
            status_text: self.status_text,
            headers: self.headers,
            body,
        })
    }
}

/// A response body that holds its connection's stream guard while it is read.
struct GuardedBody {
    body: Box<dyn Io>,
    slot: pool::Slot,
}

impl AsyncRead for GuardedBody {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        let _guard = &self.slot;
        std::pin::Pin::new(&mut *self.body).poll_read(cx, buf)
    }
}

impl AsyncWrite for GuardedBody {
    fn poll_write(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        data: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        std::pin::Pin::new(&mut *self.body).poll_write(cx, data)
    }

    fn poll_flush(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut *self.body).poll_flush(cx)
    }

    fn poll_shutdown(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut *self.body).poll_shutdown(cx)
    }
}

fn header<'a>(headers: &'a [(String, Vec<u8>)], name: &str) -> Option<&'a str> {
    let (_, value) = headers
        .iter()
        .find(|(key, _)| key.eq_ignore_ascii_case(name))?;
    std::str::from_utf8(value).ok()
}

/// A response read to its end.
#[derive(Debug)]
pub struct FullResponse {
    pub status: u16,
    /// The status line after the code, as Go's `Response.Status` has it: `404 Not Found`.
    pub status_text: String,
    headers: Vec<(String, Vec<u8>)>,
    pub body: Vec<u8>,
}

impl FullResponse {
    /// The first value of a header, named in any case; `None` also for one that is not UTF-8.
    pub fn header(&self, name: &str) -> Option<&str> {
        header(&self.headers, name)
    }
}

/// The client of the options it was built from.
pub struct Client {
    options: Options,
    /// Offers HTTP/1.1 alone and names the server by each request's host: for a fallback, an
    /// upgrade, and the download client.
    tls_http1: Arc<dyn TlsClient>,
    /// Builds the clients of HTTP/2 connections; none in the download-only client, which speaks
    /// HTTP/1.1 alone.
    tls: Option<Tls>,
    /// The `Host` header, which names the server in place of the URL's host.
    host: Option<String>,
    /// Every header but `Host`, sent with each request.
    headers: Vec<(String, String)>,
    /// Where connections are opened from; none in the download-only client.
    dialer: Option<Arc<dyn Dialer>>,
    /// One HTTP/2 connection per authority, opened when first needed.
    pools: Mutex<HashMap<String, Arc<pool::Pool>>>,
    /// Authorities whose server answered in HTTP/1.1 before, so the fallback dial is not retried
    /// on every request, as `fallbackAuthority` does in sing-box.
    fallbacks: Mutex<HashSet<String>>,
    /// The largest response body accepted.
    max_body_size: u64,
}

impl Client {
    /// A client of `options` with no dialer and no TLS store, for the unit tests of the writers.
    #[cfg(test)]
    pub(crate) fn new_for_tests(options: Options) -> Client {
        let host = options.host();
        let headers = options.request_headers();
        let max_body_size = options.max_body_size();
        let tls = Tls::new(ours_mod_tls::Certificates::new(None).unwrap());
        Client {
            options,
            tls_http1: Arc::from(
                tls.http(&ours_tls_options::OutboundTLSOptions::default())
                    .unwrap(),
            ),
            tls: Some(tls),
            host,
            headers,
            dialer: None,
            pools: Mutex::new(HashMap::new()),
            fallbacks: Mutex::new(HashSet::new()),
            max_body_size,
        }
    }

    /// A download client over HTTP/1.1: `tls` should offer HTTP/1.1 alone, and `headers` go with
    /// each request.
    pub fn new(tls: Box<dyn TlsClient>, headers: Vec<(String, String)>) -> Client {
        let (host, headers): (Vec<_>, Vec<_>) = headers
            .into_iter()
            .partition(|(name, _)| name.eq_ignore_ascii_case("host"));
        let options = Options {
            version: Version::Http1,
            ..Options::default()
        };
        Client {
            tls_http1: Arc::from(tls),
            tls: None,
            max_body_size: options.max_body_size(),
            options,
            host: host.into_iter().next().map(|(_, value)| value),
            headers,
            dialer: None,
            pools: Mutex::new(HashMap::new()),
            fallbacks: Mutex::new(HashSet::new()),
        }
    }

    /// A client of `options`, securing connections with clients from `tls`, whose connections
    /// are opened by `dialer`.
    pub fn with_dialer(
        options: Options,
        tls: &Tls,
        dialer: Arc<dyn Dialer>,
    ) -> Result<Client, Error> {
        let tls_http1 = Arc::from(tls.http(&options.tls).map_err(Error::Failed)?);
        let host = options.host();
        let headers = options.request_headers();
        let max_body_size = options.max_body_size();
        Ok(Client {
            options,
            tls_http1,
            tls: Some(tls.clone()),
            host,
            headers,
            dialer: Some(dialer),
            pools: Mutex::new(HashMap::new()),
            fallbacks: Mutex::new(HashSet::new()),
            max_body_size,
        })
    }

    /// A client of `options` reaching the server through `outbound`: what a rule-set, a DNS
    /// server or a probe builds from its `http_client`.
    pub fn with_outbound(
        options: Options,
        tls: &Tls,
        outbound: Arc<dyn Outbound>,
    ) -> Result<Client, Error> {
        Client::with_dialer(options, tls, Arc::new(OutboundDialer(outbound)))
    }

    /// The version the client speaks.
    pub fn version(&self) -> Version {
        self.options.version
    }

    /// GETs `url` through `outbound` with these extra headers, following redirects, reading the
    /// body in full: what a rule-set or a DoH query needs.
    ///
    /// A client without a dialer opens a connection through `outbound` for each request; one
    /// built with a dialer reaches the server as its options say, and `outbound` goes unused.
    pub async fn get(
        &self,
        outbound: &dyn Outbound,
        url: &str,
        headers: &[(&str, &str)],
    ) -> Result<FullResponse, String> {
        self.get_limited(outbound, url, headers, self.max_body_size)
            .await
    }

    /// Like `get`, with an additional per-request limit on the buffered body.
    pub async fn get_limited(
        &self,
        outbound: &dyn Outbound,
        url: &str,
        headers: &[(&str, &str)],
        max_bytes: u64,
    ) -> Result<FullResponse, String> {
        let mut location = url.to_string();
        let mut first: Option<Url> = None;
        for _ in 0..=MAX_REDIRECTS {
            let target = Url::parse(&location)
                .map_err(|error| format!("Get \"{}\": {error}", redact(&location)))?;
            let first = first.get_or_insert_with(|| target.clone());
            let mut request = RequestHead::new(http::Method::GET, target.clone());
            // A redirect to another host, or off TLS, carries none of the caller's headers but
            // `User-Agent`: they may hold a token or the device's id.
            let trusted = !moved_away(first, &target);
            for (name, value) in headers {
                if trusted || name.eq_ignore_ascii_case("user-agent") {
                    request.headers.push((name.to_string(), value.to_string()));
                }
            }
            let response = match tokio::time::timeout(STALL, self.once(outbound, &request)).await {
                Ok(response) => response,
                Err(_) => Err(stalled().into()),
            }
            .map_err(|error| format!("Get \"{}\": {error}", redact(&location)))?;
            match (
                response.status,
                response.header("Location").map(str::to_string),
            ) {
                (301 | 302 | 303 | 307 | 308, Some(next)) => location = target.join(&next),
                _ => {
                    return response
                        .read_all_stalling(max_bytes)
                        .await
                        .map_err(|error| format!("Get \"{}\": {error}", redact(&location)));
                }
            }
        }
        Err(format!(
            "Get \"{}\": stopped after {MAX_REDIRECTS} redirects",
            redact(&location)
        ))
    }

    /// One request, following no redirects.
    async fn once(
        &self,
        outbound: &dyn Outbound,
        request: &RequestHead,
    ) -> Result<ResponseStream, Error> {
        if self.dialer.is_some() {
            return self.send(request).await;
        }
        let stream = dial_outbound(outbound, &request.url).await?;
        let secured = self.secure_http1(stream, &request.url).await?;
        self.http1(secured, request).await
    }

    /// Sends `request` and returns its head with the body streaming: HTTP/2 on a pooled
    /// connection, HTTP/1.1 on a connection of its own, as the version says. A plain `http://`
    /// URL is always HTTP/1.1, even for an HTTP/2 client, as sing-box's transports do.
    ///
    /// A `CONNECT` is refused on every version: its stream would be half-closed before the
    /// caller could write the tunnel.
    pub async fn send(&self, request: &RequestHead) -> Result<ResponseStream, Error> {
        if request.method == http::Method::CONNECT {
            return Err(Error::Failed("send does not take a CONNECT".to_string()));
        }
        if !request.url.https {
            return self.send_http1(request).await;
        }
        match self.options.version {
            Version::Http1 => self.send_http1(request).await,
            Version::Http2 => {
                if self.is_fallback(&request.url) {
                    return self.send_http1(request).await;
                }
                let pool = self.pool(&request.url)?;
                match self.h2_request(&pool, request).await {
                    Ok(response) => Ok(response),
                    Err(Error::VersionUnsupported(reason)) => {
                        if self.options.disable_version_fallback {
                            return Err(Error::VersionRefused(reason));
                        }
                        self.mark_fallback(&request.url);
                        self.send_http1(request).await
                    }
                    Err(error) => Err(error),
                }
            }
        }
    }

    /// One request over HTTP/1.1 on a connection of its own.
    async fn send_http1(&self, request: &RequestHead) -> Result<ResponseStream, Error> {
        let stream = self.dial(&request.url).await?;
        let secured = self.secure_http1(stream, &request.url).await?;
        self.http1(secured, request).await
    }

    fn pool(&self, url: &Url) -> Result<Arc<pool::Pool>, Error> {
        let dialer = self
            .dialer
            .as_ref()
            .ok_or_else(|| Error::Failed("the client has no dialer".to_string()))?;
        let authority = url.endpoint();
        let mut pools = lock(&self.pools);
        if let Some(pool) = pools.get(&authority) {
            // A pool whose connection closed is dropped and rebuilt: the map must not hold one
            // entry per authority a redirect chain has ever visited, forever.
            if pool.is_closed() {
                pools.remove(&authority);
            } else {
                return Ok(Arc::clone(pool));
            }
        }
        let options = self.options.clone();
        let https = url.https;
        let host = url.host.clone();
        let port = url.port;
        let dialer = Arc::clone(dialer);
        // Built here rather than per connection: the TLS client names the server by the
        // authority of this pool, and offers the protocols of the version.
        let tls = (https)
            .then(|| {
                let mut tls_options = self.options.tls.clone();
                if tls_options.server_name.is_empty() {
                    tls_options.server_name = host.clone();
                }
                // The client's own ALPN, when it names any, decides what the pool offers; else
                // the version does.
                if tls_options.alpn.is_empty() {
                    tls_options.alpn = Listable(
                        h2::alpn(&self.options)
                            .into_iter()
                            .map(|protocol| text(&protocol))
                            .collect(),
                    );
                }
                let factory = self.tls.as_ref().ok_or_else(|| {
                    Error::Failed("the client has no certificate store".to_string())
                })?;
                factory.client(&tls_options, "").map_err(Error::Failed)
            })
            .transpose()?;
        let dial: pool::Dial = Arc::new(move || {
            let dialer = Arc::clone(&dialer);
            let tls = tls.clone();
            let host = host.clone();
            Box::pin(async move {
                let stream = dialer.dial(Destination::from_host(&host, port)).await?;
                let Some(tls) = tls else {
                    return Ok(Secured {
                        io: Box::new(stream),
                        alpn: None,
                    });
                };
                let (stream, alpn) = tls
                    .secure(stream, None)
                    .await
                    .map_err(|error| Error::Failed(error.to_string()))?;
                Ok(Secured {
                    io: Box::new(stream),
                    alpn,
                })
            })
        });
        let pool = Arc::new(pool::Pool::new(options.pool_settings(), dial));
        pools.insert(authority, Arc::clone(&pool));
        Ok(pool)
    }

    /// Retires the HTTP/2 connections, as a reload that changed the options does: new requests
    /// open others, and the streams still open read on to their end.
    pub fn close_idle(&self) {
        let pools: Vec<_> = lock(&self.pools).drain().map(|(_, pool)| pool).collect();
        for pool in pools {
            pool.retire();
        }
    }

    async fn dial(&self, url: &Url) -> Result<Stream, Error> {
        let dialer = self
            .dialer
            .as_ref()
            .ok_or_else(|| Error::Failed("the client has no dialer".to_string()))?;
        dialer
            .dial(Destination::from_host(&url.host, url.port))
            .await
            .map_err(|error| Error::Failed(error.to_string()))
    }

    /// Secures a stream for HTTP/1.1 alone: a request that falls back, or an upgrade, must not
    /// be offered HTTP/2.
    async fn secure_http1(&self, stream: Stream, url: &Url) -> Result<Secured, Error> {
        if !url.https {
            return Ok(Secured {
                io: Box::new(stream),
                alpn: None,
            });
        }
        let (stream, alpn) = self
            .tls_http1
            .secure(stream, Some(&url.host))
            .await
            .map_err(|error| Error::Failed(error.to_string()))?;
        Ok(Secured {
            io: Box::new(stream),
            alpn,
        })
    }

    /// The `Host` (the `:authority` of HTTP/2) a request carries: the request's own, else the
    /// client's, else the URL's.
    fn authority(&self, request: &RequestHead) -> String {
        request
            .host
            .clone()
            .or_else(|| self.host.clone())
            .unwrap_or_else(|| request.url.authority())
    }

    /// The request's headers, the client's under the request's, each one checked so a value
    /// carrying a line break is an error rather than an injection into the request.
    fn header_lines(&self, request: &RequestHead) -> Result<String, Error> {
        let mut text = String::new();
        for (name, value) in self.headers.iter().chain(&request.headers) {
            text.push_str(&header_line(name, value)?);
        }
        Ok(text)
    }

    /// A request over one HTTP/1.1 connection, closed afterwards.
    async fn http1(
        &self,
        secured: Secured,
        request: &RequestHead,
    ) -> Result<ResponseStream, Error> {
        let io = secured.io;
        let authority = self.authority(request);
        let authority = host_line(&authority)?;
        let mut text = format!(
            "{} {} HTTP/1.1\r\nHost: {authority}\r\n",
            request.method, request.url.target
        );
        text.push_str(&self.header_lines(request)?);
        if let Some(body) = &request.body {
            text.push_str("Content-Length: ");
            text.push_str(body.len().format_into(&mut std::fmt::NumBuffer::new()));
            text.push_str("\r\n");
        }
        text.push_str("Connection: close\r\n\r\n");
        let mut io = io;
        tokio::io::AsyncWriteExt::write_all(&mut io, text.as_bytes())
            .await
            .map_err(|error| Error::Failed(error.to_string()))?;
        if let Some(body) = &request.body {
            tokio::io::AsyncWriteExt::write_all(&mut io, body)
                .await
                .map_err(|error| Error::Failed(error.to_string()))?;
        }
        let mut reader = tokio::io::BufReader::new(io);
        let head = http1::read_head(&mut reader).await?;
        // A HEAD response may advertise the GET body's length, but carries no body.
        // Do not apply its Content-Length to the body limit or wait for those bytes.
        let body = if request.method == http::Method::HEAD {
            http1::Body::empty(reader, self.max_body_size)
        } else {
            http1::Body::new(reader, &head, self.max_body_size)?
        };
        Ok(ResponseStream::new(
            head.status,
            head.status_text,
            head.headers,
            Box::new(body),
            None,
            self.max_body_size,
        ))
    }

    /// Whether a server on `url`'s authority answered in HTTP/1.1 before.
    fn is_fallback(&self, url: &Url) -> bool {
        lock(&self.fallbacks).contains(&url.endpoint())
    }

    fn mark_fallback(&self, url: &Url) {
        lock(&self.fallbacks).insert(url.endpoint());
    }
}

/// The `Host` value a writer interpolates, checked the way a header value is: it comes from the
/// configuration or the request rather than the URL parser, so a CRLF there would inject a line.
fn host_line(authority: &str) -> Result<&str, Error> {
    http::HeaderValue::from_bytes(authority.as_bytes())
        .map_err(|error| Error::Failed(format!("Host {authority}: {error}")))?;
    Ok(authority)
}

/// One `name: value` request header line. The name and value are checked the way h2's writer
/// checks them, so a pair that would break the request into a line of its own is an error here
/// too, not just on the HTTP/2 path.
fn header_line(name: &str, value: &str) -> Result<String, Error> {
    http::HeaderName::from_bytes(name.as_bytes())
        .map_err(|error| Error::Failed(format!("header {name}: {error}")))?;
    http::HeaderValue::from_bytes(value.as_bytes())
        .map_err(|error| Error::Failed(format!("header {name}: {error}")))?;
    Ok(format!("{name}: {value}\r\n"))
}

fn text(protocol: &[u8]) -> String {
    String::from_utf8_lossy(protocol).into_owned()
}

/// Opens a plain stream to `url` through `outbound`.
async fn dial_outbound(outbound: &dyn Outbound, url: &Url) -> Result<Stream, Error> {
    let unspecified = SocketAddr::from(([0, 0, 0, 0], 0));
    let metadata = Metadata::new(
        "".into(),
        "",
        Network::Tcp,
        unspecified,
        Destination::from_host(&url.host, url.port),
    );
    outbound
        .connect_stream(&metadata)
        .await
        .map_err(|error| Error::Failed(error.to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[allow(dead_code, reason = "only the text vectors are read here")]
    mod harness {
        include!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../libs/wire/tests/vectors/harness.rs"
        ));
    }

    fn shown(result: Result<Destination, String>) -> String {
        match result {
            Ok(Destination::Socket(socket)) => format!("socket {socket}"),
            Ok(Destination::Domain(name, port)) => format!("domain {name:?} {port}"),
            Err(error) => format!("error {error}"),
        }
    }

    /// Where a redirect goes with the caller's headers, a token among them.
    #[test]
    fn headers_follow_a_redirect_only_to_the_same_site_and_no_less_securely() {
        for (from, to, away) in [
            ("https://a.example/x", "https://a.example/y", false),
            ("https://a.example/", "https://A.Example:8443/", false),
            ("https://a.example/", "https://www.a.example/", false),
            ("http://a.example/", "https://a.example/", false),
            ("http://a.example/", "http://a.example/", false),
            ("https://a.example/", "http://a.example/", true),
            ("https://a.example/", "http://www.a.example/", true),
            ("https://a.example/", "https://bada.example/", true),
            ("https://a.example/", "https://a.example.org/", true),
            ("https://www.a.example/", "https://a.example/", true),
        ] {
            assert_eq!(
                moved_away(&Url::parse(from).unwrap(), &Url::parse(to).unwrap()),
                away,
                "{from} to {to}"
            );
        }
    }

    #[test]
    fn text_addresses_read_as_pinned() {
        harness::check_text(
            "text-http-client.txt",
            &|input| match harness::words(input).as_slice() {
                ["host", host, port] => {
                    shown(Ok(Destination::from_host(host, port.parse().unwrap())))
                }
                _ => panic!("unknown vector: {input}"),
            },
        );
    }
}
