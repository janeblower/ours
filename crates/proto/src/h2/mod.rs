//! V2Ray HTTP camouflage, HTTP/1.1 tunnels and multiplexed HTTP/2 bodies.
pub mod grpc;
pub mod keepalive;
pub mod tunnel;
use crate::http1::{self, Prefixed, bad};
use getrandom::SysRng;
use ours_api::lock;
use ours_api::{BoxFuture, Stream};
use ours_transport_api::{
    ClientTransport, Connection, Driver, Incoming, Request, ServerTransport, Setup,
    forwarded_source,
};
use rand_core::{Rng, UnwrapErr};
use std::{io, net::SocketAddr, sync::Arc};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::Mutex;

// Receive credits, not eager allocations. A stream window of 256 KiB held one flow to
// about 60% of what 1 MiB carries. With the session and the stream's relay on two shards a
// flow is held to its window per round trip through both, socket buffers included: 2 MiB
// carries what the two cores can. The connection window bounds what all streams hold unread:
// eight times a stream's, so that a few streams nobody reads leave the others theirs, and
// eight flows over a long path are not held to two windows between them.
const H2_STREAM_WINDOW: u32 = 2 * 1024 * 1024;
const H2_CONNECTION_WINDOW: u32 = 16 * 1024 * 1024;

fn h2_config() -> ours_h2::Config {
    ours_h2::Config {
        stream_window: H2_STREAM_WINDOW,
        connection_window: H2_CONNECTION_WINDOW,
        // Lets the peer send a whole write as one DATA frame rather than four 16 KiB ones.
        max_frame_size: tunnel::MAX_WRITE as u32,
        // Every connection relayed over a session is a stream of it, as many as the h2 crate
        // allowed before: no limit.
        max_concurrent_streams: u32::MAX,
        ..ours_h2::Config::default()
    }
}

/// How many streams a client may have open on one connection to the server at once: Go's HTTP/2
/// server, which sing-box answers through, allows as many. Each one waits for its protocol header.
const SERVER_STREAMS: u32 = 250;

/// grpc-go's only SETTINGS at the start with its defaults: SETTINGS_MAX_FRAME_SIZE 16384, no
/// connection WINDOW_UPDATE.
const GRPC_GO_SETTINGS: [u8; 15] = [0, 0, 6, 4, 0, 0, 0, 0, 0, 0, 5, 0, 0, 0x40, 0];

/// Validated HTTP camouflage parameters.
#[derive(Clone)]
pub struct Options {
    grpc: bool,
    permit_without_stream: bool,
    session_mode: SessionMode,
    idle: std::time::Duration,
    ping: std::time::Duration,
    hosts: Vec<String>,
    target: String,
    path: String,
    method: String,
    headers: http::HeaderMap,
    trusted: Vec<ours_codec::types::Prefixable>,
}
/// The `transport.http` block as configured.
#[derive(ours_codec::Options, Clone, Debug, Default, PartialEq)]
pub struct Config {
    pub host: ours_codec::types::Listable<String>,
    pub path: String,
    pub method: String,
    pub headers: ours_codec::types::HttpHeader,
    pub idle_timeout: ours_codec::types::Duration,
    pub ping_timeout: ours_codec::types::Duration,
    /// An extension to the sing-box schema: how the client spreads streams over HTTP/2
    /// sessions; see [`SessionMode`].
    pub session_mode: String,
    /// Deprecated: `session_mode: per_shard`.
    pub session_per_shard: bool,
    /// Deprecated: `session_mode: shared`.
    pub share_session: bool,
    pub trusted_proxies: ours_codec::types::Listable<ours_codec::types::Prefixable>,
}

/// How a client spreads its streams over HTTP/2 sessions.
///
/// A session is driven by one task, so its TLS and framing take one core on either end; its
/// streams' relays run where their connections are.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum SessionMode {
    /// A session for each shard of the client, shared by the streams of that shard. The session
    /// itself may move to another shard when its own is saturated.
    #[default]
    PerShard,
    /// One session for the outbound, as with sing-box and Xray.
    Shared,
    /// A stream takes a session no other stream is using, and another one is dialed while all
    /// are busy. The extra sessions close with their last stream.
    PerStream,
}

impl SessionMode {
    /// The mode `session_mode` names, or the one its deprecated flags stand for.
    pub fn resolve(
        mode: &str,
        session_per_shard: bool,
        share_session: bool,
    ) -> Result<Self, String> {
        let named = match mode {
            "" => None,
            "per_shard" => Some(Self::PerShard),
            "shared" => Some(Self::Shared),
            "per_stream" => Some(Self::PerStream),
            other => return Err(format!("unknown session_mode: {other}")),
        };
        let legacy = match (session_per_shard, share_session) {
            (true, true) => {
                return Err(
                    "session_per_shard and share_session conflict, use session_mode".into(),
                );
            }
            (true, false) => Some(Self::PerShard),
            (false, true) => Some(Self::Shared),
            (false, false) => None,
        };
        if let Some(legacy) = legacy {
            if named.is_some_and(|named| named != legacy) {
                return Err(
                    "session_mode conflicts with session_per_shard or share_session".into(),
                );
            }
            static WARNED: std::sync::Once = std::sync::Once::new();
            WARNED.call_once(|| {
                tracing::warn!(
                    "session_per_shard and share_session are deprecated, use session_mode"
                )
            });
        }
        Ok(named.or(legacy).unwrap_or_default())
    }
}

/// What gRPC-lite takes from its own block to run over this transport's HTTP/2 layer.
pub struct Grpc<'a> {
    pub service_name: &'a str,
    pub idle_timeout: ours_codec::types::Duration,
    pub ping_timeout: ours_codec::types::Duration,
    pub permit_without_stream: bool,
    pub session_mode: &'a str,
    pub session_per_shard: bool,
    pub share_session: bool,
    pub trusted_proxies: &'a [ours_codec::types::Prefixable],
}

impl Options {
    /// The HTTP/2 request shape of gRPC-lite, sharing the connection and flow-control layer.
    pub fn grpc(options: &Grpc<'_>) -> Result<Self, String> {
        let mut config = Config {
            path: "/".into(),
            method: "POST".into(),
            idle_timeout: options.idle_timeout,
            ping_timeout: options.ping_timeout,
            session_mode: options.session_mode.into(),
            session_per_shard: options.session_per_shard,
            share_session: options.share_session,
            trusted_proxies: ours_codec::types::Listable(options.trusted_proxies.to_vec()),
            ..Default::default()
        };
        for (name, value) in [
            ("content-type", "application/grpc"),
            ("te", "trailers"),
            ("user-agent", "grpc-go/1.48.0"),
        ] {
            config
                .headers
                .insert(name.into(), ours_codec::types::Listable(vec![value.into()]));
        }
        let mut result = Self::new(&config)?;
        // A service name is one URL component, even when it contains slashes.
        let mut component = String::new();
        for byte in options.service_name.bytes() {
            if byte.is_ascii_alphanumeric() || b"-_.~".contains(&byte) {
                component.push(byte as char);
            } else {
                use std::fmt::Write;
                let _ = write!(&mut component, "%{byte:02X}");
            }
        }
        result.target = format!("/{component}/Tun");
        result.path = format!("/{}/Tun", options.service_name);
        result.grpc = true;
        result.permit_without_stream = options.permit_without_stream;
        Ok(result)
    }

    pub fn new(options: &Config) -> Result<Self, String> {
        let target = http1::target(&options.path)?;
        let path = if options.path.starts_with('/') {
            options.path.clone()
        } else {
            format!("/{}", options.path)
        };
        for host in options.host.iter() {
            http::uri::Authority::try_from(host.as_str()).map_err(|e| e.to_string())?;
        }
        if !options.method.is_empty() {
            http::Method::from_bytes(options.method.as_bytes()).map_err(|e| e.to_string())?;
        }
        let duration = |d: &ours_codec::types::Duration| -> Result<std::time::Duration, String> {
            u64::try_from(d.as_nanos())
                .map(std::time::Duration::from_nanos)
                .map_err(|_| "negative or overflowing HTTP timeout".into())
        };
        let idle = duration(&options.idle_timeout)?;
        let ping = duration(&options.ping_timeout)?;
        let ping = if ping.is_zero() {
            std::time::Duration::from_secs(15)
        } else {
            ping
        };
        Ok(Self {
            grpc: false,
            permit_without_stream: true,
            session_mode: SessionMode::resolve(
                &options.session_mode,
                options.session_per_shard,
                options.share_session,
            )?,
            idle,
            ping,
            hosts: options.host.0.clone(),
            target,
            path,
            method: options.method.clone(),
            headers: http1::headers(&options.headers)?,
            trusted: options.trusted_proxies.to_vec(),
        })
    }
    fn host(&self, fallback: String) -> String {
        if self.hosts.is_empty() {
            fallback
        } else {
            self.hosts[(UnwrapErr(SysRng).next_u32() as usize) % self.hosts.len()].clone()
        }
    }
    fn method(&self) -> &str {
        if self.method.is_empty() {
            "PUT"
        } else {
            &self.method
        }
    }
    /// The answer grpc-go gives a request that is not a call of this service, if this one is
    /// not: in its order, the content type, the method, then the path.
    fn grpc_refusal(
        &self,
        method: &str,
        target: &str,
        content_type: &str,
    ) -> Option<ours_h2::Fields> {
        if !content_type.starts_with("application/grpc") {
            return Some(grpc_status(
                415,
                3,
                &format!("invalid gRPC request content-type {content_type:?}"),
            ));
        }
        if method != "POST" {
            return Some(grpc_status(
                405,
                13,
                &format!("Received a HEADERS frame with :method {method:?} which should be POST"),
            ));
        }
        let path = target.split('?').next().unwrap_or("");
        let path = http1::path(path).unwrap_or_default();
        if path == self.path
            || self
                .path
                .strip_suffix("/Tun")
                .is_some_and(|service| path.strip_prefix(service) == Some("/TunMulti"))
        {
            return None;
        }
        let call = target.strip_prefix('/').unwrap_or(target);
        let message = match call.rsplit_once('/') {
            None => format!("malformed method name: {target:?}"),
            Some((service, method))
                if self
                    .target
                    .strip_prefix('/')
                    .and_then(|t| t.rsplit_once('/'))
                    .is_some_and(|(ours, _)| ours == service) =>
            {
                format!("unknown method {method} for service {service}")
            }
            Some((service, _)) => format!("unknown service {service}"),
        };
        Some(grpc_status(200, 12, &message))
    }
    /// The headers sing-box's handler sets on its answer: `Cache-Control: no-store`, then the
    /// configured ones, the last value of each, in the order Go writes them.
    fn answer_headers(&self) -> Vec<(String, String)> {
        let mut headers =
            std::collections::BTreeMap::from([("Cache-Control".to_owned(), "no-store".to_owned())]);
        for (name, value) in &self.headers {
            if ![
                "connection",
                "transfer-encoding",
                "content-length",
                "host",
                "upgrade",
            ]
            .contains(&name.as_str())
            {
                headers.insert(
                    http1::canonical(name.as_str()),
                    value.to_str().unwrap_or("").to_owned(),
                );
            }
        }
        headers.into_iter().collect()
    }
    /// The status sing-box refuses a request with: 400 for another host, 404 for another
    /// path or method.
    fn refusal(&self, method: &str, path: &str, host: &str) -> Option<u16> {
        if !self.hosts.is_empty() && !self.hosts.iter().any(|v| v == host) {
            return Some(400);
        }
        let path = if self.grpc {
            path == self.path
        } else {
            path.starts_with(&self.path)
        };
        (!path || !(self.method.is_empty() || self.method == method)).then_some(404)
    }
}
/// A refusal as Go's HTTP/2 server sends an empty response.
fn h2_refusal(status: u16, clock: &ours_clock::Clock) -> ours_h2::Fields {
    ours_h2::Fields::new()
        .with(":status", &status.to_string())
        .with("content-length", "0")
        .with("date", &http1::date(clock))
}
/// A response that ends a gRPC call with `code` before it starts.
fn grpc_status(status: u16, code: u8, message: &str) -> ours_h2::Fields {
    ours_h2::Fields::new()
        .with(":status", &status.to_string())
        .with("content-type", "application/grpc")
        .with("grpc-status", &code.to_string())
        .with("grpc-message", &grpc::status_message(message))
}
struct Session {
    sender: ours_h2::client::SendRequest,
    /// Keeps the first session open while it has no streams; the others close with their last.
    resident: Option<Arc<Driver>>,
    driver: std::sync::Weak<Driver>,
    /// Held by each stream until it ends its sending.
    busy: Arc<()>,
    activity: keepalive::Activity,
}

impl Session {
    fn streams(&self) -> usize {
        Arc::strong_count(&self.busy) - 1
    }
}

type Sessions = std::collections::HashMap<Option<std::thread::ThreadId>, Arc<Mutex<Vec<Session>>>>;

/// A client with reusable HTTP/2 sessions as its [`SessionMode`] spreads them, or transparent
/// HTTP/1.1.
pub struct Client {
    options: Options,
    setup: Setup,
    /// Keyed by the shard's thread when sessions are per shard: a shard is one thread.
    sessions: std::sync::Mutex<Sessions>,
}
/// A server accepting HTTP/1.1 and HTTP/2 prior-knowledge connections.
pub struct Server {
    options: Options,
    setup: Setup,
}
impl Client {
    pub fn new(options: Options, setup: Setup) -> Self {
        Self {
            options,
            setup,
            sessions: Default::default(),
        }
    }
}
impl Server {
    pub fn new(options: Options, setup: Setup) -> Self {
        Self { options, setup }
    }
}

impl ClientTransport for Client {
    fn kind(&self) -> &'static str {
        "http"
    }
    fn reuse<'a>(&'a self, request: Request) -> BoxFuture<'a, io::Result<Option<Connection>>> {
        Box::pin(async move {
            if !self.setup.tls && !self.options.grpc {
                return Ok(None);
            }
            tokio::time::timeout(self.setup.handshake_timeout, self.h2_connect(None, request))
                .await
                .map_err(|_| {
                    io::Error::new(io::ErrorKind::TimedOut, "HTTP/2 handshake timed out")
                })?
        })
    }
    fn multiplex(&self) -> bool {
        self.setup.tls || self.options.grpc
    }
    fn alpn(&self) -> &'static [&'static str] {
        &["h2"]
    }
    fn connect<'a>(
        &'a self,
        stream: Stream,
        request: Request,
    ) -> BoxFuture<'a, io::Result<Connection>> {
        Box::pin(async move {
            tokio::time::timeout(
                self.setup.handshake_timeout,
                self.connect_inner(stream, request),
            )
            .await
            .map_err(|_| {
                io::Error::new(
                    io::ErrorKind::TimedOut,
                    "HTTP transport handshake timed out",
                )
            })?
        })
    }
}
impl Client {
    async fn connect_inner(&self, mut stream: Stream, request: Request) -> io::Result<Connection> {
        if !self.setup.tls && !self.options.grpc {
            let fallback = match &request.server {
                ours_api::Destination::Domain(name, _) => name.to_string(),
                ours_api::Destination::Socket(s) => {
                    if s.is_ipv6() {
                        format!("[{}]", s.ip())
                    } else {
                        s.ip().to_string()
                    }
                }
            };
            let host = self.options.host(fallback);
            let mut head = format!(
                "{} {} HTTP/1.1\r\nHost: {host}\r\n",
                self.options.method(),
                self.options.target
            );
            http1::append_headers(
                &mut head,
                &self.options.headers,
                &["host", "content-length", "transfer-encoding", "connection"],
            );
            head.push_str("\r\n");
            stream.write_all(head.as_bytes()).await?;
            stream.write_all(&request.early).await?;
            stream.flush().await?;
            let (response, stream) = http1::read_head(stream).await?;
            if response.status() != Some(200) {
                return Err(bad("HTTP camouflage: expected 200"));
            }
            return Ok(Connection::new(stream));
        }
        self.h2_connect(Some(stream), request)
            .await?
            .ok_or_else(|| bad("HTTP/2 session unavailable"))
    }
    async fn h2_connect(
        &self,
        stream: Option<Stream>,
        request: Request,
    ) -> io::Result<Option<Connection>> {
        let mode = self.options.session_mode;
        let key = (mode == SessionMode::PerShard).then(|| std::thread::current().id());
        let slot = Arc::clone(lock(&self.sessions).entry(key).or_default());
        let mut pooled = slot.lock().await;
        let most = if mode == SessionMode::PerStream {
            1
        } else {
            usize::MAX
        };
        let fallback = if self.options.grpc {
            if self.setup.server_name.is_empty() {
                request.server.to_string()
            } else {
                let name = &self.setup.server_name;
                if name.contains(':') && !name.starts_with('[') {
                    format!("[{name}]:{}", request.server.port())
                } else {
                    format!("{name}:{}", request.server.port())
                }
            }
        } else {
            "www.example.com".into()
        };
        let host = self.options.host(fallback);
        let scheme = if self.setup.tls { "https" } else { "http" };
        let (mut head, order): (_, &[&str]) = if self.options.grpc {
            // grpc-go's order (`createHeaderFields`), as the `user-agent` claims to be it.
            let head = ours_h2::Fields::new()
                .with(":method", self.options.method())
                .with(":scheme", scheme)
                .with(":path", &self.options.target)
                .with(":authority", &host);
            (head, &["content-type", "user-agent", "te"])
        } else {
            // Go's `x/net/http2`, which sing-box's HTTP transport sends with.
            let head = ours_h2::Fields::new()
                .with(":authority", &host)
                .with(":method", self.options.method())
                .with(":path", &self.options.target)
                .with(":scheme", scheme);
            (head, &[])
        };
        let mut headers: Vec<_> = self
            .options
            .headers
            .iter()
            .filter(|(name, _)| {
                !["host", "connection", "transfer-encoding", "content-length"]
                    .contains(&name.as_str())
            })
            .collect();
        headers.sort_by_key(|(name, _)| {
            order
                .iter()
                .position(|first| *first == name.as_str())
                .unwrap_or(order.len())
        });
        for (name, value) in headers {
            head.push(name.as_str().as_bytes(), value.as_bytes());
        }
        let mut fresh = stream;
        let (index, driver, (response, send)) = loop {
            let mut chosen = None;
            let mut index = 0;
            while index < pooled.len() {
                let session = &pooled[index];
                let usable = std::future::poll_fn(|cx| {
                    std::task::Poll::Ready(session.sender.poll_ready(cx))
                })
                .await;
                match (usable, session.driver.upgrade()) {
                    (std::task::Poll::Ready(Err(_)), _) | (_, None) => {
                        pooled.swap_remove(index);
                        continue;
                    }
                    (std::task::Poll::Ready(Ok(())), Some(driver))
                        if fresh.is_none()
                            && session.streams() < most
                            && chosen
                                .as_ref()
                                .is_none_or(|(_, _, streams)| session.streams() < *streams) =>
                    {
                        chosen = Some((index, driver, session.streams()));
                    }
                    _ => {}
                }
                index += 1;
            }
            let reused = chosen.is_some();
            let (index, driver) = match chosen {
                Some((index, driver, _)) => (index, driver),
                None => {
                    // A connection dialed for this stream carries it even if a session got room
                    // meanwhile: dropping it unused would be a TLS connection closed at once.
                    let Some(stream) = fresh.take() else {
                        return Ok(None);
                    };
                    let activity = keepalive::Activity::default();
                    let (sender, mut connection) = ours_h2::client::handshake(
                        activity.wrap(stream),
                        ours_h2::Config::go_client(),
                    );
                    let ping = sender.clone();
                    let closer = sender.clone();
                    let (idle, timeout) = (self.options.idle, self.options.ping);
                    let (driver, mut stopped) = Driver::channel();
                    let permit = self.options.permit_without_stream;
                    let probe_activity = activity.clone();
                    ours_runtime::balance::spawn_movable(async move {
                        tokio::select! {
                            _=&mut connection=>return,
                            _=probe_activity.probe(ping,idle,timeout,permit)=>return,
                            _=&mut stopped=>{},
                        }
                        // The pool and every stream let the session go: end it once END_STREAM and
                        // GOAWAY are flushed.
                        closer.close();
                        let _ = tokio::time::timeout(std::time::Duration::from_secs(5), connection)
                            .await;
                    });
                    let resident = pooled
                        .iter()
                        .all(|s| s.resident.is_none())
                        .then(|| Arc::clone(&driver));
                    pooled.push(Session {
                        sender,
                        resident,
                        driver: Arc::downgrade(&driver),
                        busy: Arc::new(()),
                        activity,
                    });
                    (pooled.len() - 1, driver)
                }
            };
            match pooled[index].sender.send_request(&head, false) {
                Ok(sent) => break (index, driver, sent),
                // A pooled session that ended since it was checked: try the others, then dial.
                Err(_) if reused => drop(pooled.swap_remove(index)),
                Err(error) => return Err(error.into()),
            }
        };
        let session = &mut pooled[index];
        let active = session.activity.open();
        let busy = Arc::clone(&session.busy);
        drop(pooled);
        let mut stream = tunnel::Tunnel::late(send, response, driver)
            .with_activity(active)
            .with_busy(busy);
        if self.options.grpc {
            stream = stream.grpc();
        } else {
            // The HTTP server answers before reading the body.
            std::future::poll_fn(|cx| stream.poll_response(cx)).await?;
        }
        stream.write_all(&request.early).await?;
        Ok(Some(Connection::new(Stream::Spliced(Box::new(stream)))))
    }
}
impl ServerTransport for Server {
    fn kind(&self) -> &'static str {
        "http"
    }
    fn alpn(&self) -> &'static [&'static str] {
        &["h2", "http/1.1"]
    }
    fn accept<'a>(
        &'a self,
        stream: Stream,
        peer: SocketAddr,
    ) -> BoxFuture<'a, io::Result<Connection>> {
        Box::pin(async move {
            let mut incoming = self.accept_session(stream, peer).await?;
            incoming
                .receiver
                .recv()
                .await
                .ok_or_else(|| bad("HTTP session closed"))?
        })
    }
    fn accept_session<'a>(
        &'a self,
        mut stream: Stream,
        peer: SocketAddr,
    ) -> BoxFuture<'a, io::Result<Incoming>> {
        Box::pin(async move {
            tokio::time::timeout(self.setup.handshake_timeout, async move {
                let mut config = h2_config();
                let prefix = if self.options.grpc {
                    // grpc-go writes its settings on accepting, then reads the whole preface and
                    // closes on anything else (`http2_server.go`, `NewServerTransport`).
                    stream.write_all(&GRPC_GO_SETTINGS).await?;
                    stream.flush().await?;
                    // That SETTINGS is all grpc-go sends: windows at the default, grown by BDP.
                    config.settings_written = true;
                    config.estimate_window = true;
                    config.max_frame_size = 16 * 1024;
                    // grpc-go announces no stream limit; streams past ours are refused unannounced.
                    config.announce_max_concurrent_streams = false;
                    let mut preface = [0; 24];
                    stream.read_exact(&mut preface).await?;
                    preface.to_vec()
                } else {
                    let mut first = [0u8; 3];
                    stream.read_exact(&mut first).await?;
                    let mut prefix = first.to_vec();
                    if &first == b"PRI" {
                        let mut rest = [0; 21];
                        stream.read_exact(&mut rest).await?;
                        prefix.extend_from_slice(&rest);
                    }
                    prefix
                };
                let is_h2 = prefix == b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";
                let stream = Prefixed::wrap(stream, prefix);
                if !is_h2 {
                    if self.options.grpc {return Err(bad("gRPC requires HTTP/2"));}
                    return Ok(Incoming::single(self.accept_h1(stream, peer).await?));
                }
                config.max_concurrent_streams = SERVER_STREAMS;
                let mut connection = ours_h2::server::handshake(H2Io(stream), config);
                let (tx, receiver) = tokio::sync::mpsc::channel(32);
                let (guard, mut stopped) = Driver::channel();
                let driver = Arc::downgrade(&guard);
                let options = self.options.clone();
                let clock = self.setup.clock();
                let timeout = self.setup.handshake_timeout;
                ours_runtime::balance::spawn_movable(async move {
                    tokio::select! {
                        _=&mut stopped=>{},
                        _=async {
                    // Refused streams neither end the wait for the first tunnel nor restart it.
                    let mut first = true;
                    let mut timer = Box::pin(tokio::time::sleep(if timeout.is_zero() {
                        std::time::Duration::from_secs(86400)
                    } else {
                        timeout
                    }));
                    let mut waiting = true;
                    loop {
                        let idle = if first { timeout } else { options.idle };
                        let accepted = std::future::poll_fn(|cx| {
                            use std::{future::Future, task::Poll};
                            let polled = connection.poll_accept(cx);
                            if polled.is_ready() {
                                return polled;
                            }
                            if first || (!idle.is_zero() && !connection.has_streams()) {
                                if !waiting {
                                    timer.as_mut().reset(tokio::time::Instant::now() + idle);
                                    waiting = true;
                                }
                                if timer.as_mut().poll(cx).is_ready() {
                                    return Poll::Ready(None);
                                }
                            } else {
                                waiting = false;
                            }
                            Poll::Pending
                        })
                        .await;
                        let Some(accepted) = accepted else { break };
                        let (request, mut send) = match accepted {
                            Ok(v) => v,
                            Err(_) => break,
                        };
                        let host = request.get_str(":authority").unwrap_or("");
                        let target = request.get_str(":path").unwrap_or("");
                        let path = match http1::path(target.split('?').next().unwrap_or("")) {
                            Ok(p) => p,
                            Err(_) => {
                                let _ = send.send_response(&h2_refusal(400, &clock), true);
                                continue;
                            }
                        };
                        let grpc_type = request.get_str("content-type").unwrap_or("");
                        let method = request.get_str(":method").unwrap_or("");
                        if options.grpc {
                            if let Some(refusal) = options.grpc_refusal(method, target, grpc_type) {
                                let _ = send.send_response(&refusal, true);
                                continue;
                            }
                        } else if let Some(status) = options.refusal(method, &path, host) {
                            let _ = send.send_response(&h2_refusal(status, &clock), true);
                            continue;
                        }
                        let remote = forwarded_source(
                            request.get_all("x-forwarded-for").filter_map(|v| std::str::from_utf8(v).ok()),
                            peer,
                            &options.trusted,
                        );
                        let mut response = ours_h2::Fields::new().with(":status", "200");
                        if options.grpc {
                            response.push(b"content-type", b"application/grpc");
                        } else {
                            // Go's server writes the handler's headers by name, then `date`.
                            for (name, value) in options.answer_headers() {
                                response.push(name.to_ascii_lowercase().as_bytes(), value.as_bytes());
                            }
                            response.push(b"date", http1::date(&clock).as_bytes());
                        }
                        let encoding = request.get("grpc-encoding");
                        let decoder = match grpc::Decoder::with_encoding(encoding) {
                            _ if !options.grpc => None,
                            Ok(decoder) => Some(decoder),
                            Err(_) => {
                                let message = format!("grpc: Decompressor is not installed for grpc-encoding {:?}", String::from_utf8_lossy(encoding.unwrap_or_default()));
                                let _ = send.send_response(&grpc_status(200, 12, &message), true);
                                continue;
                            }
                        };
                        if send.send_response(&response, false).is_err() {
                            continue;
                        }
                        if std::mem::replace(&mut first, false) {
                            waiting = false;
                        }
                        let Some(guard) = driver.upgrade() else { break };
                        let mut stream = tunnel::Tunnel::new(send, guard);
                        if let Some(decoder) = decoder {
                            stream = stream.grpc_server(decoder);
                        }
                        let connection = Connection::with_remote(Stream::Spliced(Box::new(stream)), remote);
                        // A full accept queue refuses just this stream; the h2 driver must keep polling.
                        if tx.try_send(Ok(connection)).is_err() && tx.is_closed() {
                            break;
                        }
                    }
                        }=>{},
                    }
                    connection.graceful_shutdown();
                    let _ = tokio::time::timeout(std::time::Duration::from_secs(5), async {
                        while connection.accept().await.is_some() {}
                    })
                    .await;
                });
                Ok(Incoming {
                    receiver,
                    guard: Some(guard),
                })
            })
            .await
            .map_err(|_| {
                io::Error::new(io::ErrorKind::TimedOut, "HTTP server handshake timed out")
            })?
        })
    }
}
impl Server {
    async fn accept_h1(&self, stream: Stream, peer: SocketAddr) -> io::Result<Connection> {
        let clock = self.setup.clock();
        let (head, mut stream) = http1::serve(stream, &clock, |head| {
            // The head has been screened, so its request line, path and length parse.
            let (method, target) = head.request().unwrap_or_default();
            let path = http1::path(target).unwrap_or_default();
            let length = head.get("content-length").parse::<usize>().unwrap_or(0);
            let status = match self.options.refusal(method, &path, head.get("host")) {
                Some(status) => status,
                None if length > 73728 => 413,
                None if !head.get("transfer-encoding").is_empty() => 400,
                None => return Ok(()),
            };
            Err(http1::Refusal::Status(
                status,
                Vec::new(),
                "HTTP camouflage: invalid request".into(),
            ))
        })
        .await?;
        let length = head.get("content-length").parse::<usize>().unwrap_or(0);
        let mut prefix = vec![0; length];
        stream.read_exact(&mut prefix).await?;
        // sing-box answers through Go's server and takes the connection over after the head,
        // which still announces a chunked body.
        let response = http1::head(
            200,
            &self.options.answer_headers(),
            "Transfer-Encoding: chunked\r\n",
            &clock,
        );
        stream.write_all(response.as_bytes()).await?;
        stream.flush().await?;
        Ok(Connection::with_remote(
            Prefixed::wrap(stream, prefix),
            forwarded_source(
                head.headers
                    .get_all("x-forwarded-for")
                    .iter()
                    .filter_map(|v| v.to_str().ok()),
                peer,
                &self.options.trusted,
            ),
        ))
    }
}
/// A server's connection as HTTP/2 reads it: through the stream's own ranges read where it
/// has one.
pub struct H2Io(pub Stream);

impl tokio::io::AsyncRead for H2Io {
    fn poll_read(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        std::pin::Pin::new(&mut self.get_mut().0).poll_read(cx, buf)
    }
}

impl tokio::io::AsyncWrite for H2Io {
    fn poll_write(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        data: &[u8],
    ) -> std::task::Poll<io::Result<usize>> {
        std::pin::Pin::new(&mut self.get_mut().0).poll_write(cx, data)
    }
    fn poll_write_vectored(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> std::task::Poll<io::Result<usize>> {
        std::pin::Pin::new(&mut self.get_mut().0).poll_write_vectored(cx, bufs)
    }
    fn is_write_vectored(&self) -> bool {
        self.0.is_write_vectored()
    }
    fn poll_flush(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        std::pin::Pin::new(&mut self.get_mut().0).poll_flush(cx)
    }
    fn poll_shutdown(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        std::pin::Pin::new(&mut self.get_mut().0).poll_shutdown(cx)
    }
}

impl ours_h2::Io for H2Io {
    fn poll_read_ranges(
        &mut self,
        cx: &mut std::task::Context<'_>,
        buf: &mut [u8],
        data: &mut Vec<std::ops::Range<usize>>,
    ) -> Option<std::task::Poll<io::Result<usize>>> {
        match self.0.read_form().unless_spliced() {
            ours_api::stream::ReadForm::Ranges(reader) => {
                Some(reader.poll_read_ranges(cx, buf, data))
            }
            _ => None,
        }
    }

    fn record_room(&mut self) -> Option<ours_bufpool::RecordRoom> {
        match self.0.write_form() {
            ours_api::stream::WriteForm::Records(writer) => Some(writer.record_room()),
            _ => None,
        }
    }

    fn poll_write_records(
        &mut self,
        cx: &mut std::task::Context<'_>,
        buf: &mut Option<ours_bufpool::Buf>,
        records: &[std::ops::Range<usize>],
    ) -> std::task::Poll<io::Result<()>> {
        match self.0.write_form() {
            ours_api::stream::WriteForm::Records(writer) => {
                writer.poll_write_records(cx, buf, records)
            }
            _ => std::task::Poll::Ready(Err(io::ErrorKind::Unsupported.into())),
        }
    }
}
/// Configuration factories used by protocols.
pub mod options {
    use super::*;
    pub fn client(options: &Config, setup: &Setup) -> Result<Client, String> {
        Ok(Client::new(Options::new(options)?, setup.clone()))
    }
    pub fn server(options: &Config, setup: &Setup) -> Result<Server, String> {
        Ok(Server::new(Options::new(options)?, setup.clone()))
    }
}
