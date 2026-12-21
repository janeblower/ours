//! The server half of the protocol: a client that speaks SOCKS or HTTP to the same port.
//!
//! An HTTP inbound serves HTTP; a mixed inbound looks at the first byte and hands the connection
//! to the SOCKS side when it is a SOCKS version byte, exactly as `protocol/mixed/inbound.go`
//! does. The SOCKS side is reached through [`Socks`]: the `mixed` module hands it the SOCKS
//! server, so this one does not depend on it.

use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use ours_api::session::unmap;
use ours_api::{Destination, Dispatch, Metadata, Network, Stream};
use tokio::io::{AsyncReadExt, AsyncWriteExt, BufReader};

use crate::http::auth::Authenticator;
use crate::http::head::{self, HeadError, Read, Request};
use crate::http::response;
use crate::http::tunnel::Buffered;

pub const TYPE_HTTP: &str = "http";
pub const TYPE_MIXED: &str = "mixed";

/// The SOCKS versions a mixed inbound tells apart from HTTP. A first byte of `4` or `5` is a
/// SOCKS greeting, and nothing an HTTP request line can start with, since Go's `readRequest`
/// requires a token method.
pub const SOCKS4_VERSION: u8 = 4;
pub const SOCKS5_VERSION: u8 = 5;

/// How long the client has to finish a request body once the origin has answered, as the
/// reference's `discardBodyTimeout`.
const FINISH_BODY_TIMEOUT: Duration = Duration::from_secs(5);

/// How much of a refused request's body is skipped before the connection is closed instead: the
/// reference's `maxDiscardBodyBytes`.
pub const MAX_DISCARD_BODY: u64 = 256 << 10;

/// What a listening inbound is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    Http,
    Mixed,
}

impl Kind {
    pub fn type_name(self) -> &'static str {
        match self {
            Kind::Http => TYPE_HTTP,
            Kind::Mixed => TYPE_MIXED,
        }
    }
}

/// The SOCKS side of a mixed inbound, which `ours-mod-mixed` gives it from the SOCKS server.
///
/// It is handed the connection, what was already read from it and the routing metadata; it
/// authenticates and routes the request itself, because only it knows the SOCKS handshake.
pub trait Socks: Send + Sync {
    fn serve(
        &self,
        stream: Stream,
        read: Vec<u8>,
        metadata: Metadata,
        dispatcher: Arc<dyn Dispatch>,
        udp_timeout: Duration,
    ) -> ours_api::BoxFuture<'static, io::Result<()>>;

    /// The mixed inbound's users changed without a rebuild: SOCKS authenticates against them too.
    fn users_changed(&self, _users: &[ours_codec::types::User]) {}
}

/// What serving one accepted connection needs.
pub struct Server {
    pub kind: Kind,
    pub tag: Arc<str>,
    /// The users a request authenticates against; a reload swaps the list in place, so a
    /// connection opened after it checks the new one while the running ones keep the answer
    /// they already got.
    pub authenticator: Arc<arc_swap::ArcSwap<Authenticator>>,
    /// The `udp_timeout` a mixed inbound hands its SOCKS side; sing-box's default otherwise.
    pub udp_timeout: Duration,
    /// The SOCKS side, present exactly for a mixed inbound.
    pub socks: Option<Arc<dyn Socks>>,
    /// The TLS server, when the inbound runs over TLS.
    pub tls: Option<Arc<dyn ours_api::tls::TlsServer>>,
}

impl Server {
    /// Serves one accepted connection to its end.
    pub async fn serve(
        self: Arc<Self>,
        stream: Stream,
        source: SocketAddr,
        dispatcher: Arc<dyn Dispatch>,
    ) {
        let source = unmap(source);
        let mut stream = stream;
        match Arc::clone(&self)
            .serve_inner(&mut stream, source, dispatcher)
            .await
        {
            Ok(Handed::Dispatch) => {}
            // The SOCKS side was handed the connection; it closed it if it did not route it.
            Ok(Handed::Socks) => {}
            Ok(Handed::Closed) | Err(_) => drop(stream),
        }
    }

    async fn serve_inner(
        self: &Arc<Self>,
        stream: &mut Stream,
        source: SocketAddr,
        dispatcher: Arc<dyn Dispatch>,
    ) -> Result<Handed, ()> {
        let result = match self.kind {
            Kind::Http => self.serve_http(stream, source, dispatcher).await,
            Kind::Mixed => self.serve_mixed(stream, source, dispatcher).await,
        };
        match result {
            Ok(handed) => Ok(handed),
            Err(error) => {
                ours_runtime::listen::refused(
                    &format!("inbound/{}[{}]", self.kind.type_name(), self.tag),
                    source,
                    &error,
                );
                Err(())
            }
        }
    }

    async fn serve_mixed(
        self: &Arc<Self>,
        stream: &mut Stream,
        source: SocketAddr,
        dispatcher: Arc<dyn Dispatch>,
    ) -> Result<Handed, String> {
        // The reference peeks one byte with no deadline at all; here the listener's first
        // request timeout bounds it, as it bounds the head or the SOCKS greeting that follows.
        let mut first = [0u8; 1];
        match ours_runtime::listen::handshake(stream.read(&mut first)).await {
            Ok(0) => return Ok(Handed::Closed),
            Ok(_) => {}
            Err(error) if is_closed(&error) => return Ok(Handed::Closed),
            Err(error) => return Err(error.to_string()),
        }
        if first[0] != SOCKS4_VERSION && first[0] != SOCKS5_VERSION {
            // Not a SOCKS greeting: it is HTTP, and the byte read starts its head.
            return self
                .serve_http_from(stream, source, dispatcher, vec![first[0]])
                .await;
        }
        let socks = self
            .socks
            .as_ref()
            .ok_or_else(|| "socks: no SOCKS handler is configured".to_string())?;
        let mut read = vec![first[0]];
        let mut chunk = [0u8; 4096];
        match ours_runtime::listen::handshake(stream.read(&mut chunk)).await {
            Ok(0) => {}
            Ok(read_more) => read.extend_from_slice(&chunk[..read_more]),
            Err(error) if is_closed(&error) => {}
            Err(error) => return Err(error.to_string()),
        }
        let metadata = Metadata::new(
            Arc::clone(&self.tag),
            self.kind.type_name(),
            Network::Tcp,
            source,
            Destination::Socket(SocketAddr::from(([0, 0, 0, 0], 0))),
        );
        let pending = std::mem::replace(stream, Stream::Boxed(Box::new(tokio::io::empty())));
        Arc::clone(socks)
            .serve(pending, read, metadata, dispatcher, self.udp_timeout)
            .await
            .map_err(|error| error.to_string())?;
        Ok(Handed::Socks)
    }

    /// The HTTP side over one connection: requests until one takes the connection over.
    async fn serve_http(
        self: &Arc<Self>,
        stream: &mut Stream,
        source: SocketAddr,
        dispatcher: Arc<dyn Dispatch>,
    ) -> Result<Handed, String> {
        self.serve_http_from(stream, source, dispatcher, Vec::new())
            .await
    }

    async fn serve_http_from(
        self: &Arc<Self>,
        stream: &mut Stream,
        source: SocketAddr,
        dispatcher: Arc<dyn Dispatch>,
        prefix: Vec<u8>,
    ) -> Result<Handed, String> {
        let mut buffer = prefix;
        loop {
            let Some(request) = read_head(stream, &mut buffer).await? else {
                return Ok(Handed::Closed);
            };
            let keep_alive = request.keep_alive();
            if let Some(user) = self.authenticate(&request) {
                // A client refused with 407 stays within the handshake's time and count.
                ours_runtime::listen::handshake_done();
                // Whatever the head read past its end is the start of the tunnel.
                let rest = std::mem::take(&mut buffer);
                if request.method.eq_ignore_ascii_case("CONNECT") {
                    return self
                        .serve_connect(stream, request, rest, user, source, dispatcher)
                        .await;
                }
                match self
                    .serve_forward(stream, &request, rest, user, source, &dispatcher)
                    .await?
                {
                    Some(rest) => {
                        buffer = rest;
                        continue;
                    }
                    None => return Ok(Handed::Closed),
                }
            }
            let body = discardable(&request).filter(|_| keep_alive);
            write(
                stream,
                &response::proxy_auth_required(request.major, request.minor, body.is_some()),
            )
            .await?;
            match body {
                Some(length) if skip_body(stream, length, &mut buffer).await? => {}
                _ => return Ok(Handed::Closed),
            }
        }
    }

    /// Serves a forward (non-`CONNECT`) request, as `serveForward` does: routes it through the
    /// dispatcher, writes the request to the origin, streams the response back, and returns what
    /// the client sent past the request for the next one, or `None` when the connection is done.
    async fn serve_forward(
        self: &Arc<Self>,
        stream: &mut Stream,
        request: &Request,
        rest: Vec<u8>,
        user: Option<Arc<str>>,
        source: SocketAddr,
        dispatcher: &Arc<dyn Dispatch>,
    ) -> Result<Option<Vec<u8>>, String> {
        let keep_alive = request.keep_alive();
        let destination = match crate::http::destination::forward_destination(request) {
            Ok(destination) => destination,
            Err(error) => {
                let mut buffer = rest;
                let keep = match discardable(request).filter(|_| keep_alive) {
                    Some(length) => skip_body(stream, length, &mut buffer).await?,
                    None => false,
                };
                write(
                    stream,
                    &response::head(request.major, request.minor, 400, &[], keep),
                )
                .await?;
                if !keep {
                    return Err(error);
                }
                return Ok(Some(buffer));
            }
        };
        let framing = match crate::http::forward::request_framing(request) {
            Ok(framing) => framing,
            Err(error) => {
                write(
                    stream,
                    &response::head(request.major, request.minor, 400, &[], false),
                )
                .await?;
                return Err(error);
            }
        };
        let mut metadata = Metadata::new(
            Arc::clone(&self.tag),
            self.kind.type_name(),
            Network::Tcp,
            source,
            destination.clone(),
        );
        match &user {
            Some(user) => tracing::info!(
                "inbound/{}[{}]: [{user}] inbound connection to {destination}",
                self.kind.type_name(),
                self.tag
            ),
            None => tracing::info!(
                "inbound/{}[{}]: inbound connection to {destination}",
                self.kind.type_name(),
                self.tag
            ),
        }
        if let Some(user) = user {
            metadata.learn().user = Some(user);
        }
        let mut client = crate::http::forward::Replay::new(
            rest,
            std::mem::replace(stream, Stream::Boxed(Box::new(tokio::io::empty()))),
        );
        let outcome = self
            .forward(
                dispatcher,
                &metadata,
                request,
                framing,
                keep_alive,
                &mut client,
            )
            .await;
        match outcome {
            Ok(Outcome::Continue) => {
                let (rest, stream_back) = client
                    .take_stream()
                    .ok_or_else(|| "forward: the connection was lost".to_string())?;
                *stream = stream_back;
                Ok(Some(rest))
            }
            Ok(Outcome::Tunnel(prefix, upstream)) => {
                let (_, client_stream) = client
                    .take_stream()
                    .ok_or_else(|| "forward: the connection was lost".to_string())?;
                *stream = Stream::Spliced(Box::new(crate::http::tunnel::Buffered::new(
                    prefix,
                    client_stream,
                )));
                let result = relay(stream, upstream).await;
                result.map(|()| None).map_err(|error| error.to_string())
            }
            Ok(Outcome::Closed) | Err(_) => Ok(None),
        }
    }

    /// Writes one request to its origin and copies the answer back. `Continue` means the client
    /// connection can carry another request; `Tunnel` hands back both sides after a `101`.
    async fn forward(
        self: &Arc<Self>,
        dispatcher: &Arc<dyn Dispatch>,
        metadata: &Metadata,
        request: &Request,
        framing: crate::http::forward::Framing,
        keep_alive: bool,
        client: &mut crate::http::forward::Replay,
    ) -> Result<Outcome, io::Error> {
        let connected = dispatcher
            .connect(metadata.clone())
            .await
            .map_err(|_| io::Error::other("forward: the connection was rejected"))?;
        let (upstream_read, mut upstream_write) = tokio::io::split(connected.stream);
        let mut reader = BufReader::with_capacity(16 << 10, upstream_read);
        let upgrade = request
            .is_upgrade()
            .then(|| request.header("upgrade").unwrap_or_default().to_string());
        let head = crate::http::forward::request_head(request, framing, upgrade.as_deref());
        upstream_write.write_all(&head).await?;
        // The request body moves in its own task, so the response is read while it is written,
        // as the reference's goroutine does.
        let source = client.take_source();
        let framing_copy = framing;
        let mut body = source.map(|mut source| {
            ours_api::task::spawn(async move {
                let mut write = upstream_write;
                let result = source.copy_body(&mut write, framing_copy).await;
                let _ = write.flush().await;
                (source, write, result)
            })
        });
        let mut body_result: Option<BodyDone> = None;
        // The task exists whenever the client may still send, even if it has nothing to send.
        let mut body_pending = body.is_some();
        loop {
            let response = {
                let head = crate::http::forward::read_head(&mut reader);
                tokio::pin!(head);
                loop {
                    tokio::select! {
                        response = &mut head => break response?,
                        result = body_finished(&mut body, &mut body_result), if body_pending => {
                            result?;
                            body_pending = false;
                        }
                    }
                }
            };
            let Some(response) = response else {
                // The upstream closed without answering: answer 502, as the reference does.
                let keep = keep_alive && !body_pending;
                client
                    .write(&response::head(
                        request.major,
                        request.minor,
                        502,
                        &[],
                        keep,
                    ))
                    .await?;
                client.write_flush().await?;
                if body_pending {
                    body_finished(&mut body, &mut body_result).await?;
                }
                if let Some((source, _, _)) = body_result.take() {
                    client.put_source(source);
                }
                return Ok(if keep {
                    Outcome::Continue
                } else {
                    Outcome::Closed
                });
            };
            if response.status == 101 {
                if upgrade.is_none() {
                    return Err(io::Error::other("unexpected 101 response"));
                }
                client
                    .write(&crate::http::forward::upgrade_head(request, &response))
                    .await?;
                client.write_flush().await?;
                if body_pending {
                    body_finished(&mut body, &mut body_result).await?;
                }
                let Some((mut source, upstream_write, _)) = body_result.take() else {
                    return Err(io::Error::other("forward: the request body is missing"));
                };
                let prefix = source.take_rest();
                client.put_source(source);
                let buffered = reader.buffer().to_vec();
                let mut upstream = ours_api::Stream::Boxed(Box::new(tokio::io::join(
                    reader.into_inner(),
                    upstream_write,
                )));
                if !buffered.is_empty() {
                    upstream = Stream::Boxed(Box::new(crate::http::tunnel::Buffered::new(
                        buffered, upstream,
                    )));
                }
                return Ok(Outcome::Tunnel(prefix, upstream));
            }
            if response.status < 200 {
                let interim = crate::http::forward::interim_head(request, &response);
                client.write(&interim).await?;
                client.write_flush().await?;
                continue;
            }
            let plan = crate::http::forward::plan_response(request, &response, keep_alive)
                .map_err(io::Error::other)?;
            client
                .write(&crate::http::forward::response_head(
                    request, &response, &plan, keep_alive,
                ))
                .await?;
            {
                let body_copy =
                    crate::http::forward::copy_body(&mut reader, client.writer()?, plan.body);
                tokio::pin!(body_copy);
                loop {
                    tokio::select! {
                        result = &mut body_copy => {
                            result?;
                            break;
                        }
                        result = body_finished(&mut body, &mut body_result), if body_pending => {
                            result?;
                            body_pending = false;
                        }
                    }
                }
            }
            // The origin has answered; a body still being written must end before the next
            // request can use the connection, as the reference's `finishRequestWrite` waits.
            if body_pending {
                match tokio::time::timeout(
                    FINISH_BODY_TIMEOUT,
                    body_finished(&mut body, &mut body_result),
                )
                .await
                {
                    Ok(result) => result?,
                    Err(_) => return Ok(Outcome::Closed),
                }
            }
            if let Some((source, _, _)) = body_result.take() {
                client.put_source(source);
            }
            client.write_flush().await?;
            if plan.close {
                return Ok(Outcome::Closed);
            }
            return Ok(Outcome::Continue);
        }
    }

    /// The user a request authenticated as; `Some(None)` when the inbound has no users, because
    /// then nothing is asked of the client and the connection is routed without one.
    fn authenticate(&self, request: &Request) -> Option<Option<Arc<str>>> {
        let authenticator = self.authenticator.load();
        if !authenticator.required() {
            return Some(None);
        }
        let authorization = request.header("proxy-authorization")?;
        let user = authenticator.check(authorization)?;
        Some(Some(Arc::from(user)))
    }

    /// Answers `200`, then hands the connection to the dispatcher with what came after the head.
    async fn serve_connect(
        self: &Arc<Self>,
        stream: &mut Stream,
        request: Request,
        rest: Vec<u8>,
        user: Option<Arc<str>>,
        source: SocketAddr,
        dispatcher: Arc<dyn Dispatch>,
    ) -> Result<Handed, String> {
        let destination = match crate::http::destination::connect_destination(&request) {
            Ok(destination) => destination,
            Err(error) => {
                write(
                    stream,
                    &response::head(request.major, request.minor, 400, &[], false),
                )
                .await?;
                return Err(error);
            }
        };
        write(stream, &response::established(request.major, request.minor)).await?;
        let mut metadata = Metadata::new(
            Arc::clone(&self.tag),
            self.kind.type_name(),
            Network::Tcp,
            source,
            destination.clone(),
        );
        match &user {
            Some(user) => tracing::info!(
                "inbound/{}[{}]: [{user}] inbound connection to {destination}",
                self.kind.type_name(),
                self.tag
            ),
            None => tracing::info!(
                "inbound/{}[{}]: inbound connection to {destination}",
                self.kind.type_name(),
                self.tag
            ),
        }
        if let Some(user) = user {
            metadata.learn().user = Some(user);
        }
        let pending = std::mem::replace(stream, Stream::Boxed(Box::new(tokio::io::empty())));
        let stream = Buffered::new(rest, pending);
        dispatcher.route_stream(Stream::Spliced(Box::new(stream)), metadata);
        Ok(Handed::Dispatch)
    }
}

/// What a forward request left behind.
enum Outcome {
    /// A `101`: what the client sent past the head, then the upstream side.
    /// The client connection can carry another request.
    Continue,
    Tunnel(Vec<u8>, Stream),
    /// The connection is done.
    Closed,
}

/// Who owns the connection once serving returns.
enum Handed {
    Dispatch,
    Socks,
    Closed,
}

/// The request body being written to the origin, in its own task.
type BodyTask = tokio::task::JoinHandle<BodyDone>;

/// What the request body task gives back: the client's bytes, the origin's writer, and whether
/// the body was written whole.
type BodyDone = (
    crate::http::forward::Source,
    tokio::io::WriteHalf<Stream>,
    io::Result<()>,
);

/// Waits for the request body to finish being written and keeps what it gives back.
///
/// The task handle stays in `body` until the join is done: `select!` drops this future whenever
/// the response side is ready first, and taking the handle out up front would detach the task,
/// losing the client half it holds.
async fn body_finished(
    body: &mut Option<BodyTask>,
    result: &mut Option<BodyDone>,
) -> io::Result<()> {
    let Some(task) = body.as_mut() else {
        return Ok(());
    };
    let joined = task
        .await
        .map_err(|error| io::Error::other(format!("forward: request body task: {error}")))?;
    body.take();
    let written = match &joined.2 {
        Ok(()) => Ok(()),
        Err(error) => Err(io::Error::new(error.kind(), error.to_string())),
    };
    *result = Some(joined);
    written
}

/// Relays a switched-protocol connection both ways, as `relayUpgrade` does.
async fn relay(stream: &mut Stream, upstream: Stream) -> io::Result<()> {
    let client = std::mem::replace(stream, Stream::Boxed(Box::new(tokio::io::empty())));
    ours_relay::relay_stream(client, upstream).await.map(|_| ())
}

async fn write(stream: &mut Stream, bytes: &[u8]) -> Result<(), String> {
    stream
        .write_all(bytes)
        .await
        .map_err(|error| error.to_string())?;
    stream.flush().await.map_err(|error| error.to_string())
}

fn is_closed(error: &io::Error) -> bool {
    matches!(
        error.kind(),
        io::ErrorKind::UnexpectedEof | io::ErrorKind::ConnectionReset | io::ErrorKind::BrokenPipe
    )
}

/// Reads one request head from `stream`, keeping what follows it in `buffer`. `None` when the
/// peer closed first.
async fn read_head(stream: &mut Stream, buffer: &mut Vec<u8>) -> Result<Option<Request>, String> {
    loop {
        match head::parse(buffer, 0) {
            Read::Done { request, rest } => {
                *buffer = rest;
                return Ok(Some(request));
            }
            Read::Failed(error) => {
                let status = match error {
                    HeadError::TooLarge => response::unframed(431),
                    HeadError::BadVersion(_) => response::unframed(505),
                    _ => response::unframed(400),
                };
                // The head could not be read, so the connection cannot be reused: close, as the
                // reference does for an unreadable head.
                let _ = stream.write_all(&status).await;
                return Err(error.to_string());
            }
            Read::More => {}
        }
        let mut chunk = [0u8; 8192];
        match ours_runtime::listen::handshake(stream.read(&mut chunk)).await {
            Ok(0) => return Ok(None),
            Ok(read) => buffer.extend_from_slice(&chunk[..read]),
            Err(error) if is_closed(&error) => return Ok(None),
            Err(error) => return Err(error.to_string()),
        }
        // The head is bounded, so a body a request carries does not have to fit: the parser only
        // holds the bytes it has not consumed yet.
        if buffer.len() > head::MAX_HEADER_BYTES {
            let _ = stream.write_all(&response::unframed(431)).await;
            return Err(HeadError::TooLarge.to_string());
        }
    }
}

/// The length of the body of a refused request, when it is short enough to read past and keep
/// the connection. A request with neither `Content-Length` nor `Transfer-Encoding` has no body
/// (RFC 9112, section 6.3); a chunked one is not read past.
fn discardable(request: &Request) -> Option<u64> {
    if request.header("transfer-encoding").is_some() {
        return None;
    }
    match request.header("content-length") {
        None => Some(0),
        Some(length) => length
            .trim()
            .parse()
            .ok()
            .filter(|&length| length <= MAX_DISCARD_BODY),
    }
}

/// Skips the `length` bytes of body of a refused request so the connection can carry the next
/// one. `false` when the connection ends first.
async fn skip_body(stream: &mut Stream, length: u64, buffer: &mut Vec<u8>) -> Result<bool, String> {
    let buffered = std::mem::take(buffer);
    let take = (buffered.len() as u64).min(length);
    let mut remaining = length - take;
    if remaining == 0 {
        *buffer = buffered[take as usize..].to_vec();
        return Ok(true);
    }
    let mut chunk = [0u8; 8192];
    while remaining > 0 {
        let want = (chunk.len() as u64).min(remaining) as usize;
        match ours_runtime::listen::handshake(stream.read(&mut chunk[..want])).await {
            Ok(0) => return Ok(false),
            Ok(read) => remaining -= read as u64,
            Err(_) => return Ok(false),
        }
    }
    Ok(true)
}
