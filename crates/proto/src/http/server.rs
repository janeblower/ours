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

use ours_api::dispatch::Refused;
use ours_api::session::unmap;
use ours_api::{Access, Dispatch, Metadata, Network, Stream};
use ours_runtime::listen::HANDSHAKE_TIMEOUT;
use tokio::io::{AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::time::Instant;

use crate::http::auth::Authenticator;
use crate::http::head::{self, HeadError, Read, Request};
use crate::http::response;
use crate::http1::content_length;
use ours_api::stream::Prefixed;

pub const TYPE_HTTP: &str = "http";
pub const TYPE_MIXED: &str = "mixed";

/// The SOCKS versions a mixed inbound tells apart from HTTP. A first byte of `4` or `5` is a
/// SOCKS greeting, and nothing an HTTP request line can start with, since Go's `readRequest`
/// requires a token method.
pub const SOCKS4_VERSION: u8 = 4;
pub const SOCKS5_VERSION: u8 = 5;

/// How long the client has to finish a request body once the origin has answered, as the
/// reference's `discardBodyTimeout`; also how long a peer that makes no progress is waited for.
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
        source: SocketAddr,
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
    /// connection opened after it checks the new one.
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
        // Whoever was handed the connection took it out of `stream`; what is left closes here.
        Arc::clone(&self)
            .serve_inner(&mut stream, source, dispatcher)
            .await;
    }

    async fn serve_inner(
        self: &Arc<Self>,
        stream: &mut Stream,
        source: SocketAddr,
        dispatcher: Arc<dyn Dispatch>,
    ) {
        let result = match self.kind {
            Kind::Http => {
                self.serve_http_from(stream, source, dispatcher, Vec::new())
                    .await
            }
            Kind::Mixed => self.serve_mixed(stream, source, dispatcher).await,
        };
        if let Err(error) = result {
            ours_runtime::listen::refused(
                &format!("inbound/{}[{}]", self.kind.type_name(), self.tag),
                source,
                &error,
            );
        }
    }

    async fn serve_mixed(
        self: &Arc<Self>,
        stream: &mut Stream,
        source: SocketAddr,
        dispatcher: Arc<dyn Dispatch>,
    ) -> Result<(), String> {
        // The reference peeks one byte with no deadline at all; here the listener's first
        // request timeout bounds it, as it bounds the head or the SOCKS greeting that follows.
        let mut first = [0u8; 1];
        match ours_runtime::listen::handshake(stream.read(&mut first)).await {
            Ok(0) => return Ok(()),
            Ok(_) => {}
            Err(error) if is_closed(&error) => return Ok(()),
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
        let pending = std::mem::replace(stream, Stream::Boxed(Box::new(tokio::io::empty())));
        Arc::clone(socks)
            .serve(pending, read, source, dispatcher, self.udp_timeout)
            .await
            .map_err(|error| error.to_string())?;
        Ok(())
    }

    /// The HTTP side over one connection, after `prefix` was read off it: requests until one takes
    /// the connection over.
    async fn serve_http_from(
        self: &Arc<Self>,
        stream: &mut Stream,
        source: SocketAddr,
        dispatcher: Arc<dyn Dispatch>,
        prefix: Vec<u8>,
    ) -> Result<(), String> {
        let mut buffer = prefix;
        loop {
            let Some(request) = read_head(stream, &mut buffer).await? else {
                return Ok(());
            };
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
                    None => return Ok(()),
                }
            }
            if !refuse(stream, &request, response::proxy_auth_required, &mut buffer).await? {
                return Ok(());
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
        user: Option<(Arc<str>, Access)>,
        source: SocketAddr,
        dispatcher: &Arc<dyn Dispatch>,
    ) -> Result<Option<Vec<u8>>, String> {
        let destination = match crate::http::destination::forward_destination(request) {
            Ok(destination) => destination,
            Err(error) => {
                let mut buffer = rest;
                let answer = |major, minor, keep| response::head(major, minor, 400, &[], keep);
                if !refuse(stream, request, answer, &mut buffer).await? {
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
                linger(stream).await;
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
            Some((user, _)) => tracing::info!(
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
        if let Some((user, access)) = user {
            metadata.set_user(Some(user), access);
        }
        let mut client = crate::http::forward::Replay::new(
            rest,
            std::mem::replace(stream, Stream::Boxed(Box::new(tokio::io::empty()))),
        );
        let outcome = self
            .forward(dispatcher, &metadata, request, framing, &mut client)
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
                *stream = Stream::Spliced(Box::new(Prefixed::new(prefix, client_stream)));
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
        client: &mut crate::http::forward::Replay,
    ) -> Result<Outcome, io::Error> {
        let keep_alive = request.keep_alive();
        let bad_gateway = |keep| response::head(request.major, request.minor, 502, &[], keep);
        let connected = match dispatcher.connect(metadata.clone()).await {
            Ok(connected) => connected,
            Err(Refused::Rejected(_)) => {
                return Err(io::Error::other("forward: the connection was rejected"));
            }
            Err(Refused::Failed) => {
                let keep = keep_alive && framing == crate::http::forward::Framing::None;
                client.write(&bad_gateway(keep)).await?;
                client.write_flush().await?;
                if keep {
                    return Ok(Outcome::Continue);
                }
                client.linger().await;
                return Ok(Outcome::Closed);
            }
        };
        let (upstream_read, upstream_write) = tokio::io::split(connected.stream);
        let mut reader = BufReader::with_capacity(16 << 10, upstream_read);
        let upgrade = request
            .is_upgrade()
            .then(|| request.header("upgrade").unwrap_or_default().to_vec());
        let head = crate::http::forward::request_head(request, framing, upgrade.as_deref());
        // The request moves in its own task, so the response is read while it is written,
        // as the reference's goroutine does.
        let mut source = client
            .take_source()
            .ok_or_else(|| io::Error::other("forward: the connection was lost"))?;
        let mut body = Body::Writing(BodyTask(ours_api::task::spawn(async move {
            let mut write = upstream_write;
            let result = match write.write_all(&head).await {
                Ok(()) => crate::http::forward::copy_body(&mut source, &mut write, framing).await,
                failed => failed,
            };
            if result.is_err() {
                // An origin waiting for the rest of the body learns that there is none.
                let _ = tokio::time::timeout(FINISH_BODY_TIMEOUT, write.shutdown()).await;
            }
            (source, write, result)
        })));
        // An origin may answer and close before it has read the whole body, which fails the
        // writing: what it answered is still there to read.
        let mut deadline = None;
        loop {
            let response = {
                let head = crate::http::forward::read_head(&mut reader);
                tokio::pin!(head);
                loop {
                    let expired = tokio::time::sleep_until(deadline.unwrap_or_else(Instant::now));
                    tokio::select! {
                        biased;
                        result = body.finish(), if body.writing() => {
                            result?;
                            if body.failed() {
                                deadline = Some(Instant::now() + FINISH_BODY_TIMEOUT);
                            }
                        }
                        response = &mut head => break response.unwrap_or(None),
                        () = expired, if deadline.is_some() => break None,
                    }
                }
            };
            // The origin may close with the body unread, and the connection must not then be
            // announced as kept: how much of the body the client still sends is not known.
            let keep_alive = keep_alive
                && !body.failed()
                && !(body.writing() && response.as_ref().is_none_or(|head| head.closes()));
            let response = response.filter(|response| match response.status {
                101 => upgrade.is_some(),
                100..200 => true,
                _ => crate::http::forward::plan_response(request, response, keep_alive).is_ok(),
            });
            let Some(response) = response else {
                // The upstream closed without an answer, or its answer cannot be read or framed:
                // answer 502, as the reference does.
                let keep = keep_alive && !body.writing();
                client.write(&bad_gateway(keep)).await?;
                if !keep {
                    // The client need not send the rest of its body to see the end.
                    client.write_flush().await?;
                    client.shutdown().await?;
                }
                return settle(client, body, keep).await;
            };
            if response.status == 101 {
                client
                    .write(&crate::http::forward::upgrade_head(request, &response))
                    .await?;
                client.write_flush().await?;
                body.finish().await?;
                let Body::Done((mut source, upstream_write, Ok(()))) = body else {
                    return Err(io::Error::other("forward: the request body was cut short"));
                };
                let prefix = source.take_rest();
                client.put_source(source);
                let buffered = reader.buffer().to_vec();
                let mut upstream = ours_api::Stream::Boxed(Box::new(tokio::io::join(
                    reader.into_inner(),
                    upstream_write,
                )));
                if !buffered.is_empty() {
                    upstream = Stream::Boxed(Box::new(Prefixed::new(buffered, upstream)));
                }
                return Ok(Outcome::Tunnel(prefix, upstream));
            }
            if response.status < 200 {
                // HTTP/1.0 has no interim responses (RFC 9110, section 15.2).
                if (request.major, request.minor) != (1, 0) {
                    let interim = crate::http::forward::interim_head(request, &response);
                    client.write(&interim).await?;
                    client.write_flush().await?;
                }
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
                        result = body.finish(), if body.writing() => result?,
                    }
                }
            }
            return settle(client, body, !plan.close).await;
        }
    }

    /// The user a request authenticated as; `Some(None)` when the inbound has no users, because
    /// then nothing is asked of the client and the connection is routed without one.
    fn authenticate(&self, request: &Request) -> Option<Option<(Arc<str>, Access)>> {
        let authenticator = self.authenticator.load();
        if !authenticator.required() {
            return Some(None);
        }
        let authorization = std::str::from_utf8(request.header("proxy-authorization")?).ok()?;
        let (user, access) = authenticator.authenticate(authorization)?;
        Some(Some((Arc::from(user), access.clone())))
    }

    /// Answers `200`, then hands the connection to the dispatcher with what came after the head.
    async fn serve_connect(
        self: &Arc<Self>,
        stream: &mut Stream,
        request: Request,
        rest: Vec<u8>,
        user: Option<(Arc<str>, Access)>,
        source: SocketAddr,
        dispatcher: Arc<dyn Dispatch>,
    ) -> Result<(), String> {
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
            Some((user, _)) => tracing::info!(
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
        if let Some((user, access)) = user {
            metadata.set_user(Some(user), access);
        }
        let pending = std::mem::replace(stream, Stream::Boxed(Box::new(tokio::io::empty())));
        let stream = Prefixed::new(rest, pending);
        dispatcher.route_stream(Stream::Spliced(Box::new(stream)), metadata);
        Ok(())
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

/// The request, written to the origin in a task of its own.
enum Body {
    Writing(BodyTask),
    Done(BodyDone),
}

/// The task holds a half of the client's connection, which would stay open as long as it runs.
struct BodyTask(tokio::task::JoinHandle<BodyDone>);

impl Drop for BodyTask {
    fn drop(&mut self) {
        self.0.abort();
    }
}

/// What the request body task gives back: the client's bytes, the origin's writer, and whether
/// the body was written whole.
type BodyDone = (
    crate::http::forward::Source,
    tokio::io::WriteHalf<Stream>,
    io::Result<()>,
);

impl Body {
    fn writing(&self) -> bool {
        matches!(self, Body::Writing(_))
    }

    fn failed(&self) -> bool {
        matches!(self, Body::Done((_, _, Err(_))))
    }

    /// Waits for the writing to end, well or not; an error is the task's own. May be dropped
    /// halfway, as `select!` does whenever the response is ready first.
    async fn finish(&mut self) -> io::Result<()> {
        if let Body::Writing(task) = self {
            let done = (&mut task.0).await.map_err(|error| {
                io::Error::other(format!("forward: request body task: {error}"))
            })?;
            *self = Body::Done(done);
        }
        Ok(())
    }
}

/// Ends an exchange the client has the whole answer to. A body still being written must end
/// before the next request can use the connection, as the reference's `finishRequestWrite` waits.
async fn settle(
    client: &mut crate::http::forward::Replay,
    mut body: Body,
    keep: bool,
) -> io::Result<Outcome> {
    client.write_flush().await?;
    if let Ok(result) = tokio::time::timeout(FINISH_BODY_TIMEOUT, body.finish()).await {
        result?;
    }
    let Body::Done((source, _, written)) = body else {
        return Ok(Outcome::Closed);
    };
    client.put_source(source);
    if written.is_err() {
        client.linger().await;
        return Ok(Outcome::Closed);
    }
    Ok(match keep {
        true => Outcome::Continue,
        false => Outcome::Closed,
    })
}

/// Ends a connection whose client may still be sending: closing a socket with input unread
/// resets it, and the reset can destroy the answer before the client reads it.
pub(crate) async fn linger(stream: &mut Stream) {
    let _ = tokio::time::timeout(FINISH_BODY_TIMEOUT, async {
        let _ = stream.shutdown().await;
        tokio::io::copy(stream, &mut tokio::io::sink()).await
    })
    .await;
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
/// (RFC 9112, section 6.3); a chunked one, or one of a doubtful length, is not read past.
fn discardable(request: &Request) -> Option<u64> {
    if request.header("transfer-encoding").is_some() {
        return None;
    }
    let length = content_length(request.header_all("content-length")).ok()?;
    Some(length.unwrap_or(0)).filter(|&length| length <= MAX_DISCARD_BODY)
}

/// Turns `request` down with `answer`, told whether the connection is kept, and reads past its
/// body. `false` when the connection is done.
async fn refuse(
    stream: &mut Stream,
    request: &Request,
    answer: impl Fn(u8, u8, bool) -> Vec<u8>,
    buffer: &mut Vec<u8>,
) -> Result<bool, String> {
    let body = discardable(request).filter(|&length| {
        // A client that waited for `100 Continue` may send its next request instead of the body.
        let unasked = length > 0
            && (request.major, request.minor) != (1, 0)
            && request.has_token("expect", "100-continue");
        request.keep_alive() && !unasked
    });
    // Answered first: the client may be waiting for `100 Continue` before it sends the body.
    write(
        stream,
        &answer(request.major, request.minor, body.is_some()),
    )
    .await?;
    let kept = match body {
        // Once authenticated, a connection has no other deadline.
        Some(length) => tokio::time::timeout(HANDSHAKE_TIMEOUT, skip_body(stream, length, buffer))
            .await
            .unwrap_or(false),
        None => false,
    };
    if !kept {
        linger(stream).await;
    }
    Ok(kept)
}

/// Skips the `length` bytes of body of a refused request so the connection can carry the next
/// one. `false` when the connection ends or the client stops sending first.
async fn skip_body(stream: &mut Stream, length: u64, buffer: &mut Vec<u8>) -> bool {
    let buffered = std::mem::take(buffer);
    let take = (buffered.len() as u64).min(length);
    let mut remaining = length - take;
    if remaining == 0 {
        *buffer = buffered[take as usize..].to_vec();
        return true;
    }
    let mut chunk = [0u8; 8192];
    while remaining > 0 {
        let want = (chunk.len() as u64).min(remaining) as usize;
        let read = ours_runtime::listen::handshake(stream.read(&mut chunk[..want]));
        match tokio::time::timeout(FINISH_BODY_TIMEOUT, read).await {
            Ok(Ok(read)) if read > 0 => remaining -= read as u64,
            _ => return false,
        }
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;
    use ours_api::dispatch::{Connected, Guard, Release};
    use ours_api::{BoxFuture, PacketConn};
    use std::pin::Pin;
    use std::task::{Context, Poll};
    use tokio::io::{AsyncRead, AsyncWrite, DuplexStream, ReadBuf};

    /// An origin that takes a request, never answers and never takes the end of the stream.
    struct Stuck;

    impl AsyncRead for Stuck {
        fn poll_read(
            self: Pin<&mut Self>,
            _: &mut Context<'_>,
            _: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            Poll::Pending
        }
    }

    impl AsyncWrite for Stuck {
        fn poll_write(
            self: Pin<&mut Self>,
            _: &mut Context<'_>,
            data: &[u8],
        ) -> Poll<io::Result<usize>> {
            Poll::Ready(Ok(data.len()))
        }

        fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }

        fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Pending
        }
    }

    impl Release for Stuck {
        fn release(&self, _: usize) {}
    }

    /// Connects every request to [`Stuck`].
    impl Dispatch for Stuck {
        fn route_stream(&self, _: Stream, _: Metadata) {}

        fn route_packet(&self, _: Box<dyn PacketConn>, _: Metadata, _: Duration) {}

        fn connect(&self, metadata: Metadata) -> BoxFuture<'static, Result<Connected, Refused>> {
            Box::pin(async {
                Ok(Connected {
                    stream: Stream::Boxed(Box::new(Stuck)),
                    metadata,
                    tracked: Guard::new(Arc::new(Stuck), 0),
                })
            })
        }

        fn inject(&self, _: &str, _: Stream, _: SocketAddr) -> io::Result<()> {
            Err(io::ErrorKind::Unsupported.into())
        }

        fn inject_packet(&self, _: &str, _: Box<dyn PacketConn>, _: SocketAddr) -> io::Result<()> {
            Err(io::ErrorKind::Unsupported.into())
        }
    }

    /// The client's end of a connection to an inbound without users, and the serving of it.
    fn serve() -> (DuplexStream, tokio::task::JoinHandle<()>) {
        let (client, stream) = tokio::io::duplex(1 << 16);
        let server = Arc::new(Server {
            kind: Kind::Http,
            tag: "in".into(),
            authenticator: Arc::new(arc_swap::ArcSwap::from_pointee(Authenticator::new(&[]))),
            udp_timeout: Duration::from_secs(300),
            socks: None,
            tls: None,
        });
        let serving = server.serve(
            Stream::Boxed(Box::new(stream)),
            ([127, 0, 0, 1], 1).into(),
            Arc::new(Stuck),
        );
        (client, ours_api::task::spawn(serving))
    }

    async fn answer(client: &mut DuplexStream) -> String {
        let mut answer = Vec::new();
        while !answer.ends_with(b"\r\n\r\n") {
            assert_ne!(client.read_buf(&mut answer).await.unwrap(), 0);
        }
        String::from_utf8(answer).unwrap()
    }

    const KEPT: &str = "HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n";
    const CLOSED: &str =
        "HTTP/1.1 400 Bad Request\r\nConnection: close\r\nContent-Length: 0\r\n\r\n";

    /// The body of a refused request is waited for while it comes, though not for ever.
    #[tokio::test(start_paused = true)]
    async fn a_refused_body_may_come_slowly() {
        for (length, pause, kept) in [(10, 4, true), (10, 6, false), (100, 4, false)] {
            let (mut client, serving) = serve();
            let head = format!("POST / HTTP/1.1\r\nHost: a\r\nContent-Length: {length}\r\n\r\n");
            client.write_all(head.as_bytes()).await.unwrap();
            assert_eq!(answer(&mut client).await, KEPT);
            let mut sent = 0;
            while sent < length && client.write_all(b"b").await.is_ok() {
                sent += 1;
                tokio::time::sleep(Duration::from_secs(pause)).await;
            }
            let name = format!("{length} bytes, one in {pause} s, {sent} sent");
            assert_eq!(sent == length, kept, "{name}");
            if kept {
                let next = b"GET / HTTP/1.1\r\nHost: a\r\nConnection: close\r\n\r\n";
                client.write_all(next).await.unwrap();
                assert_eq!(answer(&mut client).await, CLOSED, "{name}");
            }
            drop(client);
            serving.await.unwrap();
        }
    }

    /// Whether the body behind `Expect: 100-continue` still comes is not known.
    #[tokio::test(start_paused = true)]
    async fn a_refused_expectation_ends_the_connection() {
        for (fields, expected) in [
            ("Content-Length: 5\r\nExpect: 100-continue", CLOSED),
            ("Content-Length: 0\r\nExpect: 100-continue", KEPT),
            ("Content-Length: 5", KEPT),
        ] {
            let (mut client, _serving) = serve();
            let head = format!("POST / HTTP/1.1\r\nHost: a\r\n{fields}\r\n\r\n");
            client.write_all(head.as_bytes()).await.unwrap();
            assert_eq!(answer(&mut client).await, expected, "{fields:?}");
        }
    }

    /// A client gone in the middle of its body ends the exchange, whatever the origin does.
    #[tokio::test(start_paused = true)]
    async fn a_stuck_origin_is_let_go() {
        let (mut client, serving) = serve();
        client
            .write_all(b"POST http://a/ HTTP/1.1\r\nHost: a\r\nContent-Length: 50\r\n\r\nzz")
            .await
            .unwrap();
        tokio::time::sleep(Duration::from_secs(1)).await;
        drop(client);
        tokio::time::timeout(Duration::from_secs(15), serving)
            .await
            .expect("the exchange outlives its client")
            .unwrap();
    }
}
