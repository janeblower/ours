//! What a TLS inbound answers a connection that is no client of its own when no `fallbacks` take
//! it: what Caddy answers, whose TLS and HTTP are Go's, on a host it serves no site for. An
//! HTTP/1 request gets Caddy's empty `200`, and the connection stays open for the next; bytes Go's
//! server cannot parse get its `400` once a line ends, or once the peer ends or runs out of the
//! listener's time for a first request; the connection then ends as Go's `tls.Conn.Close` ends
//! it, close_notify and FIN.
//!
//! This only passes for a web server to a prober that looks no further; `fallbacks` to a real
//! site or REALITY make the server one.

use std::future::Future;
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::{Arc, Mutex, PoisonError};
use std::task::{Context, Poll};
use std::time::Duration;

use ours_api::Stream;
use ours_runtime::listen;
use ours_tls_options::InboundTLSOptions;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::time::Instant;

use crate::http1::{self, Prefixed};

/// Go's `tls.Conn.Close` gives close_notify this long to go out.
const CLOSE: Duration = Duration::from_secs(5);
/// Go's server answers a head past its limit with this. Its limit is 1 MiB; this one stops at
/// [`http1::MAX_HEAD`].
const TOO_LARGE: &[u8] = b"HTTP/1.1 431 Request Header Fields Too Large\r\nContent-Type: text/plain; charset=utf-8\r\nConnection: close\r\n\r\n431 Request Header Fields Too Large";

/// Answers `stream`, of which `read` was read already, as Caddy would and closes it. `alpn` is
/// what TLS agreed on; `h2` gets HTTP/2. The peer has what is left of the listener's time for a
/// first request, and no more than [`listen::HANDSHAKE_TIMEOUT`] in any case. Answers are dated
/// by `clock`.
pub async fn answer(stream: Stream, read: Vec<u8>, alpn: &str, clock: &ours_clock::Clock) {
    let deadline = Instant::now() + listen::HANDSHAKE_TIMEOUT;
    let stream = Prefixed::wrap(stream, read);
    if alpn == "h2" {
        h2(stream, deadline, clock).await;
    } else {
        let mut stream = stream;
        // Writes are timed too: a peer that sends requests and reads none would hold the
        // connection, and its `max_handshakes` permit, forever.
        let _ = within(deadline, http(&mut stream, deadline, clock)).await;
        close(stream).await;
    }
}

/// Ends a stream as its transport ends one: a WebSocket close, END_STREAM, close_notify and FIN.
pub async fn close(mut stream: Stream) {
    let _ = tokio::time::timeout(CLOSE, stream.shutdown()).await;
}

/// Whether an inbound on `listen` answers other hosts' probes with [`answer`]: it has TLS, and
/// neither `fallbacks` nor REALITY hand them a real site.
pub fn exposed(listen: SocketAddr, tls: &InboundTLSOptions, fallbacks: bool) -> bool {
    answers(tls, fallbacks) && !listen.ip().to_canonical().is_loopback()
}

/// Offers Caddy's ALPN, `h2` then `http/1.1`, on an inbound whose probes [`answer`] takes, unless
/// the options or a transport name protocols: without it no client gets the HTTP/2 answer.
pub fn offer_alpn(tls: &mut InboundTLSOptions, fallbacks: bool) {
    if tls.alpn.is_empty() && answers(tls, fallbacks) {
        tls.alpn.0 = vec!["h2".to_string(), "http/1.1".to_string()];
    }
}

/// Whether a TLS connection that agreed on no ALPN is closed before the transport of `kind` sees
/// it, as grpc-go closes it (`GRPC_ENFORCE_ALPN_ENABLED`, on by default). REALITY agrees on none,
/// and Xray's gRPC under it does not check.
pub fn enforces_alpn(kind: Option<&str>, tls: &InboundTLSOptions) -> bool {
    kind == Some("grpc") && answers(tls, false)
}

fn answers(tls: &InboundTLSOptions, fallbacks: bool) -> bool {
    let reality = tls.reality.as_ref().is_some_and(|reality| reality.enabled);
    tls.enabled && !reality && !fallbacks
}

/// The warning an [`exposed`] inbound starts with.
pub fn warn_exposed(name: &str, listen: SocketAddr) {
    tracing::warn!(
        "{name}: TLS on {listen} without `fallbacks` or REALITY: probes get a built-in imitation of an empty web server, not a real site; point `fallbacks` at a real web server or use REALITY"
    );
}

async fn within<T>(deadline: Instant, step: impl Future<Output = io::Result<T>>) -> io::Result<T> {
    let step = async {
        tokio::time::timeout_at(deadline, step)
            .await
            .unwrap_or_else(|_| Err(io::ErrorKind::TimedOut.into()))
    };
    listen::handshake(step).await
}

async fn http(stream: &mut Stream, deadline: Instant, clock: &ours_clock::Clock) -> io::Result<()> {
    let mut data = Vec::new();
    loop {
        let end = match read_head(stream, &mut data, deadline).await? {
            Ok(end) => end,
            Err(answer) => return stream.write_all(answer).await,
        };
        let rest = data.split_off(end);
        let request = match http1::parse_head(&data)
            .map_err(|_| http1::MALFORMED)
            .and_then(|head| http1::screen(&head).map(|()| head))
        {
            Ok(request) => request,
            Err(answer) => return stream.write_all(answer).await,
        };
        data = rest;
        // Caddy's default `Alt-Svc` for HTTP/3 is left out, as a Caddy serving `h1 h2` leaves
        // it out: nothing here answers HTTP/3.
        let (answer, close, length) = http1::empty_answer(
            &request,
            200,
            &[("Server".to_string(), "Caddy".to_string())],
            clock,
        );
        stream.write_all(answer.as_bytes()).await?;
        stream.flush().await?;
        if close {
            return Ok(());
        }
        let mut left = length;
        let buffered = data.len().min(usize::try_from(left).unwrap_or(usize::MAX));
        data.drain(..buffered);
        left -= buffered as u64;
        let mut chunk = [0u8; 4096];
        while left > 0 {
            let size = chunk.len().min(usize::try_from(left).unwrap_or(usize::MAX));
            let read = within(deadline, stream.read(&mut chunk[..size])).await?;
            if read == 0 {
                return Ok(());
            }
            left -= read as u64;
        }
    }
}

/// Reads up to the end of a head as Go's server does: a first line that is no request line is
/// answered as soon as it ends. Gives the head's length in `data`, or the answer.
///
/// Go's reader hands over a line cut short by an error as if it were whole: a peer that runs out
/// of time in a first line that is no request line gets the `400` all the same, and one that
/// ends the connection with a request unfinished gets it too.
async fn read_head(
    stream: &mut Stream,
    data: &mut Vec<u8>,
    deadline: Instant,
) -> io::Result<Result<usize, &'static [u8]>> {
    let mut chunk = [0u8; 2048];
    let mut line = false;
    loop {
        if !line && let Some(at) = data.iter().position(|&byte| byte == b'\n') {
            if !request_line(&data[..at]) {
                return Ok(Err(http1::MALFORMED));
            }
            line = true;
        }
        if line && let Some(at) = data.windows(4).position(|window| window == b"\r\n\r\n") {
            return Ok(if at + 4 > http1::MAX_HEAD {
                Err(TOO_LARGE)
            } else {
                Ok(at + 4)
            });
        }
        if data.len() >= http1::MAX_HEAD {
            return Ok(Err(TOO_LARGE));
        }
        match within(deadline, stream.read(&mut chunk)).await {
            Ok(0) if data.is_empty() => return Err(io::ErrorKind::UnexpectedEof.into()),
            Ok(0) => return Ok(Err(http1::MALFORMED)),
            Ok(read) => data.extend_from_slice(&chunk[..read]),
            Err(_) if !line && !data.is_empty() && !request_line(data) => {
                return Ok(Err(http1::MALFORMED));
            }
            Err(error) => return Err(error),
        }
    }
}

fn request_line(line: &[u8]) -> bool {
    let line = line.strip_suffix(b"\r").unwrap_or(line);
    std::str::from_utf8(line).is_ok_and(http1::request_line)
}

/// Go's HTTP/2 server's settings; the order and `SETTINGS_HEADER_TABLE_SIZE` are ours-h2's.
fn h2_config() -> ours_h2::Config {
    ours_h2::Config {
        stream_window: 1 << 20,
        connection_window: 1 << 20,
        max_frame_size: 1 << 20,
        max_concurrent_streams: 250,
        max_header_list_size: (1 << 20) + 320,
        ..ours_h2::Config::default()
    }
}

async fn h2(stream: Stream, deadline: Instant, clock: &ours_clock::Clock) {
    let slot = Arc::new(Mutex::new(Some(stream)));
    let mut connection = ours_h2::server::handshake(Shared(Arc::clone(&slot)), h2_config());
    let serving = async {
        while let Some(Ok((_, mut send))) = connection.accept().await {
            let fields = ours_h2::Fields::new()
                .with(":status", "200")
                .with("server", "Caddy")
                .with("content-length", "0")
                .with("date", &http1::date(clock));
            let _ = send.send_response(&fields, true);
        }
        Ok(())
    };
    let _ = within(deadline, serving).await;
    connection.graceful_shutdown();
    let _ = tokio::time::timeout(Duration::from_secs(1), async {
        while connection.accept().await.is_some() {}
    })
    .await;
    drop(connection);
    let stream = slot.lock().unwrap_or_else(PoisonError::into_inner).take();
    if let Some(stream) = stream {
        close(stream).await;
    }
}

/// The stream under the HTTP/2 connection, left behind for close_notify once the connection is
/// dropped.
struct Shared(Arc<Mutex<Option<Stream>>>);

impl Shared {
    fn with<T>(
        &self,
        use_stream: impl FnOnce(Pin<&mut Stream>) -> Poll<io::Result<T>>,
        closed: T,
    ) -> Poll<io::Result<T>> {
        match self
            .0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .as_mut()
        {
            Some(stream) => use_stream(Pin::new(stream)),
            None => Poll::Ready(Ok(closed)),
        }
    }
}

impl AsyncRead for Shared {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        self.with(|stream| stream.poll_read(cx, buf), ())
    }
}

impl AsyncWrite for Shared {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        self.with(|stream| stream.poll_write(cx, data), 0)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.with(|stream| stream.poll_flush(cx), ())
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.with(|stream| stream.poll_shutdown(cx), ())
    }
}

impl ours_h2::Io for Shared {}
