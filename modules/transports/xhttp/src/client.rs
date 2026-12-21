use super::*;
use crate::split::{Ends, ReadEnd, Split, Wire, WriteEnd};
use ours_api::{BoxFuture, Stream};
use ours_bufpool::{Buf, large_stream_pool, stream_pool};
use ours_proto::h2::tunnel::Tunnel;
use ours_transport_api::{
    ClientTransport, Connection, Dial, Driver, QuicConnection, QuicDial, Request,
};
use std::task::{Context, Poll, Waker};
use std::{
    sync::atomic::{AtomicU32, Ordering},
    time::Instant,
};
use tokio::io::AsyncWriteExt;
use tokio::sync::Mutex;
struct H2Wire {
    sender: ours_h2::client::SendRequest,
    guard: Arc<Driver>,
    requests: u32,
    born: Instant,
}
/// An HTTP/3 connection, what keeps it, and how much it served.
struct H3Wire {
    connection: ours_quic::Connection,
    keep: Arc<H3Keep>,
    requests: u32,
    born: Instant,
}
/// What an HTTP/3 connection needs for as long as one of its streams lives: its endpoint, and
/// its control stream, whose end would end the connection.
struct H3Keep {
    _endpoint: ours_quic::Endpoint,
    _control: ours_quic::SendStream,
}
struct HttpClient {
    options: Arc<Options>,
    dial: Dial,
    quic: Option<QuicDial>,
    h2: Mutex<Option<H2Wire>>,
    h1: Mutex<H1Pool>,
    h3: Mutex<Option<H3Wire>>,
}
struct H1Pool {
    /// Connections kept for the next request, and since when.
    idle: Vec<(Stream, Instant)>,
    requests: u32,
    born: Instant,
}
struct Slot {
    http: Arc<HttpClient>,
    active: Arc<AtomicU32>,
    uses: u32,
}
pub struct Client {
    options: Arc<Options>,
    pool: Mutex<Vec<Slot>>,
    download: Option<DownloadLeg>,
    /// Connections to the server over QUIC, for HTTP/3.
    quic: Option<QuicDial>,
}
/// Xray's: without one set, Chrome's 45 s, or a connection that died silently keeps taking
/// sessions until TCP gives up.
fn keep_alive_period(xmux: &MuxConfig) -> std::time::Duration {
    match xmux.h_keep_alive_period {
        0 => std::time::Duration::from_secs(45),
        seconds => std::time::Duration::from_secs(u64::from(seconds)),
    }
}
/// Counts a connection against its slot while it lives.
struct Lease(Arc<AtomicU32>);
impl Drop for Lease {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::Relaxed);
    }
}
impl HttpClient {
    fn h2_wire(o: &Options, io: Stream) -> io::Result<H2Wire> {
        let activity = ours_proto::h2::keepalive::Activity::default();
        let (sender, mut conn) = ours_h2::client::handshake(activity.wrap(io), h2_config());
        let (guard, mut stopped) = Driver::channel();
        let ping = sender.clone();
        let period = keep_alive_period(&o.xmux);
        ours_runtime::balance::spawn_movable(async move {
            let probe = activity.probe(ping, period, std::time::Duration::from_secs(15), true);
            tokio::pin!(probe);
            tokio::select! {_=&mut conn=>return,_=&mut stopped=>{},_=&mut probe=>return}
            let _ = tokio::time::timeout(std::time::Duration::from_secs(5), conn).await;
        });
        Ok(H2Wire {
            sender,
            guard,
            requests: 0,
            born: Instant::now(),
        })
    }
    fn new(options: Arc<Options>, io: Stream, dial: Dial) -> io::Result<Self> {
        let (h2, idle) = if options.h2 {
            (Some(Self::h2_wire(&options, io)?), Vec::new())
        } else {
            (None, vec![(io, Instant::now())])
        };
        Ok(Self {
            options,
            dial,
            quic: None,
            h2: Mutex::new(h2),
            h1: Mutex::new(H1Pool {
                idle,
                requests: 0,
                born: Instant::now(),
            }),
            h3: Mutex::new(None),
        })
    }
    /// A client whose requests go over HTTP/3, on connections from `quic`.
    async fn over_quic(options: Arc<Options>, quic: QuicDial) -> io::Result<Self> {
        let wire = Self::h3_wire(&quic).await?;
        let dial: Dial = Arc::new(|| Box::pin(async { Err(bad("XHTTP over HTTP/3 dials QUIC")) }));
        Ok(Self {
            options,
            dial,
            quic: Some(quic),
            h2: Mutex::new(None),
            h1: Mutex::new(H1Pool {
                idle: Vec::new(),
                requests: 0,
                born: Instant::now(),
            }),
            h3: Mutex::new(Some(wire)),
        })
    }
    async fn h3_wire(quic: &QuicDial) -> io::Result<H3Wire> {
        let QuicConnection {
            connection,
            endpoint,
        } = quic().await?;
        let control = ours_quinn_ext::h3::open_control(&connection).await?;
        ours_api::task::spawn(ours_quinn_ext::h3::drain_uni(connection.clone()));
        Ok(H3Wire {
            connection,
            keep: Arc::new(H3Keep {
                _endpoint: endpoint,
                _control: control,
            }),
            requests: 0,
            born: Instant::now(),
        })
    }
    /// A request over HTTP/3 with its headers sent; with `end` the request has no body.
    async fn h3_request(&self, fields: &ours_h2::Fields, end: bool) -> io::Result<crate::h3::Body> {
        let (connection, keep) = {
            let mut p = self.h3.lock().await;
            let replace = p.as_ref().is_none_or(|w| {
                self.expired(w.requests, w.born) || w.connection.close_reason().is_some()
            });
            if replace {
                let quic = self
                    .quic
                    .as_ref()
                    .ok_or_else(|| bad("XHTTP over HTTP/3 without QUIC"))?;
                *p = Some(Self::h3_wire(quic).await?);
            }
            let w = p.as_mut().expect("a wire");
            w.requests = w.requests.saturating_add(1);
            (w.connection.clone(), Arc::clone(&w.keep))
        };
        let (send, receive) = connection.open_bi().await.map_err(io::Error::other)?;
        let mut body = crate::h3::Body::new(
            ours_quinn_ext::BiStream::new(send, receive, Vec::new()),
            &connection,
            true,
        )
        .with_keep(keep);
        body.send_headers(&crate::h3::list(fields)).await?;
        if end {
            body.finish().await?;
        }
        Ok(body)
    }
    fn expired(&self, requests: u32, born: Instant) -> bool {
        let x = &self.options.xmux;
        (x.h_max_request_times > 0 && requests >= x.h_max_request_times)
            || (x.h_max_reusable_secs > 0
                && born.elapsed().as_secs() >= x.h_max_reusable_secs as u64)
    }
    async fn h2_request(
        &self,
        fields: &ours_h2::Fields,
        end: bool,
    ) -> io::Result<(ours_h2::ResponseFuture, ours_h2::Stream, Arc<Driver>)> {
        let mut p = self.h2.lock().await;
        let replace = match p.as_mut() {
            Some(w)
                if !self.expired(w.requests, w.born)
                // Each stream owns one driver guard, in addition to the wire's
                // reference. Closed handles may overestimate active streams,
                // but this must not enqueue a request past the peer's limit.
                && Arc::strong_count(&w.guard).saturating_sub(1) < w.sender.max_send_streams() =>
            {
                // A saturated carrier may contain only long-lived streams.
                // Do not wait for them to close while holding the pool lock.
                // Stream-owned driver guards keep the old carrier alive.
                std::future::poll_fn(|cx| {
                    std::task::Poll::Ready(!matches!(
                        w.sender.poll_ready(cx),
                        std::task::Poll::Ready(Ok(()))
                    ))
                })
                .await
            }
            _ => true,
        };
        if replace {
            *p = Some(Self::h2_wire(&self.options, (self.dial)().await?)?);
        }
        let w = p.as_mut().unwrap();
        w.requests = w.requests.saturating_add(1);
        let (response, send) = w.sender.send_request(fields, end)?;
        Ok((response, send, Arc::clone(&w.guard)))
    }
    async fn take_h1(&self) -> io::Result<Stream> {
        let mut p = self.h1.lock().await;
        if self.expired(p.requests, p.born) {
            p.idle.clear();
            p.requests = 0;
            p.born = Instant::now();
        }
        p.requests = p.requests.saturating_add(1);
        while let Some((mut io, since)) = p.idle.pop() {
            if since.elapsed() < KEEP && waits(&mut io) {
                return Ok(io);
            }
        }
        drop(p);
        (self.dial)().await
    }
    /// Sends one packet of a session's upload, `chunks` as the body of its own request.
    /// Only reaching the server is timed: the body goes out as fast as the server takes it,
    /// which is as fast as its side of the connection reads.
    async fn send(
        &self,
        origin: &Origin,
        id: &str,
        seq: u64,
        chunks: Vec<Buf>,
    ) -> io::Result<Reply> {
        let timeout = self.options.setup.handshake_timeout;
        let late = |_| io::Error::new(io::ErrorKind::TimedOut, "XHTTP packet upload");
        let method = self.options.shape.method.as_str();
        // Headers or cookies carry the packet instead of the body.
        let (mut data, chunks) = if self.options.shape.body() {
            (None, chunks)
        } else {
            let mut data = Vec::with_capacity(chunks.iter().map(|chunk| chunk.len()).sum());
            for chunk in &chunks {
                data.extend_from_slice(chunk);
            }
            (Some(data), Vec::new())
        };
        if self.options.h3 {
            let fields = request_fields(&self.options, origin, method, id, Some(seq), &mut data);
            let mut body =
                tokio::time::timeout(timeout, self.h3_request(&fields, chunks.is_empty()))
                    .await
                    .map_err(late)??;
            if !chunks.is_empty() {
                for chunk in chunks {
                    body.send(bytes::Bytes::from_owner(chunk)).await?;
                }
                body.finish().await?;
            }
            return Ok(Reply::H3(body));
        }
        if self.options.h2 {
            let fields = request_fields(&self.options, origin, method, id, Some(seq), &mut data);
            let (response, mut stream, guard) =
                tokio::time::timeout(timeout, self.h2_request(&fields, chunks.is_empty()))
                    .await
                    .map_err(late)??;
            if !chunks.is_empty() {
                for chunk in chunks {
                    std::future::poll_fn(|cx| stream.poll_ready_send(cx)).await?;
                    stream.start_send(bytes::Bytes::from_owner(chunk));
                }
                std::future::poll_fn(|cx| stream.poll_finish(cx)).await?;
            }
            return Ok(Reply::H2(response, stream, guard));
        }
        let mut io = tokio::time::timeout(timeout, self.take_h1())
            .await
            .map_err(late)??;
        let length: usize = chunks.iter().map(|chunk| chunk.len()).sum();
        let body = if method == "GET" && length == 0 {
            Body::None
        } else {
            Body::Length(length)
        };
        let mut head = h1_head(
            &self.options,
            origin,
            method,
            id,
            Some(seq),
            body,
            &mut data,
        )
        .into_bytes();
        if length <= SMALL_POST {
            for chunk in &chunks {
                head.extend_from_slice(chunk);
            }
            io.write_all(&head).await?;
        } else {
            io.write_all(&head).await?;
            for chunk in &chunks {
                io.write_all(chunk).await?;
            }
        }
        drop(chunks);
        io.flush().await?;
        Ok(Reply::H1(io))
    }
    /// Takes the server's answer to a packet.
    async fn finish(&self, reply: Reply) -> io::Result<()> {
        let io = match reply {
            Reply::H2(response, mut stream, _guard) => {
                rejected(response.await?.status())?;
                while std::future::poll_fn(|cx| stream.poll_chunk(cx, usize::MAX))
                    .await?
                    .is_some()
                {}
                return Ok(());
            }
            Reply::H3(mut body) => {
                let status = body
                    .headers()
                    .await?
                    .iter()
                    .find(|(name, _)| name == ":status")
                    .map(|(_, value)| value.clone());
                rejected(status.and_then(|status| status.parse().ok()))?;
                while !std::future::poll_fn(|cx| body.poll_chunk(cx, usize::MAX))
                    .await?
                    .is_empty()
                {}
                return Ok(());
            }
            Reply::H1(io) => io,
        };
        let (h, io) = ours_proto::http1::read_head(io).await?;
        rejected(h.status())?;
        let (_, io) = http1::read_body(io, http1::framing(&h, false)?, 8192).await?;
        if !h.get("connection").eq_ignore_ascii_case("close") {
            let mut p = self.h1.lock().await;
            if !self.expired(p.requests, p.born) && p.idle.len() < 16 {
                p.idle.push((io, Instant::now()));
            }
        }
        Ok(())
    }
    /// A request whose body, and the response's, carry the connection's bytes.
    async fn wire(&self, origin: &Origin, method: &str, id: &str, send: bool) -> io::Result<Wire> {
        let o = &self.options;
        if o.h3 {
            let fields = request_fields(o, origin, method, id, None, &mut None);
            return Ok(Wire::H3(self.h3_request(&fields, !send).await?));
        }
        if o.h2 {
            let fields = request_fields(o, origin, method, id, None, &mut None);
            let (response, stream, guard) = self.h2_request(&fields, !send).await?;
            return Ok(Wire::H2(Tunnel::late(stream, response, guard)));
        }
        let mut io = self.take_h1().await?;
        let body = if send { Body::Chunked } else { Body::None };
        io.write_all(h1_head(o, origin, method, id, None, body, &mut None).as_bytes())
            .await?;
        io.flush().await?;
        Ok(Wire::H1(http1::client(io, send)))
    }
    /// Opens a session: its download from `download`, another server's client, when there is
    /// one.
    async fn open(
        self: Arc<Self>,
        r: Request,
        lease: Lease,
        download: Option<(Arc<HttpClient>, Origin, Lease)>,
    ) -> io::Result<Stream> {
        let mode = match self.options.mode {
            // Xray's client streams the upload under REALITY when the download goes elsewhere.
            Mode::Auto if download.is_some() && self.options.auto == Mode::One => Mode::Up,
            Mode::Auto => self.options.auto,
            mode => mode,
        };
        let origin = self.options.origin(&r);
        let id = if mode == Mode::One {
            String::new()
        } else {
            self.options.shape.session_id()
        };
        let upload = self.options.shape.method.as_str();
        let method = if mode == Mode::One { upload } else { "GET" };
        let (down, lease) = match download {
            Some((http, origin, down)) => (
                http.wire(&origin, "GET", &id, false).await?,
                (lease, Some(down)),
            ),
            None => (
                self.wire(&origin, method, &id, mode == Mode::One).await?,
                (lease, None),
            ),
        };
        let mut stream = match mode {
            Mode::One => Split::stream(down, lease),
            Mode::Up => {
                let up = self.wire(&origin, upload, &id, true).await?;
                Split::stream((down, up), lease)
            }
            _ => Split::stream(
                Packets {
                    down,
                    up: Uploader::new(self, origin, id),
                },
                lease,
            ),
        };
        stream.write_all(&r.early).await?;
        Ok(stream)
    }
}
/// The server's answer to an uploaded packet: anything but 200 fails the connection.
fn rejected(status: Option<u16>) -> io::Result<()> {
    match status {
        Some(200) => Ok(()),
        Some(status) => Err(ours_api::stream::ServerStatus::error(
            io::ErrorKind::InvalidData,
            format!("XHTTP packet rejected with status {status}"),
        )),
        None => Err(bad("XHTTP packet rejected")),
    }
}

/// Whether a connection kept for the next request still waits for it: the server closes
/// one it kept too long, and a request written to that is lost with its connection.
fn waits(io: &mut Stream) -> bool {
    let mut byte = [0u8; 1];
    let mut read = tokio::io::ReadBuf::new(&mut byte);
    let mut cx = Context::from_waker(Waker::noop());
    tokio::io::AsyncRead::poll_read(std::pin::Pin::new(io), &mut cx, &mut read).is_pending()
}
/// How long a connection is kept for the next request: well under what servers keep one,
/// so that a request does not meet the server's close on its way.
const KEEP: std::time::Duration = std::time::Duration::from_secs(10);
/// How long a request sent may stay unanswered. The server answers once its side of the
/// connection took the packet, so this is how long that side may take nothing at all.
const ANSWER_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(300);
/// A packet sent whose answer is yet to come.
enum Reply {
    H2(ours_h2::ResponseFuture, ours_h2::Stream, Arc<Driver>),
    H1(Stream),
    H3(crate::h3::Body),
}
/// The largest HTTP/1.1 packet written together with its head.
const SMALL_POST: usize = 16 * 1024;
/// The least a packet-up connection may have on its way, and where it starts.
const MIN_WINDOW: usize = 64 * 1024;
/// How many bytes may be queued, and as many again sent and not answered, given how the
/// answer to a request came. A server answers once it has the whole request, so an answer
/// later than the quickest one by more than the pause between requests means the link, or
/// the far side's reader, takes that long to carry what is on its way: more would only
/// hold memory, here and there. An answer on time while sending waited for room (`full`)
/// means the pause is the bound, or the round trip, and only more on the way sends more.
fn next_window(
    window: usize,
    max: usize,
    full: bool,
    late: std::time::Duration,
    interval: std::time::Duration,
) -> usize {
    if late > interval * 2 {
        (window / 2).max(max.min(MIN_WINDOW))
    } else if full && late <= interval {
        window.saturating_mul(2).min(max)
    } else {
        window
    }
}
/// What a packet-up connection wrote and has not sent yet.
struct Queue {
    chunks: Vec<Buf>,
    len: usize,
    /// See [`next_window`].
    window: usize,
    /// A write waited for room since the last request was taken.
    full: bool,
    seq: u64,
    last: Option<tokio::time::Instant>,
    /// A task is sending, or about to.
    running: bool,
    /// Requests sent and not answered yet, and their bytes.
    unanswered: usize,
    unanswered_bytes: usize,
    /// The quickest answer so far: the round trip.
    quickest: Option<std::time::Duration>,
    closed: bool,
    /// Sending failed: the connection is over in both directions.
    failed: bool,
    error: Option<io::Error>,
    waker: Option<Waker>,
    /// The download's reader, to be told of a failure.
    reader: Option<Waker>,
}
impl Queue {
    fn check(&mut self) -> io::Result<()> {
        match self.error.take() {
            Some(error) => Err(error),
            None if self.closed => Err(io::ErrorKind::BrokenPipe.into()),
            None => Ok(()),
        }
    }
    fn wake(&mut self) {
        if let Some(waker) = self.waker.take() {
            waker.wake();
        }
    }
}
struct Posts {
    http: Arc<HttpClient>,
    origin: Origin,
    id: String,
    queue: std::sync::Mutex<Queue>,
    /// Signals an answer to the task that waits to send.
    answered: tokio::sync::Notify,
    /// Signals a write that found the queue full to the task that pauses before sending.
    filled: tokio::sync::Notify,
    /// Signals the end of the connection to those that wait for answers.
    gone: tokio::sync::Notify,
}
impl Posts {
    /// The most one request carries.
    fn post(&self) -> usize {
        self.http.options.post
    }
    /// The server holds this many requests that arrive ahead of their turn.
    fn ahead(&self) -> usize {
        self.http.options.buffered.clamp(1, 16)
    }
    fn backlog(&self) -> bool {
        let q = self
            .queue
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        q.full || q.len >= self.post()
    }
    fn fail(&self, q: &mut Queue, error: io::Error) {
        if !q.closed {
            q.error = Some(error);
            q.closed = true;
            q.failed = true;
        }
        if let Some(reader) = q.reader.take() {
            reader.wake();
        }
        q.chunks.clear();
        q.len = 0;
        q.wake();
        self.gone.notify_waiters();
    }
    /// Sends what is queued, one request after another, until nothing is; what is written
    /// meanwhile goes out together in the next request. As in Xray's client, a request waits
    /// for the one before it to be sent, not answered: answers take a round trip each.
    async fn run(self: Arc<Self>) {
        let o = &self.http.options;
        loop {
            let last = self
                .queue
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .last;
            if let Some(last) = last {
                if o.interval_set {
                    tokio::time::sleep_until(last + o.interval).await;
                } else {
                    // Xray's default pause batches small writes; a queue that fills up meanwhile
                    // gains nothing from the rest of it, and with it a connection tops out at
                    // 1 MB per 30 ms.
                    let _ = tokio::time::timeout_at(last + o.interval, async {
                        while !self.backlog() {
                            self.filled.notified().await;
                        }
                    })
                    .await;
                }
            }
            let mut waited = false;
            loop {
                let answered = self.answered.notified();
                let clear = {
                    let q = self
                        .queue
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    q.closed
                        || q.unanswered == 0
                        || (q.unanswered < self.ahead() && q.unanswered_bytes < q.window)
                };
                if clear {
                    break;
                }
                waited = true;
                answered.await;
            }
            let (seq, chunks, bytes, full) = {
                let mut q = self
                    .queue
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                if q.chunks.is_empty() {
                    q.running = false;
                    q.wake();
                    return;
                }
                let bytes = std::mem::take(&mut q.len);
                q.unanswered += 1;
                q.unanswered_bytes += bytes;
                // The interval runs between the starts of requests, as in Xray.
                q.last = Some(tokio::time::Instant::now());
                q.wake();
                // A queue as large as a request may be is short of room only by the window.
                let short = std::mem::take(&mut q.full) && q.window < self.post();
                let full = waited || short;
                (q.seq, std::mem::take(&mut q.chunks), bytes, full)
            };
            let started = std::time::Instant::now();
            let sent = {
                let gone = self.gone.notified();
                tokio::pin!(gone);
                gone.as_mut().enable();
                if self
                    .queue
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .closed
                {
                    Err(io::ErrorKind::BrokenPipe.into())
                } else {
                    tokio::select! {
                        sent = self.http.send(&self.origin, &self.id, seq, chunks) => sent,
                        _ = gone => Err(io::ErrorKind::BrokenPipe.into()),
                    }
                }
            };
            let mut q = self
                .queue
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            q.seq += 1;
            match sent {
                Ok(reply) => {
                    drop(q);
                    ours_api::task::spawn(Arc::clone(&self).answer(reply, bytes, full, started));
                }
                Err(error) => {
                    q.unanswered -= 1;
                    q.unanswered_bytes -= bytes;
                    q.running = false;
                    self.fail(&mut q, error);
                    return;
                }
            }
        }
    }
    /// Waits for the answer to a request of `bytes`, sent at `started`. The server answers
    /// once its side took the packet, however slowly that side reads.
    async fn answer(
        self: Arc<Self>,
        reply: Reply,
        bytes: usize,
        full: bool,
        started: std::time::Instant,
    ) {
        let result = {
            let gone = self.gone.notified();
            tokio::pin!(gone);
            gone.as_mut().enable();
            if self
                .queue
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .closed
            {
                None
            } else {
                let answer = tokio::time::timeout(ANSWER_TIMEOUT, self.http.finish(reply));
                tokio::select! {
                    result = answer => {
                        Some(result.unwrap_or_else(|_| Err(io::Error::new(io::ErrorKind::TimedOut, "XHTTP packet unanswered"))))
                    }
                    _ = gone => None,
                }
            }
        };
        let mut q = self
            .queue
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        q.unanswered -= 1;
        q.unanswered_bytes -= bytes;
        match result {
            Some(Ok(())) => {
                let took = started.elapsed();
                let quickest = q.quickest.map_or(took, |quickest| quickest.min(took));
                q.quickest = Some(quickest);
                let max = self.post().saturating_mul(self.ahead());
                q.window = next_window(
                    q.window,
                    max,
                    full,
                    took - quickest,
                    self.http.options.interval,
                );
                q.wake();
            }
            Some(Err(error)) => self.fail(&mut q, error),
            None => q.wake(),
        }
        drop(q);
        self.answered.notify_one();
    }
}
/// The upload of a packet-up connection: writes queue up to one request's worth of bytes,
/// in the buffers they came in where the relay hands those over. No task or buffer is kept
/// while nothing is written.
struct Uploader(Arc<Posts>);
impl Uploader {
    fn new(http: Arc<HttpClient>, origin: Origin, id: String) -> Self {
        let window = http.options.post.min(MIN_WINDOW);
        Uploader(Arc::new(Posts {
            http,
            origin,
            id,
            answered: tokio::sync::Notify::new(),
            filled: tokio::sync::Notify::new(),
            gone: tokio::sync::Notify::new(),
            queue: std::sync::Mutex::new(Queue {
                chunks: Vec::new(),
                len: 0,
                window,
                full: false,
                seq: 0,
                last: None,
                running: false,
                unanswered: 0,
                unanswered_bytes: 0,
                quickest: None,
                closed: false,
                failed: false,
                error: None,
                waker: None,
                reader: None,
            }),
        }))
    }
    fn post(&self) -> usize {
        self.0.post()
    }
    fn start(&self, q: &mut Queue) {
        if !q.running {
            q.running = true;
            ours_api::task::spawn(Arc::clone(&self.0).run());
        }
    }
}
impl Uploader {
    /// A failed upload, for the download's reader: nothing written later would say so to a
    /// connection that only reads.
    fn failure(&self, cx: &mut Context<'_>) -> Option<io::Error> {
        let mut q = self
            .0
            .queue
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if q.failed {
            return Some(q.error.take().unwrap_or_else(|| {
                io::Error::new(io::ErrorKind::BrokenPipe, "XHTTP upload failed")
            }));
        }
        if !q.reader.as_ref().is_some_and(|w| w.will_wake(cx.waker())) {
            q.reader = Some(cx.waker().clone());
        }
        None
    }
}
/// A packet-up connection: the download request and the upload's requests.
struct Packets {
    down: Wire,
    up: Uploader,
}
impl Ends for Packets {
    type R = Packets;
    type W = Uploader;
    fn reader(&mut self) -> &mut Packets {
        self
    }
    fn writer(&mut self) -> &mut Uploader {
        &mut self.up
    }
    fn writer_ref(&self) -> &Uploader {
        &self.up
    }
}
impl ReadEnd for Packets {
    fn poll_read(
        &mut self,
        cx: &mut Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        match self.up.failure(cx) {
            Some(error) => Poll::Ready(Err(error)),
            None => self.down.poll_read(cx, buf),
        }
    }
    fn poll_read_owned(&mut self, cx: &mut Context<'_>) -> Option<Poll<io::Result<bytes::Bytes>>> {
        match self.up.failure(cx) {
            Some(error) => Some(Poll::Ready(Err(error))),
            None => self.down.poll_read_owned(cx),
        }
    }
}
impl Drop for Uploader {
    fn drop(&mut self) {
        let mut q = self
            .0
            .queue
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        q.closed = true;
        q.chunks.clear();
        q.len = 0;
        drop(q);
        self.0.gone.notify_waiters();
    }
}
impl WriteEnd for Uploader {
    fn poll_write(&mut self, cx: &mut Context<'_>, data: &[u8]) -> Poll<io::Result<usize>> {
        let mut q = self
            .0
            .queue
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        q.check()?;
        if data.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let limit = q.window.min(self.post());
        if q.len >= limit {
            q.full = true;
            q.waker = Some(cx.waker().clone());
            self.0.filled.notify_one();
            return Poll::Pending;
        }
        let n = data.len().min(limit - q.len);
        let mut rest = &data[..n];
        if let Some(last) = q.chunks.last_mut() {
            let fit = rest.len().min(last.tailroom());
            last.extend_from_slice(&rest[..fit])
                .expect("room for the fitted bytes");
            rest = &rest[fit..];
        }
        while !rest.is_empty() {
            let pool = if rest.len() > 16 * 1024 {
                large_stream_pool()
            } else {
                stream_pool()
            };
            let mut chunk = pool.get();
            let fit = rest.len().min(chunk.tailroom());
            chunk
                .extend_from_slice(&rest[..fit])
                .expect("room for the fitted bytes");
            rest = &rest[fit..];
            q.chunks.push(chunk);
        }
        q.len += n;
        self.start(&mut q);
        Poll::Ready(Ok(n))
    }
    fn poll_flush(&mut self, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(
            self.0
                .queue
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .check(),
        )
    }
    /// Done once everything written was sent and answered; packet-up has no end of upload on the wire.
    fn poll_shutdown(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let mut q = self
            .0
            .queue
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(error) = q.error.take() {
            return Poll::Ready(Err(error));
        }
        if q.running || q.unanswered > 0 {
            q.waker = Some(cx.waker().clone());
            return Poll::Pending;
        }
        q.closed = true;
        Poll::Ready(Ok(()))
    }
    fn copy_buffer_size(&self) -> Option<usize> {
        Some(self.post().min(64 * 1024))
    }
    fn write_headroom(&self) -> Option<usize> {
        // A relay buffer is at most 64 KiB; a smaller request limit needs writes it can split.
        (self.post() >= MIN_WINDOW).then_some(0)
    }
    fn poll_write_owned(
        &mut self,
        cx: &mut Context<'_>,
        buf: &mut Option<Buf>,
    ) -> Poll<io::Result<()>> {
        let mut q = self
            .0
            .queue
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        q.check()?;
        let len = buf.as_ref().map_or(0, Buf::len);
        let limit = q.window.min(self.post());
        if len > limit {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "write exceeds the XHTTP request limit",
            )));
        }
        if q.len + len > limit {
            q.full = true;
            q.waker = Some(cx.waker().clone());
            self.0.filled.notify_one();
            return Poll::Pending;
        }
        let chunk = buf.take().expect("a buffer to write");
        if len > 0 {
            q.chunks.push(chunk);
            q.len += len;
            self.start(&mut q);
        }
        Poll::Ready(Ok(()))
    }
}
/// Where a client's downloads come from when they come from another server.
struct DownloadLeg {
    options: Arc<Options>,
    server: ours_api::Destination,
    dial: Option<Dial>,
    quic: Option<QuicDial>,
    pool: Mutex<Vec<Slot>>,
}
impl DownloadLeg {
    fn new(node: &ours_json::Node, upload: &Options, s: &Setup) -> Result<Self, String> {
        let decoded = ours_api::config::Decoded::of::<crate::Download>(node)
            .map_err(|error| format!("download: {error}"))?;
        let download: Arc<crate::Download> = decoded
            .value
            .downcast()
            .map_err(|_| "download: not a download".to_string())?;
        if upload.mode == Mode::One {
            return Err("XHTTP download cannot be used with mode stream-one".into());
        }
        let tls = download.tls.as_ref().filter(|tls| tls.enabled);
        let setup = Setup {
            tls: tls.is_some(),
            reality: tls
                .is_some_and(|tls| tls.reality.as_ref().is_some_and(|reality| reality.enabled)),
            server_name: tls.map_or_else(String::new, |tls| tls.server_name.clone()),
            handshake_timeout: s.handshake_timeout,
            alpn: tls.map_or_else(Vec::new, |tls| tls.alpn.0.clone()),
            connector: None,
            browser: None,
            clock: s.clock.clone(),
        };
        let options = Options::new(&download.xhttp, &setup)?;
        let server = match download.server.parse::<std::net::IpAddr>() {
            Ok(ip) => ours_api::Destination::Socket((ip, download.server_port).into()),
            Err(_) => ours_api::Destination::Domain(
                Arc::from(download.server.as_str()),
                download.server_port,
            ),
        };
        let connector = s
            .connector
            .as_ref()
            .ok_or("XHTTP download needs an outbound that dials for it")?;
        let leg = ours_transport_api::Leg {
            server: server.clone(),
            tls: download.tls.clone(),
        };
        let (dial, quic) = match options.h3 {
            true => (None, Some(connector.0.quic(Some(&leg), options.alpn())?)),
            false => (Some(connector.0.stream(Some(&leg), options.alpn())?), None),
        };
        Ok(Self {
            options,
            server,
            dial,
            quic,
            pool: Mutex::new(Vec::new()),
        })
    }
    /// A client of the download server, as its `xmux` shares them, and the origin it asks.
    async fn client(&self) -> io::Result<(Arc<HttpClient>, Origin, Lease)> {
        let origin = self.options.origin(&Request::new(self.server.clone()));
        let mut pool = self.pool.lock().await;
        if let Some(slot) = choose(&mut pool, &self.options.xmux) {
            return Ok((Arc::clone(&slot.http), origin, slot.lease()));
        }
        let http = match (&self.dial, &self.quic) {
            (Some(dial), _) => {
                HttpClient::new(Arc::clone(&self.options), dial().await?, Arc::clone(dial))?
            }
            (None, Some(quic)) => {
                HttpClient::over_quic(Arc::clone(&self.options), Arc::clone(quic)).await?
            }
            (None, None) => unreachable!("a download leg dials streams or QUIC"),
        };
        let http = Arc::new(http);
        let mut slot = Slot {
            http,
            active: Arc::new(AtomicU32::new(0)),
            uses: 0,
        };
        let lease = slot.lease();
        let http = Arc::clone(&slot.http);
        keep(&mut pool, slot);
        Ok((http, origin, lease))
    }
}
impl Slot {
    fn lease(&mut self) -> Lease {
        self.uses = self.uses.saturating_add(1);
        self.active.fetch_add(1, Ordering::Relaxed);
        Lease(Arc::clone(&self.active))
    }
}
/// The slot a new session takes as `xmux` says, if not a new connection's.
fn choose<'a>(pool: &'a mut Vec<Slot>, x: &MuxConfig) -> Option<&'a mut Slot> {
    pool.retain(|p| x.c_max_reuse_times == 0 || p.uses < x.c_max_reuse_times);
    if x.max_connections > 0 && pool.len() < x.max_connections as usize {
        return None;
    }
    pool.iter_mut()
        .filter(|p| x.max_concurrency == 0 || p.active.load(Ordering::Relaxed) < x.max_concurrency)
        .min_by_key(|p| p.active.load(Ordering::Relaxed))
}
/// Keeps a new connection's slot for later sessions, within bounds.
fn keep(pool: &mut Vec<Slot>, slot: Slot) {
    if pool.len() >= 1024 {
        pool.retain(|p| p.active.load(Ordering::Relaxed) > 0);
    }
    if pool.len() < 1024 {
        pool.push(slot);
    }
}
impl Client {
    pub fn new(o: &crate::Config, s: &Setup) -> Result<Self, String> {
        let options = Options::new(o, s)?;
        let download = match &o.download.0 {
            Some(node) if !matches!(node.value, ours_json::Value::Null) => {
                Some(DownloadLeg::new(node, &options, s)?)
            }
            _ => None,
        };
        let quic = match options.h3 {
            true => Some(
                s.connector
                    .as_ref()
                    .ok_or("XHTTP over HTTP/3 needs an outbound that dials QUIC")?
                    .0
                    .quic(None, &["h3"])?,
            ),
            false => None,
        };
        Ok(Self {
            options,
            pool: Mutex::new(Vec::new()),
            download,
            quic,
        })
    }
    async fn logical(&self, p: &mut Slot, r: Request) -> io::Result<Connection> {
        let lease = p.lease();
        let download = match &self.download {
            Some(leg) => Some(leg.client().await?),
            None => None,
        };
        Ok(Connection::new(
            Arc::clone(&p.http).open(r, lease, download).await?,
        ))
    }
}
impl ClientTransport for Client {
    fn kind(&self) -> &'static str {
        "xhttp"
    }
    fn multiplex(&self) -> bool {
        true
    }
    fn alpn(&self) -> &'static [&'static str] {
        self.options.alpn()
    }
    fn dials(&self) -> bool {
        self.options.h3
    }
    fn connect_own<'a>(&'a self, r: Request) -> BoxFuture<'a, io::Result<Connection>> {
        Box::pin(async move {
            tokio::time::timeout(self.options.setup.handshake_timeout, async move {
                let quic = self
                    .quic
                    .clone()
                    .ok_or_else(|| bad("XHTTP dials only over HTTP/3"))?;
                let http = Arc::new(HttpClient::over_quic(Arc::clone(&self.options), quic).await?);
                let mut p = Slot {
                    http,
                    active: Arc::new(AtomicU32::new(0)),
                    uses: 0,
                };
                let c = self.logical(&mut p, r).await?;
                keep(&mut *self.pool.lock().await, p);
                Ok(c)
            })
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "XHTTP handshake"))?
        })
    }
    fn connect<'a>(&'a self, io: Stream, r: Request) -> BoxFuture<'a, io::Result<Connection>> {
        self.connect_dial(
            io,
            r,
            Arc::new(|| {
                Box::pin(async {
                    Err(bad(
                        "XHTTP requires the outbound dialer for split connections",
                    ))
                })
            }),
        )
    }
    fn reuse<'a>(&'a self, r: Request) -> BoxFuture<'a, io::Result<Option<Connection>>> {
        Box::pin(async move {
            tokio::time::timeout(self.options.setup.handshake_timeout, async {
                let mut pool = self.pool.lock().await;
                let Some(p) = choose(&mut pool, &self.options.xmux) else {
                    return Ok(None);
                };
                match self.logical(p, r).await {
                    Ok(c) => Ok(Some(c)),
                    Err(_) => {
                        p.uses = u32::MAX;
                        Ok(None)
                    }
                }
            })
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "XHTTP session reuse"))?
        })
    }
    fn connect_dial<'a>(
        &'a self,
        io: Stream,
        r: Request,
        dial: Dial,
    ) -> BoxFuture<'a, io::Result<Connection>> {
        Box::pin(async move {
            tokio::time::timeout(self.options.setup.handshake_timeout, async move {
                let http = Arc::new(HttpClient::new(Arc::clone(&self.options), io, dial)?);
                let mut p = Slot {
                    http,
                    active: Arc::new(AtomicU32::new(0)),
                    uses: 0,
                };
                let c = self.logical(&mut p, r).await?;
                keep(&mut *self.pool.lock().await, p);
                Ok(c)
            })
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "XHTTP handshake"))?
        })
    }
}
/// How an HTTP/1.1 request frames its body.
enum Body {
    None,
    Length(usize),
    Chunked,
}
fn h1_head(
    o: &Options,
    origin: &Origin,
    method: &str,
    id: &str,
    seq: Option<u64>,
    body: Body,
    data: &mut Option<Vec<u8>>,
) -> String {
    use std::fmt::Write;
    let head = o.shape.request(&o.base(origin), method, id, seq, data);
    let mut out = String::with_capacity(
        256 + head
            .headers
            .iter()
            .map(|(n, v)| n.len() + v.len() + 4)
            .sum::<usize>(),
    );
    out.push_str(method);
    out.push(' ');
    out.push_str(&head.target);
    out.push_str(" HTTP/1.1\r\nHost: ");
    out.push_str(&origin.host);
    out.push_str("\r\n");
    let placed: Vec<&str> = head.headers.iter().map(|(name, _)| name.as_str()).collect();
    ours_proto::http1::append_headers(&mut out, &o.headers, &placed);
    for (name, value) in &head.headers {
        out.push_str(name);
        out.push_str(": ");
        out.push_str(value);
        out.push_str("\r\n");
    }
    match body {
        Body::None => {}
        Body::Length(n) => {
            let _ = write!(out, "Content-Length: {n}\r\n");
        }
        Body::Chunked => out.push_str("Connection: close\r\nTransfer-Encoding: chunked\r\n"),
    }
    out.push_str("\r\n");
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    #[test]
    fn http2_is_pinged_unless_a_period_is_set() {
        let mut xmux = MuxConfig::default();
        assert_eq!(keep_alive_period(&xmux), Duration::from_secs(45));
        xmux.h_keep_alive_period = 10;
        assert_eq!(keep_alive_period(&xmux), Duration::from_secs(10));
    }

    #[test]
    fn the_window_grows_while_answers_come_on_time_and_shrinks_when_they_are_late() {
        let (max, interval) = (16_000_000, Duration::from_millis(30));
        let step =
            |window, full, ms| next_window(window, max, full, Duration::from_millis(ms), interval);
        assert_eq!(
            step(MIN_WINDOW, true, 5),
            2 * MIN_WINDOW,
            "full and on time"
        );
        assert_eq!(
            step(MIN_WINDOW, false, 5),
            MIN_WINDOW,
            "on time with nothing waiting"
        );
        assert_eq!(
            step(MIN_WINDOW, true, 45),
            MIN_WINDOW,
            "later than the pause"
        );
        assert_eq!(
            step(12_000_000, true, 5),
            max,
            "bounded by what the server holds"
        );
        assert_eq!(step(800_000, true, 100), 400_000, "late: bound by the link");
        assert_eq!(
            step(MIN_WINDOW, true, 100),
            MIN_WINDOW,
            "never below the least window"
        );
        assert_eq!(
            next_window(4096, 4096, true, Duration::from_millis(100), interval),
            4096,
            "a small request limit"
        );
    }
}
