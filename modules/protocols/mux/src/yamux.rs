//! yamux, the framing `hashicorp/yamux` carries as sing-box configures it.
//!
//! Every frame is a 12-byte header — version, type, flags, stream id, length — followed by the
//! payload of a data frame, all integers big endian. Each direction of a stream starts with a
//! window of 256 KiB; the reader returns what it consumed with `WINDOW_UPDATE` frames, and the
//! writer waits for them. A stream opens with `WINDOW_UPDATE | SYN` and the peer confirms it with
//! `WINDOW_UPDATE | ACK`.

use ours_api::lock;
use std::collections::{HashMap, VecDeque};
use std::io;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context as TaskContext, Poll, Waker};
use std::time::Duration;

use bytes::{Buf as _, Bytes};
use ours_api::stream::{ReadForm, ReadPieces, Splice, WriteForm, WriteOwned};
use ours_bufpool::Buf;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, ReadBuf};
use tokio::sync::{mpsc, oneshot};
use tokio::task::JoinHandle;
use tokio::time::Instant;

use ours_wire::yamux::{
    self, FLAG_ACK, FLAG_FIN, FLAG_RST, FLAG_SYN, GO_AWAY_NORMAL, GO_AWAY_PROTOCOL, HEADER,
    TYPE_DATA, TYPE_GO_AWAY, TYPE_PING, TYPE_WINDOW_UPDATE,
};

use crate::AsyncStream;
use crate::outbox::{Frame, Outbox};

/// The window each direction of a stream starts with, as both sides assume it.
pub const INITIAL_WINDOW: u32 = 256 * 1024;

/// The window a stream that keeps reading grows to, as yamux's `MaxStreamWindowSize`: 256 KiB
/// holds a single stream to a few Gbit/s once the round trip passes 0.2 ms.
pub const MAX_WINDOW: u32 = 4 * 1024 * 1024;

/// The window beyond [`INITIAL_WINDOW`] that the streams of one session, and of all sessions,
/// may hold together. A granted window cannot be taken back and the peer may fill all of it, so
/// this, not the stream count, bounds what the peer makes this side buffer past 256 KiB a stream.
const SESSION_EXTRA: usize = 16 << 20;
const PROCESS_EXTRA: usize = 256 << 20;

static PROCESS_POOL: AtomicUsize = AtomicUsize::new(PROCESS_EXTRA);

/// The most one write of a stream queues; at most half a window, so a write waiting for the
/// whole of its size in the window gets it once the peer returns what it read.
const MAX_WRITE: usize = 64 * 1024;

/// How a session behaves.
#[derive(Clone, Debug)]
pub struct Config {
    /// Send a ping this often; off unless set.
    pub keepalive: Option<Duration>,
    /// How long a stream may wait for the peer's `ACK` before the session closes.
    pub stream_open_timeout: Duration,
    /// How long a dropped stream that this side closed waits for the peer's `FIN` before it is
    /// reset and taken off the session.
    pub stream_close_timeout: Duration,
}

impl Default for Config {
    fn default() -> Config {
        // sing-box keeps yamux's defaults (keepalive on, 30s) and shortens both timeouts to 5s.
        Config {
            keepalive: Some(Duration::from_secs(30)),
            stream_open_timeout: Duration::from_secs(5),
            stream_close_timeout: Duration::from_secs(5),
        }
    }
}

/// One yamux session over one connection.
pub struct Session {
    inner: Arc<Shared>,
    reader: Mutex<Option<JoinHandle<()>>>,
    accepted: tokio::sync::Mutex<mpsc::Receiver<Stream>>,
    next_stream_id: AtomicU32,
}

struct Shared {
    config: Config,
    /// What is left of [`SESSION_EXTRA`].
    extra: Arc<AtomicUsize>,
    client: bool,
    streams: Mutex<HashMap<u32, Arc<StreamState>>>,
    outbox: Outbox,
    closed: AtomicBool,
    failure: Mutex<Option<(io::ErrorKind, String)>>,
    num_streams: AtomicUsize,
    last_received: Mutex<Instant>,
    remote_go_away: AtomicBool,
    local_go_away: AtomicBool,
    next_ping: AtomicU32,
    /// Pings waiting for their reply; the reply carries the ping id in the length field.
    pings: Mutex<HashMap<u32, oneshot::Sender<()>>>,
}

struct StreamState {
    id: u32,
    read: Mutex<ReadState>,
    /// The session's [`Shared::extra`], which `ReadState::extra` returns to once nothing can
    /// fill the window any more.
    pool: Arc<AtomicUsize>,
    /// Bytes the peer may still take; starts at [`INITIAL_WINDOW`].
    send_window: AtomicU32,
    established: AtomicBool,
    local_fin: AtomicBool,
    remote_fin: AtomicBool,
    reset: AtomicBool,
    /// Set by whoever takes the stream off the session first, so the count moves only once.
    removed: AtomicBool,
    write_waker: Mutex<Option<Waker>>,
}

struct ReadState {
    queue: VecDeque<Bytes>,
    /// The bytes in `queue`.
    queued: usize,
    /// The window the peer believes this side has left.
    recv_window: u32,
    /// The window granted beyond [`INITIAL_WINDOW`], taken from the session and the process.
    extra: u32,
    waker: Option<Waker>,
}

impl StreamState {
    fn new(id: u32, pool: Arc<AtomicUsize>) -> StreamState {
        StreamState {
            id,
            read: Mutex::new(ReadState {
                queue: VecDeque::new(),
                queued: 0,
                recv_window: INITIAL_WINDOW,
                extra: 0,
                waker: None,
            }),
            pool,
            send_window: AtomicU32::new(INITIAL_WINDOW),
            established: AtomicBool::new(false),
            local_fin: AtomicBool::new(false),
            remote_fin: AtomicBool::new(false),
            reset: AtomicBool::new(false),
            removed: AtomicBool::new(false),
            write_waker: Mutex::new(None),
        }
    }

    fn wake_read(&self) {
        let waker = lock(&self.read).waker.take();
        if let Some(waker) = waker {
            waker.wake();
        }
    }

    fn wake_write(&self) {
        let waker = lock(&self.write_waker).take();
        if let Some(waker) = waker {
            waker.wake();
        }
    }

    fn wake_all(&self) {
        self.wake_read();
        self.wake_write();
    }

    /// Takes the stream off the session, whichever side of the close notices first.
    fn remove(&self, shared: &Shared) -> bool {
        if self.removed.swap(true, Ordering::SeqCst) {
            return false;
        }
        lock(&shared.streams).remove(&self.id);
        shared.num_streams.fetch_sub(1, Ordering::SeqCst);
        true
    }

    /// Resets the stream on both sides, unless it already left the session.
    fn reset(&self, shared: &Shared) {
        self.local_fin.store(true, Ordering::SeqCst);
        self.reset.store(true, Ordering::SeqCst);
        if self.remove(shared) {
            shared.send_control(TYPE_WINDOW_UPDATE, FLAG_RST, self.id, 0);
        }
    }

    /// Appends data the peer sent; the read window shrinks by it.
    fn push(&self, payload: Bytes) -> io::Result<()> {
        let mut read = lock(&self.read);
        if payload.len() as u32 > read.recv_window {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "yamux: receive window exceeded",
            ));
        }
        read.recv_window -= payload.len() as u32;
        read.queued += payload.len();
        read.queue.push_back(payload);
        let waker = read.waker.take();
        drop(read);
        if let Some(waker) = waker {
            waker.wake();
        }
        Ok(())
    }
}

impl Drop for StreamState {
    fn drop(&mut self) {
        let extra = self
            .read
            .get_mut()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .extra as usize;
        self.pool.fetch_add(extra, Ordering::SeqCst);
        PROCESS_POOL.fetch_add(extra, Ordering::SeqCst);
    }
}

/// Takes up to `want` from `pool`; returns what it took.
fn take(pool: &AtomicUsize, want: usize) -> usize {
    pool.try_update(Ordering::SeqCst, Ordering::SeqCst, |left| {
        Some(left - left.min(want))
    })
    .map_or(0, |left| left.min(want))
}

/// Takes up to `want` of extra window from both the session and the process.
fn reserve(session: &AtomicUsize, process: &AtomicUsize, want: usize) -> usize {
    let got = take(session, want);
    let granted = take(process, got);
    session.fetch_add(got - granted, Ordering::SeqCst);
    granted
}

impl Session {
    /// Starts a session as the client that opened `conn`; its streams get odd ids.
    pub fn client(conn: impl AsyncStream + 'static, config: Config) -> io::Result<Arc<Session>> {
        Session::start(conn, config, true)
    }

    /// Starts a session as the server that accepted `conn`; its streams get even ids.
    pub fn server(conn: impl AsyncStream + 'static, config: Config) -> io::Result<Arc<Session>> {
        Session::start(conn, config, false)
    }

    fn start(
        conn: impl AsyncStream + 'static,
        config: Config,
        client: bool,
    ) -> io::Result<Arc<Session>> {
        let (read_half, write_half) = tokio::io::split(conn);
        let (accepted_tx, accepted) = mpsc::channel(256);
        let inner = Arc::new(Shared {
            config,
            client,
            extra: Arc::new(AtomicUsize::new(SESSION_EXTRA)),
            streams: Mutex::new(HashMap::new()),
            outbox: Outbox::default(),
            closed: AtomicBool::new(false),
            failure: Mutex::new(None),
            num_streams: AtomicUsize::new(0),
            last_received: Mutex::new(Instant::now()),
            remote_go_away: AtomicBool::new(false),
            local_go_away: AtomicBool::new(false),
            next_ping: AtomicU32::new(0),
            pings: Mutex::new(HashMap::new()),
        });
        let close = |inner: &Arc<Shared>| {
            let inner = Arc::clone(inner);
            move || inner.close_with(io::ErrorKind::Other, "yamux: a session task panicked")
        };
        let reader_task = crate::spawn_session(
            client,
            read_loop(Arc::clone(&inner), read_half, accepted_tx),
            close(&inner),
        );
        crate::spawn_session(
            client,
            write_loop(write_half, Arc::clone(&inner), reader_task.abort_handle()),
            close(&inner),
        );
        let session = Arc::new(Session {
            inner: Arc::clone(&inner),
            reader: Mutex::new(Some(reader_task)),
            accepted: tokio::sync::Mutex::new(accepted),
            next_stream_id: AtomicU32::new(if client { 1 } else { 2 }),
        });
        if let Some(interval) = inner.config.keepalive {
            crate::spawn_session(
                client,
                keepalive(Arc::clone(&inner), interval),
                close(&inner),
            );
        }
        Ok(session)
    }

    /// Opens a new stream and sends its `SYN`.
    pub async fn open(&self) -> io::Result<Stream> {
        if self.inner.closed.load(Ordering::SeqCst) {
            return Err(self.inner.closed_error());
        }
        if self.inner.remote_go_away.load(Ordering::SeqCst) {
            return Err(io::Error::new(
                io::ErrorKind::ConnectionAborted,
                "yamux: remote end is not accepting connections",
            ));
        }
        // A compare-and-swap retry, as yamux allocates: a plain load/store hands the same id to
        // two concurrent openers.
        let id = loop {
            let id = self.next_stream_id.load(Ordering::SeqCst);
            if id >= u32::MAX - 1 {
                return Err(io::Error::new(
                    io::ErrorKind::ConnectionAborted,
                    "yamux: streams exhausted",
                ));
            }
            if self
                .next_stream_id
                .compare_exchange_weak(id, id + 2, Ordering::SeqCst, Ordering::SeqCst)
                .is_ok()
            {
                break id;
            }
        };
        let state = Arc::new(StreamState::new(id, Arc::clone(&self.inner.extra)));
        lock(&self.inner.streams).insert(id, Arc::clone(&state));
        self.inner.num_streams.fetch_add(1, Ordering::SeqCst);
        // Made before the wait: whichever way the open is given up, its drop returns the slot.
        let stream = Stream::new(Arc::clone(&self.inner), Arc::clone(&state));
        let syn = control(TYPE_WINDOW_UPDATE, FLAG_SYN, id, 0);
        let sent = match self.inner.outbox.push(syn) {
            Some(number) => self.inner.outbox.written(number).await,
            None => false,
        };
        if !sent {
            return Err(self.inner.closed_error());
        }
        if self.inner.config.stream_open_timeout > Duration::ZERO {
            let timeout = self.inner.config.stream_open_timeout;
            let inner = Arc::clone(&self.inner);
            let watched = state;
            ours_api::task::spawn(async move {
                tokio::time::sleep(timeout).await;
                if !watched.established.load(Ordering::SeqCst)
                    && !watched.remote_fin.load(Ordering::SeqCst)
                    && !watched.reset.load(Ordering::SeqCst)
                {
                    inner.close_with(io::ErrorKind::TimedOut, "yamux: stream open timeout");
                }
            });
        }
        Ok(stream)
    }

    /// Waits for the next stream the peer opens. The receiver stays in the session, so an accept
    /// future dropped mid-wait loses no stream and the next call waits again.
    pub async fn accept(&self) -> io::Result<Stream> {
        let mut accepted = self.accepted.lock().await;
        match accepted.recv().await {
            Some(stream) => Ok(stream),
            None => Err(self.inner.closed_error()),
        }
    }

    pub fn is_closed(&self) -> bool {
        self.inner.closed.load(Ordering::SeqCst)
    }

    pub fn num_streams(&self) -> usize {
        self.inner.num_streams.load(Ordering::SeqCst)
    }

    /// Whether another stream may be opened on this session.
    pub fn can_take_new_request(&self) -> bool {
        !self.is_closed() && !self.inner.remote_go_away.load(Ordering::SeqCst)
    }

    /// Measures the round trip of a ping, as yamux's keepalive does.
    pub async fn ping(&self) -> io::Result<Duration> {
        let id = self.inner.next_ping.fetch_add(1, Ordering::SeqCst);
        let (reply, reply_rx) = oneshot::channel();
        lock(&self.inner.pings).insert(id, reply);
        let start = Instant::now();
        if self
            .inner
            .outbox
            .push(control(TYPE_PING, FLAG_SYN, 0, id))
            .is_none()
        {
            return Err(self.inner.closed_error());
        }
        // Dropped before the answer, the entry would stay for the session's life.
        let _unlisted = Unlist(&self.inner, id);
        match reply_rx.await {
            Ok(()) => Ok(start.elapsed()),
            Err(_) => Err(self.inner.closed_error()),
        }
    }

    /// Closes the session and every stream on it. Frames already queued still go out: the
    /// writer task ends after them, and with the connection once the peer closes it.
    pub fn close(&self) {
        self.inner
            .close_with(io::ErrorKind::BrokenPipe, "yamux: session closed");
        let handle = lock(&self.reader).take();
        if let Some(handle) = handle {
            handle.abort();
        }
    }
}

impl Drop for Session {
    fn drop(&mut self) {
        self.close();
    }
}

impl Shared {
    fn closed_error(&self) -> io::Error {
        match lock(&self.failure).as_ref() {
            Some((kind, message)) => io::Error::new(*kind, message.clone()),
            None => io::Error::new(io::ErrorKind::BrokenPipe, "yamux: session closed"),
        }
    }

    fn close_with(&self, kind: io::ErrorKind, message: &str) {
        {
            let mut failure = lock(&self.failure);
            if failure.is_none() {
                *failure = Some((kind, message.to_string()));
            }
        }
        if self.closed.swap(true, Ordering::SeqCst) {
            return;
        }
        let streams: Vec<Arc<StreamState>> = lock(&self.streams).values().cloned().collect();
        for stream in streams {
            stream.wake_all();
        }
        lock(&self.pings).clear();
        self.outbox.close();
    }

    fn send_control(&self, msg_type: u8, flags: u16, sid: u32, length: u32) {
        let _ = self.outbox.push(control(msg_type, flags, sid, length));
    }

    /// Queues an answer to the peer's frame; false when the peer reads too few of them and the
    /// session is closed instead.
    fn reply(&self, msg_type: u8, flags: u16, sid: u32, length: u32) -> bool {
        if self
            .outbox
            .push_reply(control(msg_type, flags, sid, length))
        {
            return true;
        }
        self.close_with(io::ErrorKind::InvalidData, "yamux: peer reads no replies");
        false
    }
}

/// A frame without payload; `length` is a window, a ping id or a go-away code.
fn control(msg_type: u8, flags: u16, sid: u32, length: u32) -> Frame {
    Frame::new(&yamux::encode(msg_type, flags, sid, length), Bytes::new())
}

async fn keepalive(shared: Arc<Shared>, interval: Duration) {
    loop {
        tokio::time::sleep(interval).await;
        if shared.closed.load(Ordering::SeqCst) {
            return;
        }
        let id = shared.next_ping.fetch_add(1, Ordering::SeqCst);
        let (reply, reply_rx) = oneshot::channel();
        lock(&shared.pings).insert(id, reply);
        shared.send_control(TYPE_PING, FLAG_SYN, 0, id);
        match tokio::time::timeout(interval.min(Duration::from_secs(10)), reply_rx).await {
            Ok(Ok(())) => {}
            _ => {
                shared.close_with(io::ErrorKind::TimedOut, "yamux: keepalive timeout");
                return;
            }
        }
    }
}

async fn write_loop<W: AsyncWrite + Unpin>(
    mut writer: W,
    shared: Arc<Shared>,
    reader: tokio::task::AbortHandle,
) {
    if let Err(error) = shared.outbox.run(&mut writer).await {
        shared.close_with(error.kind(), &format!("yamux: write: {error}"));
        reader.abort();
        shared.outbox.fail();
    }
}

async fn read_loop<R: AsyncRead + Unpin>(
    shared: Arc<Shared>,
    mut reader: R,
    accepted: mpsc::Sender<Stream>,
) {
    loop {
        let mut header = [0u8; HEADER];
        if let Err(error) = reader.read_exact(&mut header).await {
            shared.close_with(error.kind(), &format!("yamux: read: {error}"));
            return;
        }
        *lock(&shared.last_received) = Instant::now();
        let Ok(yamux::Header {
            kind: msg_type,
            flags,
            stream: sid,
            length,
        }) = yamux::decode(&header)
        else {
            shared.close_with(
                io::ErrorKind::InvalidData,
                "yamux: invalid protocol version",
            );
            return;
        };
        match msg_type {
            TYPE_DATA | TYPE_WINDOW_UPDATE => {
                if !handle_stream_frame(
                    &shared,
                    &mut reader,
                    &accepted,
                    msg_type,
                    flags,
                    sid,
                    length,
                )
                .await
                {
                    return;
                }
            }
            TYPE_PING => {
                if flags & FLAG_SYN != 0 {
                    if !shared.reply(TYPE_PING, FLAG_ACK, 0, length) {
                        return;
                    }
                } else {
                    let reply = lock(&shared.pings).remove(&length);
                    if let Some(reply) = reply {
                        let _ = reply.send(());
                    }
                }
            }
            TYPE_GO_AWAY => match length {
                GO_AWAY_NORMAL => shared.remote_go_away.store(true, Ordering::SeqCst),
                GO_AWAY_PROTOCOL => {
                    shared.close_with(io::ErrorKind::InvalidData, "yamux: protocol error");
                    return;
                }
                _ => {
                    shared.close_with(io::ErrorKind::InvalidData, "yamux: remote internal error");
                    return;
                }
            },
            msg_type => {
                shared.close_with(
                    io::ErrorKind::InvalidData,
                    &format!("yamux: unknown frame type {msg_type}"),
                );
                return;
            }
        }
    }
}

/// Takes a ping off the list of those waiting for an answer.
struct Unlist<'a>(&'a Shared, u32);

impl Drop for Unlist<'_> {
    fn drop(&mut self) {
        lock(&self.0.pings).remove(&self.1);
    }
}

/// Handles a data or window-update frame; returns whether the session goes on.
async fn handle_stream_frame<R: AsyncRead + Unpin>(
    shared: &Arc<Shared>,
    reader: &mut R,
    accepted: &mpsc::Sender<Stream>,
    msg_type: u8,
    flags: u16,
    sid: u32,
    length: u32,
) -> bool {
    if flags & FLAG_SYN != 0
        && (shared.client == (sid % 2 == 1) || shared.local_go_away.load(Ordering::SeqCst))
    {
        // A stream of the wrong side, or one the peer offered after this side said goodbye.
        return reject_stream(shared, reader, msg_type, sid, length).await;
    }
    let mut state = None;
    if flags & FLAG_SYN != 0 {
        // The backlog slot is taken before the stream exists: a SYN the backlog cannot hold
        // leaves nothing in the session, and no Stream is built that its drop would close.
        if shared.num_streams.load(Ordering::SeqCst) >= crate::MAX_STREAMS {
            return reject_stream(shared, reader, msg_type, sid, length).await;
        }
        let Ok(permit) = accepted.try_reserve() else {
            return reject_stream(shared, reader, msg_type, sid, length).await;
        };
        let stream = Arc::new(StreamState::new(sid, Arc::clone(&shared.extra)));
        {
            let mut streams = lock(&shared.streams);
            if streams.contains_key(&sid) {
                drop(streams);
                shared.close_with(io::ErrorKind::InvalidData, "yamux: duplicate stream");
                return false;
            }
            streams.insert(sid, Arc::clone(&stream));
        }
        shared.num_streams.fetch_add(1, Ordering::SeqCst);
        permit.send(Stream::new(Arc::clone(shared), Arc::clone(&stream)));
        // The peer's stream opens once this side answers; yamux answers from its accept call.
        if !shared.reply(TYPE_WINDOW_UPDATE, FLAG_ACK, sid, 0) {
            return false;
        }
        state = Some(stream);
    }
    let stream = match state {
        Some(stream) => stream,
        None => {
            let stream = lock(&shared.streams).get(&sid).cloned();
            match stream {
                Some(stream) => stream,
                // Data for a stream the peer already reset or closed is discarded; its payload
                // must still leave the connection, or the next header is parsed out of its middle.
                None => return drain_frame(shared, reader, msg_type, length).await,
            }
        }
    };

    if flags & FLAG_ACK != 0 {
        stream.established.store(true, Ordering::SeqCst);
    }
    if flags & FLAG_RST != 0 {
        stream.reset.store(true, Ordering::SeqCst);
        stream.wake_all();
        stream.remove(shared);
        return drain_frame(shared, reader, msg_type, length).await;
    }

    if msg_type == TYPE_WINDOW_UPDATE {
        stream.send_window.fetch_add(length, Ordering::SeqCst);
        stream.wake_write();
    } else if length != 0 {
        // The receive window bounds a frame before anything is allocated for it: a header alone must
        // not turn into a multi-gigabyte Vec.
        let window = lock(&stream.read).recv_window;
        if length > window {
            shared.close_with(io::ErrorKind::InvalidData, "yamux: receive window exceeded");
            return false;
        }
        let payload = match crate::read_payload(reader, length as usize).await {
            Ok(payload) => payload,
            Err(error) => {
                shared.close_with(error.kind(), &format!("yamux: read: {error}"));
                return false;
            }
        };
        if let Err(error) = stream.push(Bytes::from(payload)) {
            shared.close_with(error.kind(), &error.to_string());
            return false;
        }
    }
    if flags & FLAG_FIN != 0 {
        stream.remote_fin.store(true, Ordering::SeqCst);
        // Both sides closed: the stream is gone from the session, as yamux frees it.
        if stream.local_fin.load(Ordering::SeqCst) {
            stream.remove(shared);
        }
        stream.wake_read();
    }
    true
}

/// Resets a stream this side will not take, after consuming the payload the header announced.
async fn reject_stream<R: AsyncRead + Unpin>(
    shared: &Arc<Shared>,
    reader: &mut R,
    msg_type: u8,
    sid: u32,
    length: u32,
) -> bool {
    shared.reply(TYPE_WINDOW_UPDATE, FLAG_RST, sid, 0)
        && drain_frame(shared, reader, msg_type, length).await
}

/// Reads and drops the payload of a data frame; a short read ends the session.
async fn drain_frame<R: AsyncRead + Unpin>(
    shared: &Arc<Shared>,
    reader: &mut R,
    msg_type: u8,
    mut length: u32,
) -> bool {
    if msg_type != TYPE_DATA || length == 0 {
        return true;
    }
    let mut discard = [0u8; 32 * 1024];
    while length > 0 {
        let chunk = (length as usize).min(discard.len());
        if let Err(error) = reader.read_exact(&mut discard[..chunk]).await {
            shared.close_with(error.kind(), &format!("yamux: read: {error}"));
            return false;
        }
        length -= chunk as u32;
    }
    true
}

/// One stream of a session: a write becomes data frames within the peer's window, a read hands
/// back what arrived and returns the window it freed.
pub struct Stream {
    shared: Arc<Shared>,
    state: Arc<StreamState>,
    /// The number of the last frame this stream queued, 0 before any.
    queued: u64,
    closed: bool,
}

impl Stream {
    fn new(shared: Arc<Shared>, state: Arc<StreamState>) -> Stream {
        Stream {
            shared,
            state,
            queued: 0,
            closed: false,
        }
    }

    /// The stream id on the session.
    pub fn id(&self) -> u32 {
        self.state.id
    }

    /// Ready once every frame this stream queued reached the connection.
    fn poll_pending(&mut self, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        if self.queued == 0 {
            return Poll::Ready(Ok(()));
        }
        if std::task::ready!(self.shared.outbox.poll_written(cx, self.queued)) {
            Poll::Ready(Ok(()))
        } else {
            Poll::Ready(Err(self.shared.closed_error()))
        }
    }

    fn closed_error(&self) -> io::Error {
        io::Error::new(io::ErrorKind::BrokenPipe, "yamux: stream closed")
    }

    /// Ready with the send window once it has at least `want`, or anything when `want` is 0.
    fn poll_window(&mut self, cx: &mut TaskContext<'_>, want: u32) -> Poll<io::Result<u32>> {
        if self.closed_for_write() {
            return Poll::Ready(Err(self.closed_error()));
        }
        let window = self.state.send_window.load(Ordering::SeqCst);
        if window > 0 && window >= want {
            return Poll::Ready(Ok(window));
        }
        let mut waker = lock(&self.state.write_waker);
        *waker = Some(cx.waker().clone());
        // A window update or a close between the load and the parking found no waker to
        // wake, and the peer sends no other update until it gets data.
        let window = self.state.send_window.load(Ordering::SeqCst);
        drop(waker);
        if window > 0 && window >= want {
            return Poll::Ready(Ok(window));
        }
        if self.closed_for_write() {
            return Poll::Ready(Err(self.closed_error()));
        }
        Poll::Pending
    }

    /// Queues what `data` gives as this stream's next data frame, once the session takes more;
    /// the window must hold it.
    fn poll_queue(
        &mut self,
        cx: &mut TaskContext<'_>,
        data: impl FnOnce() -> Bytes,
    ) -> Poll<io::Result<()>> {
        let state = &self.state;
        let pushed = self.shared.outbox.poll_push(cx, || {
            let data = data();
            state
                .send_window
                .fetch_sub(data.len() as u32, Ordering::SeqCst);
            let head = yamux::encode(TYPE_DATA, 0, state.id, data.len() as u32);
            [Frame::new(&head, data)]
        });
        match std::task::ready!(pushed) {
            Some(number) => {
                self.queued = number;
                Poll::Ready(Ok(()))
            }
            None => Poll::Ready(Err(self.shared.closed_error())),
        }
    }

    fn closed_for_write(&self) -> bool {
        // A peer's FIN closes only its side, as yamux keeps the half until this side closes too.
        self.closed
            || self.state.local_fin.load(Ordering::SeqCst)
            || self.state.reset.load(Ordering::SeqCst)
            || self.shared.closed.load(Ordering::SeqCst)
    }

    fn close_stream(&mut self) {
        if self.state.local_fin.swap(true, Ordering::SeqCst) {
            return;
        }
        if self.state.remote_fin.load(Ordering::SeqCst) || self.state.reset.load(Ordering::SeqCst) {
            self.state.remove(&self.shared);
        }
        self.shared
            .send_control(TYPE_WINDOW_UPDATE, FLAG_FIN, self.state.id, 0);
    }
}

impl Drop for Stream {
    fn drop(&mut self) {
        let state = Arc::clone(&self.state);
        lock(&state.read).queue = VecDeque::new();
        if !state.local_fin.load(Ordering::SeqCst) && !state.remote_fin.load(Ordering::SeqCst) {
            // Abandoned with both halves open: a FIN would leave the peer writing into a window
            // nobody reopens, holding its side of the connection.
            state.reset(&self.shared);
            return;
        }
        self.close_stream();
        if state.removed.load(Ordering::SeqCst) {
            return;
        }
        // Only the peer's half is left and nothing here reads it: as yamux, give its FIN a
        // grace period, then reset.
        let timeout = self.shared.config.stream_close_timeout;
        if tokio::runtime::Handle::try_current().is_err() {
            state.reset(&self.shared);
            return;
        }
        let shared = Arc::downgrade(&self.shared);
        ours_api::task::spawn(async move {
            tokio::time::sleep(timeout).await;
            if let Some(shared) = shared.upgrade() {
                state.reset(&shared);
            }
        });
    }
}

/// The relay takes the payloads as they arrived and hands over its buffers whole, as for h2mux.
impl Splice for Stream {
    fn copy_buffer_size(&self) -> Option<usize> {
        Some(MAX_WRITE)
    }

    fn read_form(&mut self) -> ReadForm<'_> {
        ReadForm::Pieces(self)
    }

    fn write_form(&mut self) -> WriteForm<'_> {
        WriteForm::Owned(self)
    }

    fn take_read_pending(&mut self) -> Vec<u8> {
        Vec::new()
    }

    fn take_write_head(&mut self) -> Vec<u8> {
        Vec::new()
    }

    fn put_back(&mut self, _data: Vec<u8>) {}
}

impl Stream {
    /// Hands what `take` takes from the received data to the reader; ready with nothing at the
    /// end of the stream.
    fn poll_take<T>(
        &mut self,
        cx: &mut TaskContext<'_>,
        take: impl FnOnce(&mut ReadState) -> T,
        end: impl FnOnce() -> T,
    ) -> Poll<io::Result<T>> {
        // Locked first: a reset that comes later wakes the waker left here.
        let mut read = lock(&self.state.read);
        if self.state.reset.load(Ordering::SeqCst) {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::ConnectionReset,
                "yamux: stream reset",
            )));
        }
        if read.queued > 0 {
            let taken = take(&mut read);
            let update = read.window_update(&self.state.pool);
            drop(read);
            if let Some(delta) = update {
                self.shared
                    .send_control(TYPE_WINDOW_UPDATE, 0, self.state.id, delta);
            }
            return Poll::Ready(Ok(taken));
        }
        if self.state.remote_fin.load(Ordering::SeqCst) {
            return Poll::Ready(Ok(end()));
        }
        if self.shared.closed.load(Ordering::SeqCst) {
            return Poll::Ready(Err(self.shared.closed_error()));
        }
        read.waker = Some(cx.waker().clone());
        Poll::Pending
    }
}

impl ReadPieces for Stream {
    fn poll_read_piece(&mut self, cx: &mut TaskContext<'_>) -> Option<Poll<io::Result<Bytes>>> {
        Some(self.poll_take(
            cx,
            |read| {
                let piece = read.queue.pop_front().unwrap_or_default();
                read.queued -= piece.len();
                piece
            },
            Bytes::new,
        ))
    }
}

impl WriteOwned for Stream {
    fn headroom(&self) -> usize {
        0
    }

    fn poll_write_owned(
        &mut self,
        cx: &mut TaskContext<'_>,
        buf: &mut Option<Buf>,
    ) -> Poll<io::Result<()>> {
        let want = buf.as_ref().map_or(0, |buf| buf.len()) as u32;
        std::task::ready!(self.poll_window(cx, want))?;
        self.poll_queue(cx, || {
            Bytes::from_owner(buf.take().expect("a buffer to write"))
        })
    }
}

impl AsyncRead for Stream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        self.get_mut().poll_take(
            cx,
            |read| {
                while buf.remaining() > 0 {
                    let Some(front) = read.queue.front_mut() else {
                        break;
                    };
                    let size = buf.remaining().min(front.len());
                    buf.put_slice(&front[..size]);
                    front.advance(size);
                    read.queued -= size;
                    if front.is_empty() {
                        read.queue.pop_front();
                    }
                }
            },
            || (),
        )
    }
}

impl ReadState {
    /// The window to hand back for what the reader consumed, once it is worth a frame. Half the
    /// initial window, not half the grown one: an echo that stops reading while its write waits
    /// stalls once megabytes sit consumed but unreturned. A stream that got this far is moving
    /// data, so the window grows as far as the session's and the process's shares allow.
    fn window_update(&mut self, pool: &AtomicUsize) -> Option<u32> {
        let mut max = INITIAL_WINDOW + self.extra;
        let mut delta = (max - self.queued as u32) - self.recv_window;
        if delta < INITIAL_WINDOW / 2 {
            return None;
        }
        if max < MAX_WINDOW {
            self.extra += reserve(pool, &PROCESS_POOL, (MAX_WINDOW - max) as usize) as u32;
            max = INITIAL_WINDOW + self.extra;
            delta = (max - self.queued as u32) - self.recv_window;
        }
        self.recv_window += delta;
        Some(delta)
    }
}

impl AsyncWrite for Stream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let window = std::task::ready!(self.poll_window(cx, 0))?;
        let size = buf.len().min(window as usize).min(MAX_WRITE);
        std::task::ready!(self.poll_queue(cx, || Bytes::copy_from_slice(&buf[..size])))?;
        Poll::Ready(Ok(size))
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        self.poll_pending(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        let result = std::task::ready!(self.poll_pending(cx));
        self.close_stream();
        self.closed = true;
        Poll::Ready(result)
    }
}

/// The frame bytes as they go on the wire, for the wire-level tests.
#[cfg(test)]
fn encode_frame(msg_type: u8, flags: u16, sid: u32, length: u32, payload: &[u8]) -> Vec<u8> {
    let mut out = yamux::encode(msg_type, flags, sid, length).to_vec();
    out.extend_from_slice(payload);
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::AsyncWriteExt;

    #[tokio::test]
    async fn a_ping_given_up_leaves_no_entry() {
        let (conn, _peer) = tokio::io::duplex(1 << 16);
        let session = Session::client(conn, Config::default()).unwrap();
        let unanswered = tokio::time::timeout(Duration::from_millis(10), session.ping()).await;
        assert!(unanswered.is_err(), "the peer never answers");
        assert!(lock(&session.inner.pings).is_empty());
        session.close();
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn parallel_echo_flows_do_not_stall() {
        let (client_conn, server_conn) = tokio::io::duplex(1 << 16);
        let client = Session::client(client_conn, Config::default()).unwrap();
        let server = Session::server(server_conn, Config::default()).unwrap();
        ours_api::task::spawn(async move {
            while let Ok(stream) = server.accept().await {
                ours_api::task::spawn(async move {
                    let (mut reader, mut writer) = tokio::io::split(stream);
                    let _ = tokio::io::copy(&mut reader, &mut writer).await;
                });
            }
        });
        const SIZE: usize = 16 << 20;
        let mut flows = Vec::new();
        for _ in 0..8 {
            let mut stream = client.open().await.unwrap();
            flows.push(ours_api::task::spawn(async move {
                let chunk = vec![7u8; 65536];
                let mut back = vec![0u8; 262144];
                let (mut sent, mut got) = (0, 0);
                while got < SIZE {
                    if sent < SIZE {
                        stream.write_all(&chunk).await.unwrap();
                        sent += chunk.len();
                    }
                    let read = stream.read(&mut back).await.unwrap();
                    assert!(read > 0, "flow ended after {got} of {SIZE} bytes");
                    got += read;
                }
            }));
        }
        for flow in flows {
            tokio::time::timeout(Duration::from_secs(60), flow)
                .await
                .expect("a flow stalled")
                .unwrap();
        }
    }

    #[test]
    fn frame_bytes_match_hashicorp_yamux() {
        assert_eq!(
            encode_frame(TYPE_WINDOW_UPDATE, FLAG_SYN, 1, 0, b""),
            [0, 1, 0, 1, 0, 0, 0, 1, 0, 0, 0, 0]
        );
        assert_eq!(
            encode_frame(TYPE_DATA, FLAG_ACK, 2, 2, b"hi"),
            [0, 0, 0, 2, 0, 0, 0, 2, 0, 0, 0, 2, b'h', b'i']
        );
        assert_eq!(
            encode_frame(TYPE_PING, FLAG_SYN, 0, 0x0102_0304, b""),
            [0, 2, 0, 1, 0, 0, 0, 0, 1, 2, 3, 4]
        );
    }

    /// Feeds a session's reader one frame at a time, as a peer would send them.
    struct Input {
        bytes: std::io::Cursor<Vec<u8>>,
    }

    impl AsyncRead for Input {
        fn poll_read(
            mut self: Pin<&mut Self>,
            _cx: &mut TaskContext<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            let available = buf
                .remaining()
                .min((self.bytes.get_ref().len() - self.bytes.position() as usize).min(1 << 14));
            let mut chunk = vec![0u8; available];
            let read = std::io::Read::read(&mut self.bytes, &mut chunk).unwrap();
            buf.put_slice(&chunk[..read]);
            Poll::Ready(Ok(()))
        }
    }

    fn test_session(conn: tokio::io::DuplexStream, client: bool) -> (Arc<Session>, Arc<Shared>) {
        let session = Session::start(conn, Config::default(), client).unwrap();
        let shared = Arc::clone(&session.inner);
        (session, shared)
    }

    /// Reads one frame's header and routes it, as `read_loop` does.
    async fn feed<R: AsyncRead + Unpin>(
        shared: &Arc<Shared>,
        input: &mut R,
        accepted: &mpsc::Sender<Stream>,
    ) -> bool {
        let mut header = [0u8; HEADER];
        input.read_exact(&mut header).await.unwrap();
        let flags = u16::from_be_bytes([header[2], header[3]]);
        let sid = u32::from_be_bytes([header[4], header[5], header[6], header[7]]);
        let length = u32::from_be_bytes([header[8], header[9], header[10], header[11]]);
        handle_stream_frame(shared, input, accepted, header[1], flags, sid, length).await
    }

    #[tokio::test]
    async fn data_with_fin_is_read_before_eof() {
        let (mut peer, conn) = tokio::io::duplex(64);
        let session = Session::server(conn, Config::default()).unwrap();
        peer.write_all(&yamux::encode(TYPE_DATA, FLAG_SYN | FLAG_FIN, 1, 4))
            .await
            .unwrap();
        let mut stream = session.accept().await.unwrap();
        let mut read = Box::pin(async {
            let mut data = Vec::new();
            stream.read_to_end(&mut data).await.unwrap();
            data
        });
        std::future::poll_fn(|cx| {
            assert!(read.as_mut().poll(cx).is_pending());
            Poll::Ready(())
        })
        .await;

        peer.write_all(b"tail").await.unwrap();
        assert_eq!(
            tokio::time::timeout(Duration::from_secs(1), read)
                .await
                .unwrap(),
            b"tail"
        );
    }

    #[tokio::test]
    async fn a_data_frame_over_the_window_is_refused_before_allocating() {
        let (_peer, conn) = tokio::io::duplex(1 << 16);
        let (_session, shared) = test_session(conn, true);
        let (accepted, _streams) = mpsc::channel(256);
        // A live stream of the peer's parity: the frame must be stopped by the window bound, not
        // drained as one addressing a missing stream (which would close on the short read).
        let state = Arc::new(StreamState::new(2, Arc::clone(&shared.extra)));
        lock(&shared.streams).insert(2, Arc::clone(&state));
        shared.num_streams.fetch_add(1, Ordering::SeqCst);
        let mut input = Input {
            bytes: std::io::Cursor::new(encode_frame(TYPE_DATA, 0, 2, INITIAL_WINDOW + 1, b"")),
        };
        assert!(!feed(&shared, &mut input, &accepted).await);
        let failure = lock(&shared.failure).clone();
        assert!(shared.closed.load(Ordering::SeqCst));
        assert_eq!(
            failure.map(|(_, message)| message).as_deref(),
            Some("yamux: receive window exceeded")
        );
    }

    #[tokio::test]
    async fn a_syn_beyond_the_backlog_leaves_no_stream_behind() {
        let (_peer, conn) = tokio::io::duplex(1 << 16);
        let (_session, shared) = test_session(conn, false);
        let (accepted, _streams) = mpsc::channel(1);
        // Fill the backlog, so the next SYN is one yamux resets.
        let queued = Arc::new(StreamState::new(2, Arc::clone(&shared.extra)));
        lock(&shared.streams).insert(2, Arc::clone(&queued));
        shared.num_streams.fetch_add(1, Ordering::SeqCst);
        accepted
            .try_send(Stream::new(Arc::clone(&shared), queued))
            .unwrap();
        let mut bytes = encode_frame(TYPE_WINDOW_UPDATE, FLAG_SYN, 3, 0, b"");
        bytes.extend_from_slice(&encode_frame(TYPE_DATA, 0, 3, 8, b"leftover"));
        let mut input = Input {
            bytes: std::io::Cursor::new(bytes),
        };
        assert!(feed(&shared, &mut input, &accepted).await);
        // A rejected id must not be remembered: its data is drained, not queued.
        assert!(feed(&shared, &mut input, &accepted).await);
        assert!(
            !lock(&shared.streams).contains_key(&3),
            "a rejected SYN stayed in the session"
        );
        assert_eq!(shared.num_streams.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn a_rejected_syn_drains_its_payload() {
        let (_peer, conn) = tokio::io::duplex(1 << 16);
        let (_session, shared) = test_session(conn, false);
        let (accepted, mut streams) = mpsc::channel(256);
        // A server session only takes even ids; an even SYN is its own side's, so it is reset.
        let mut bytes = encode_frame(TYPE_WINDOW_UPDATE, FLAG_SYN, 2, 8, b"");
        bytes.extend_from_slice(&encode_frame(TYPE_DATA, 0, 2, 8, b"leftover"));
        let mut input = Input {
            bytes: std::io::Cursor::new(bytes),
        };
        assert!(feed(&shared, &mut input, &accepted).await);
        // The next frame still parses; a reader that skipped the payload would take "leftover"
        // for a header.
        assert!(feed(&shared, &mut input, &accepted).await);
        assert!(!shared.closed.load(Ordering::SeqCst));
        assert!(streams.try_recv().is_err());
    }

    #[tokio::test]
    async fn a_reset_stream_returns_its_count_once() {
        let (_peer, conn) = tokio::io::duplex(1 << 16);
        let (_session, shared) = test_session(conn, true);
        let (accepted, _streams) = mpsc::channel(256);
        let state = Arc::new(StreamState::new(3, Arc::clone(&shared.extra)));
        lock(&shared.streams).insert(3, Arc::clone(&state));
        shared.num_streams.fetch_add(1, Ordering::SeqCst);
        let mut stream = Stream::new(Arc::clone(&shared), state);
        let mut bytes = encode_frame(TYPE_WINDOW_UPDATE, FLAG_RST, 3, 0, b"");
        bytes.extend_from_slice(&encode_frame(TYPE_DATA, 0, 3, 0, b""));
        let mut input = Input {
            bytes: std::io::Cursor::new(bytes),
        };
        assert!(feed(&shared, &mut input, &accepted).await);
        stream.close_stream();
        drop(stream);
        assert_eq!(
            shared.num_streams.load(Ordering::SeqCst),
            0,
            "an RST counted twice wraps or underflows"
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 8)]
    async fn concurrent_opens_get_distinct_ids() {
        let (client_conn, _server_conn) = tokio::io::duplex(1 << 16);
        let session = Session::client(client_conn, Config::default()).unwrap();
        let mut tasks = Vec::new();
        for _ in 0..64 {
            let session = Arc::clone(&session);
            tasks.push(ours_api::task::spawn(async move {
                session.open().await.unwrap().id()
            }));
        }
        let mut ids = Vec::new();
        for task in tasks {
            ids.push(task.await.unwrap());
        }
        let unique: std::collections::HashSet<u32> = ids.iter().copied().collect();
        assert_eq!(unique.len(), ids.len(), "two openers shared a stream id");
        session.close();
    }

    #[tokio::test]
    async fn a_failed_syn_reply_returns_the_stream_slot() {
        let (peer, conn) = tokio::io::duplex(64);
        drop(peer);
        let session = Session::client(conn, Config::default()).unwrap();
        // The first write fails and ends the writer task; the second frame's reply is then
        // dropped instead of answered, so the `open` sees two different failures.
        let results = tokio::join!(session.open(), session.open());
        assert!(results.0.is_err());
        assert!(results.1.is_err());
        assert_eq!(
            session.num_streams(),
            0,
            "an open whose SYN never left kept its slot"
        );
        session.close();
    }

    /// A peer that sends frames the session answers and reads none of the answers: what the
    /// session holds for it stays bounded, and the session ends.
    #[tokio::test(start_paused = true)]
    async fn a_peer_that_does_not_read_its_replies_is_cut_off() {
        let cases = [
            ("PING", yamux::encode(TYPE_PING, FLAG_SYN, 0, 7)),
            (
                "SYN of the wrong parity",
                yamux::encode(TYPE_WINDOW_UPDATE, FLAG_SYN, 2, 0),
            ),
        ];
        const FRAMES: usize = 100_000;
        for (case, frame) in cases {
            let (mut peer, conn) = tokio::io::duplex(1024);
            let (session, shared) = test_session(conn, false);
            let flood = frame.repeat(FRAMES);
            // The session stops reading once it gives up on the peer.
            for chunk in flood.chunks(4096) {
                let write = peer.write_all(chunk);
                if tokio::time::timeout(Duration::from_millis(500), write)
                    .await
                    .is_err()
                {
                    break;
                }
            }
            let queued = shared.outbox.queued();
            assert!(
                queued <= crate::outbox::MAX_REPLIES,
                "{case}: {queued} frames queued for {FRAMES} sent"
            );
            assert!(session.is_closed(), "{case}: session still open");
        }
    }

    /// Waits until `check` holds, or fails with `what` after a second of paused time.
    async fn eventually(what: &str, check: impl Fn() -> bool) {
        let deadline = Instant::now() + Duration::from_secs(1);
        while !check() {
            assert!(Instant::now() < deadline, "{what}");
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }

    #[tokio::test(start_paused = true)]
    async fn an_abandoned_stream_is_reset_and_leaves_both_sessions() {
        let (client_conn, server_conn) = tokio::io::duplex(1 << 16);
        let client = Session::client(client_conn, Config::default()).unwrap();
        let server = Session::server(server_conn, Config::default()).unwrap();
        let mut stream = client.open().await.unwrap();
        stream.write_all(b"get").await.unwrap();
        let mut accepted = server.accept().await.unwrap();
        let mut request = [0u8; 3];
        accepted.read_exact(&mut request).await.unwrap();
        // Dropped mid-transfer, without a shutdown: the peer must stop, not wait for a window.
        drop(stream);
        eventually("the client kept the abandoned stream", || {
            client.num_streams() == 0
        })
        .await;
        eventually("the server kept the abandoned stream", || {
            server.num_streams() == 0
        })
        .await;
        let error = accepted.write_all(&[0u8; 1024]).await.unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::BrokenPipe, "{error}");
    }

    #[tokio::test(start_paused = true)]
    async fn a_half_closed_stream_is_reset_after_the_close_timeout() {
        let config = Config {
            stream_close_timeout: Duration::from_millis(100),
            ..Config::default()
        };
        let (client_conn, server_conn) = tokio::io::duplex(1 << 16);
        let client = Session::client(client_conn, config.clone()).unwrap();
        let server = Session::server(server_conn, config).unwrap();
        let mut stream = client.open().await.unwrap();
        stream.write_all(b"get").await.unwrap();
        stream.shutdown().await.unwrap();
        let mut accepted = server.accept().await.unwrap();
        let mut request = Vec::new();
        accepted.read_to_end(&mut request).await.unwrap();
        drop(stream);
        // The peer never closes its half; the dropped stream still leaves after the timeout.
        eventually("the client kept the half-closed stream", || {
            client.num_streams() == 0
        })
        .await;
        eventually("the server kept the half-closed stream", || {
            server.num_streams() == 0
        })
        .await;
    }

    #[tokio::test]
    async fn owned_writes_past_the_window_arrive_as_pieces() {
        let (client_conn, server_conn) = tokio::io::duplex(1 << 16);
        let client = Session::client(client_conn, Config::default()).unwrap();
        let server = Session::server(server_conn, Config::default()).unwrap();
        let mut opened = client.open().await.unwrap();
        let mut accepted = server.accept().await.unwrap();
        let sent: Vec<u8> = (0..5 * MAX_WRITE).map(|i| i as u8).collect();
        let writer = ours_api::task::spawn(async move {
            for chunk in sent.chunks(MAX_WRITE) {
                let mut buf = Some(Buf::new(MAX_WRITE, 0));
                buf.as_mut().unwrap().extend_from_slice(chunk).unwrap();
                std::future::poll_fn(|cx| opened.poll_write_owned(cx, &mut buf))
                    .await
                    .unwrap();
            }
            opened.shutdown().await.unwrap();
            sent
        });
        let mut got = Vec::new();
        loop {
            let piece = std::future::poll_fn(|cx| accepted.poll_read_piece(cx).unwrap())
                .await
                .unwrap();
            if piece.is_empty() {
                break;
            }
            got.extend_from_slice(&piece);
        }
        assert_eq!(got, writer.await.unwrap());
    }

    #[tokio::test(start_paused = true)]
    async fn a_cleanly_closed_stream_delivers_everything() {
        let (client_conn, server_conn) = tokio::io::duplex(1 << 16);
        let client = Session::client(client_conn, Config::default()).unwrap();
        let server = Session::server(server_conn, Config::default()).unwrap();
        let mut stream = client.open().await.unwrap();
        stream.write_all(b"get").await.unwrap();
        stream.shutdown().await.unwrap();
        let mut accepted = server.accept().await.unwrap();
        let mut request = Vec::new();
        accepted.read_to_end(&mut request).await.unwrap();
        accepted.write_all(b"answer").await.unwrap();
        drop(accepted);
        let mut answer = Vec::new();
        stream.read_to_end(&mut answer).await.unwrap();
        assert_eq!(answer, b"answer");
        drop(stream);
        eventually("the client kept a closed stream", || {
            client.num_streams() == 0
        })
        .await;
        eventually("the server kept a closed stream", || {
            server.num_streams() == 0
        })
        .await;
    }

    /// yamux gives a client odd stream ids and a server even ones; both then step by two.
    #[tokio::test]
    async fn initial_stream_ids_differ_by_side() {
        let (client_conn, server_conn) = tokio::io::duplex(1 << 16);
        let client = Session::client(client_conn, Config::default()).unwrap();
        let server = Session::server(server_conn, Config::default()).unwrap();
        for (session, ids) in [(&client, [1, 3]), (&server, [2, 4])] {
            let (first, second) = (session.open().await, session.open().await);
            assert_eq!([first.unwrap().id(), second.unwrap().id()], ids);
        }
    }

    #[tokio::test(start_paused = true)]
    async fn an_open_given_up_returns_the_stream_slot() {
        // The pipe takes less than a SYN and nobody reads it.
        let (_peer, conn) = tokio::io::duplex(1);
        let session = Session::client(conn, Config::default()).unwrap();
        let open = tokio::time::timeout(Duration::from_secs(1), session.open()).await;
        assert!(open.is_err(), "the SYN did not wait for the connection");
        assert_eq!(session.num_streams(), 0);
        assert!(lock(&session.inner.streams).is_empty());
    }

    /// Keepalive ends a session whose peer answers no ping, and no other.
    #[tokio::test(start_paused = true)]
    async fn keepalive_ends_a_session_nobody_answers() {
        let (client_conn, server_conn) = tokio::io::duplex(1 << 16);
        let client = Session::client(client_conn, Config::default()).unwrap();
        let _server = Session::server(server_conn, Config::default()).unwrap();
        let (silent_conn, _peer) = tokio::io::duplex(1 << 16);
        let silent = Session::client(silent_conn, Config::default()).unwrap();
        tokio::time::sleep(Duration::from_secs(29)).await;
        assert!(!silent.is_closed());
        tokio::time::sleep(Duration::from_secs(300)).await;
        assert!(silent.is_closed());
        assert!(!client.is_closed());
    }

    #[tokio::test]
    async fn streams_grow_their_windows_only_within_the_session_share() {
        const STREAMS: u32 = 8;
        let (peer, conn) = tokio::io::duplex(1 << 20);
        let session = Session::server(conn, Config::default()).unwrap();
        let (mut from_session, mut to_session) = tokio::io::split(peer);
        let data = vec![7u8; MAX_WINDOW as usize];
        let mut streams = Vec::new();
        for n in 0..STREAMS {
            let sid = 2 * n + 1;
            let frame = &data[..INITIAL_WINDOW as usize];
            to_session
                .write_all(&encode_frame(
                    TYPE_DATA,
                    FLAG_SYN,
                    sid,
                    INITIAL_WINDOW,
                    frame,
                ))
                .await
                .unwrap();
            let mut stream = session.accept().await.unwrap();
            stream.read_exact(&mut vec![0; frame.len()]).await.unwrap();
            streams.push(stream);
        }
        let mut windows = HashMap::new();
        while windows.len() < STREAMS as usize {
            let mut header = [0u8; HEADER];
            from_session.read_exact(&mut header).await.unwrap();
            let header = yamux::decode(&header).unwrap();
            if header.flags & FLAG_ACK == 0 {
                // Each stream read its whole initial window, so the update is its new window.
                windows.insert(header.stream, header.length);
            }
        }
        let extra: usize = windows
            .values()
            .map(|&w| (w - INITIAL_WINDOW) as usize)
            .sum();
        assert_eq!(extra, SESSION_EXTRA, "windows {windows:?}");
        assert_eq!(windows[&1], MAX_WINDOW);
        assert_eq!(session.inner.extra.load(Ordering::SeqCst), 0);

        // The grown window may come as a single frame.
        to_session
            .write_all(&encode_frame(TYPE_DATA, 0, 1, MAX_WINDOW, &data))
            .await
            .unwrap();
        streams[0]
            .read_exact(&mut vec![0; data.len()])
            .await
            .unwrap();
        assert!(!session.is_closed());

        drop(streams);
        assert_eq!(session.inner.extra.load(Ordering::SeqCst), SESSION_EXTRA);
    }

    #[test]
    fn extra_window_is_bounded_by_both_pools() {
        let session = AtomicUsize::new(10);
        let process = AtomicUsize::new(4);
        assert_eq!(reserve(&session, &process, 6), 4);
        assert_eq!(
            (
                session.load(Ordering::SeqCst),
                process.load(Ordering::SeqCst)
            ),
            (6, 0)
        );
        process.store(100, Ordering::SeqCst);
        assert_eq!(reserve(&session, &process, 8), 6);
        assert_eq!(reserve(&session, &process, 8), 0);
    }
}
