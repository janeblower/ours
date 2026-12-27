//! smux, the framing `xtaci/smux` carries, version 1 as sing-box configures it.
//!
//! Every frame is an 8-byte header — version, command, payload length, stream id — followed by
//! the payload of a data frame. Version 1 has no window updates: the receiving side stops reading
//! the connection while more than `max_receive_buffer` bytes wait unread, and starts again as the
//! streams consume them.

use ours_api::lock;
use std::collections::{HashMap, VecDeque};
use std::io;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicI32, AtomicU32, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context as TaskContext, Poll, Waker};
use std::time::Duration;

use bytes::{Buf as _, Bytes};
use ours_api::stream::{ReadForm, ReadPieces, Splice, WriteForm, WriteOwned};
use ours_bufpool::Buf;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, ReadBuf};
use tokio::sync::{Notify, mpsc};
use tokio::task::JoinHandle;
use tokio::time::Instant;

use ours_wire::smux::{self, FIN, HEADER, NOP, PSH, SYN};

use crate::AsyncStream;
use crate::outbox::{Frame, Outbox};

/// The most one write of a stream queues.
const MAX_WRITE: usize = 64 * 1024;

/// How a session frames its streams.
#[derive(Clone, Debug)]
pub struct Config {
    pub max_frame_size: usize,
    pub max_receive_buffer: usize,
    /// Send a `NOP` this often while the connection is idle; off unless set.
    pub keepalive: Option<Duration>,
    /// A session with nothing received for this long after the last keepalive closes.
    pub keepalive_timeout: Duration,
}

impl Default for Config {
    fn default() -> Config {
        Config {
            max_frame_size: 32768,
            max_receive_buffer: 4 * 1024 * 1024,
            // sing-box disables smux keepalive; version 1 has nothing the peer must answer.
            keepalive: None,
            keepalive_timeout: Duration::from_secs(30),
        }
    }
}

/// One smux session over one connection.
pub struct Session {
    inner: Arc<Shared>,
    reader: Mutex<Option<JoinHandle<()>>>,
    accepted: tokio::sync::Mutex<mpsc::Receiver<Stream>>,
    /// The id handed out by the last `open`, before it is sent; smux steps it by two.
    next_stream_id: AtomicU32,
}

struct Shared {
    config: Config,
    /// Bytes received but not yet consumed by the streams; the read loop stops at zero.
    bucket: AtomicI32,
    bucket_notify: Notify,
    streams: Mutex<HashMap<u32, Arc<StreamState>>>,
    outbox: Outbox,
    closed: AtomicBool,
    /// Why the connection ended, for the streams that were waiting on it.
    failure: Mutex<Option<(io::ErrorKind, String)>>,
    num_streams: AtomicUsize,
    last_received: Mutex<Instant>,
    /// Set once the stream ids of this side are spent; smux asks for a new connection then.
    go_away: AtomicBool,
}

struct StreamState {
    id: u32,
    data: Mutex<StreamData>,
    remote_fin: AtomicBool,
    local_closed: AtomicBool,
}

struct StreamData {
    queue: VecDeque<Bytes>,
    waker: Option<Waker>,
}

impl StreamState {
    fn new(id: u32) -> StreamState {
        StreamState {
            id,
            data: Mutex::new(StreamData {
                queue: VecDeque::new(),
                waker: None,
            }),
            remote_fin: AtomicBool::new(false),
            local_closed: AtomicBool::new(false),
        }
    }

    fn wake(&self) {
        let waker = lock(&self.data).waker.take();
        if let Some(waker) = waker {
            waker.wake();
        }
    }

    fn push(&self, payload: Bytes) {
        let waker = {
            let mut data = lock(&self.data);
            data.queue.push_back(payload);
            data.waker.take()
        };
        if let Some(waker) = waker {
            waker.wake();
        }
    }

    fn fin(&self) {
        self.remote_fin.store(true, Ordering::SeqCst);
        self.wake();
    }
}

impl Session {
    /// Starts a session as the client that opened `conn`.
    pub fn client(conn: impl AsyncStream + 'static, config: Config) -> io::Result<Arc<Session>> {
        Session::start(conn, config, true)
    }

    /// Starts a session as the server that accepted `conn`.
    pub fn server(conn: impl AsyncStream + 'static, config: Config) -> io::Result<Arc<Session>> {
        Session::start(conn, config, false)
    }

    fn start(
        conn: impl AsyncStream + 'static,
        config: Config,
        client: bool,
    ) -> io::Result<Arc<Session>> {
        if config.max_frame_size == 0 || config.max_frame_size > u16::MAX as usize {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "smux: frame size out of range",
            ));
        }
        if config.max_receive_buffer == 0 || config.max_receive_buffer > i32::MAX as usize {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "smux: receive buffer out of range",
            ));
        }
        let bucket = config.max_receive_buffer as i32;
        let (read_half, write_half) = tokio::io::split(conn);
        let (accepted_tx, accepted) = mpsc::channel(1024);
        let inner = Arc::new(Shared {
            config,
            bucket: AtomicI32::new(bucket),
            bucket_notify: Notify::new(),
            streams: Mutex::new(HashMap::new()),
            outbox: Outbox::default(),
            closed: AtomicBool::new(false),
            failure: Mutex::new(None),
            num_streams: AtomicUsize::new(0),
            last_received: Mutex::new(Instant::now()),
            go_away: AtomicBool::new(false),
        });
        let close = |inner: &Arc<Shared>| {
            let inner = Arc::clone(inner);
            move || inner.close_with(io::ErrorKind::Other, "smux: a session task panicked")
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
            next_stream_id: AtomicU32::new(if client { 1 } else { 0 }),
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
        if self.inner.go_away.load(Ordering::SeqCst) {
            return Err(io::Error::new(
                io::ErrorKind::ConnectionAborted,
                "smux: stream ids exhausted",
            ));
        }
        // A compare-and-swap retry, as smux allocates under its own lock: a plain load/store
        // hands the same id to two concurrent openers.
        let id = loop {
            let id = self.next_stream_id.load(Ordering::SeqCst);
            if id >= u32::MAX - 3 {
                // Spent ids mean dial a new connection: smux sets goAway and returns ErrGoAway,
                // and the pool must stop picking this session.
                self.inner.go_away.store(true, Ordering::SeqCst);
                return Err(io::Error::new(
                    io::ErrorKind::ConnectionAborted,
                    "smux: streams exhausted",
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
        let state = Arc::new(StreamState::new(id));
        lock(&self.inner.streams).insert(id, Arc::clone(&state));
        self.inner.num_streams.fetch_add(1, Ordering::SeqCst);
        // Made before the wait: whichever way the open is given up, its drop returns the slot.
        let stream = Stream::new(Arc::clone(&self.inner), state);
        let sent = match self.inner.outbox.push(control(SYN, id)) {
            Some(number) => self.inner.outbox.written(number).await,
            None => false,
        };
        if !sent {
            return Err(self.inner.closed_error());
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
        !self.is_closed() && !self.inner.go_away.load(Ordering::SeqCst)
    }

    /// Closes the session and every stream on it. Frames already queued still go out: the
    /// writer task ends after them, and with the connection once the peer closes it.
    pub fn close(&self) {
        self.inner
            .close_with(io::ErrorKind::BrokenPipe, "smux: session closed");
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
            None => io::Error::new(io::ErrorKind::BrokenPipe, "smux: session closed"),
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
        tracing::debug!("{message}");
        let streams: Vec<Arc<StreamState>> = lock(&self.streams).values().cloned().collect();
        for stream in streams {
            stream.wake();
        }
        self.outbox.close();
        self.bucket_notify.notify_waiters();
    }

    /// Sends a frame whose result nobody waits for.
    fn send_control(&self, cmd: u8, sid: u32) {
        let _ = self.outbox.push(control(cmd, sid));
    }

    fn return_tokens(&self, count: usize) {
        if count == 0 {
            return;
        }
        self.bucket.fetch_add(count as i32, Ordering::SeqCst);
        self.bucket_notify.notify_waiters();
    }
}

async fn keepalive(shared: Arc<Shared>, interval: Duration) {
    loop {
        tokio::time::sleep(interval).await;
        if shared.closed.load(Ordering::SeqCst) {
            return;
        }
        shared.send_control(NOP, 0);
        let idle = lock(&shared.last_received).elapsed();
        if idle > shared.config.keepalive_timeout {
            shared.close_with(io::ErrorKind::TimedOut, "smux: keepalive timeout");
            return;
        }
    }
}

fn control(cmd: u8, sid: u32) -> Frame {
    Frame::new(&smux::encode(cmd, sid, 0), Bytes::new())
}

/// `data` as data frames of at most `max` bytes.
fn frames(sid: u32, data: Bytes, max: usize) -> impl Iterator<Item = Frame> {
    (0..data.len()).step_by(max).map(move |at| {
        let part = data.slice(at..data.len().min(at + max));
        Frame::new(&smux::encode(PSH, sid, part.len()), part)
    })
}

async fn write_loop<W: AsyncWrite + Unpin>(
    mut writer: W,
    shared: Arc<Shared>,
    reader: tokio::task::AbortHandle,
) {
    if let Err(error) = shared.outbox.run(&mut writer).await {
        shared.close_with(error.kind(), &format!("smux: write: {error}"));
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
        loop {
            let ready = shared.bucket_notify.notified();
            tokio::pin!(ready);
            ready.as_mut().enable();
            if shared.closed.load(Ordering::SeqCst) {
                return;
            }
            if shared.bucket.load(Ordering::SeqCst) > 0 {
                break;
            }
            ready.await;
        }
        let mut header = [0u8; HEADER];
        let read = match reader.read(&mut header).await {
            // Only an end between two frames ends the streams too; any other cuts them off.
            Ok(0) => {
                lock(&shared.streams)
                    .values()
                    .for_each(|stream| stream.fin());
                Err(io::ErrorKind::UnexpectedEof.into())
            }
            Ok(read) => reader.read_exact(&mut header[read..]).await,
            Err(error) => Err(error),
        };
        if let Err(error) = read {
            shared.close_with(error.kind(), &format!("smux: read: {error}"));
            return;
        }
        *lock(&shared.last_received) = Instant::now();
        let Ok(smux::Header {
            command,
            length,
            stream: sid,
        }) = smux::decode(&header)
        else {
            shared.close_with(io::ErrorKind::InvalidData, "smux: unsupported version");
            return;
        };
        let length = usize::from(length);
        match command {
            NOP => {}
            SYN => {
                let state = Arc::new(StreamState::new(sid));
                {
                    let mut streams = lock(&shared.streams);
                    // A repeated SYN for a live id is ignored, as smux does; the stream is the
                    // one that already exists.
                    if streams.contains_key(&sid) {
                        continue;
                    }
                    streams.insert(sid, Arc::clone(&state));
                }
                shared.num_streams.fetch_add(1, Ordering::SeqCst);
                if accepted
                    .send(Stream::new(Arc::clone(&shared), state))
                    .await
                    .is_err()
                {
                    return;
                }
            }
            FIN => {
                if let Some(stream) = lock(&shared.streams).get(&sid) {
                    stream.fin();
                }
            }
            PSH => {
                if length == 0 {
                    continue;
                }
                let payload = match crate::read_payload(&mut reader, length).await {
                    Ok(payload) => payload,
                    Err(error) => {
                        shared.close_with(error.kind(), &format!("smux: read: {error}"));
                        return;
                    }
                };
                // Data for a stream already gone is dropped, not buffered.
                if let Some(stream) = lock(&shared.streams).get(&sid) {
                    shared.bucket.fetch_sub(length as i32, Ordering::SeqCst);
                    stream.push(Bytes::from(payload));
                }
            }
            command => {
                shared.close_with(
                    io::ErrorKind::InvalidData,
                    &format!("smux: unknown command {command}"),
                );
                return;
            }
        }
    }
}

/// One stream of a session. Closing it sends `FIN`; a `FIN` from the peer ends reads once what
/// arrived has been consumed.
pub struct Stream {
    shared: Arc<Shared>,
    state: Arc<StreamState>,
    /// The number of the last frame this stream queued, 0 before any.
    queued: u64,
    /// Shut down for writing; reading goes on until the peer's FIN.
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

    fn check_writable(&self) -> io::Result<()> {
        if self.closed || self.shared.closed.load(Ordering::SeqCst) {
            return Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "smux: stream closed",
            ));
        }
        Ok(())
    }

    /// Queues what `data` gives as this stream's next data frames, once the session takes more.
    fn poll_queue(
        &mut self,
        cx: &mut TaskContext<'_>,
        data: impl FnOnce() -> Bytes,
    ) -> Poll<io::Result<()>> {
        let (sid, max) = (self.state.id, self.shared.config.max_frame_size);
        match std::task::ready!(
            self.shared
                .outbox
                .poll_push(cx, || frames(sid, data(), max))
        ) {
            Some(number) => {
                self.queued = number;
                Poll::Ready(Ok(()))
            }
            None => Poll::Ready(Err(self.shared.closed_error())),
        }
    }

    fn send_fin(&self) {
        if !self.state.local_closed.swap(true, Ordering::SeqCst) {
            self.shared.send_control(FIN, self.state.id);
        }
    }
}

impl Drop for Stream {
    fn drop(&mut self) {
        lock(&self.shared.streams).remove(&self.state.id);
        self.shared.num_streams.fetch_sub(1, Ordering::SeqCst);
        let queued: usize = {
            let mut data = lock(&self.state.data);
            let queued = data.queue.iter().map(Bytes::len).sum();
            data.queue.clear();
            queued
        };
        self.shared.return_tokens(queued);
        self.send_fin();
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

impl ReadPieces for Stream {
    fn poll_read_piece(&mut self, cx: &mut TaskContext<'_>) -> Option<Poll<io::Result<Bytes>>> {
        let mut data = lock(&self.state.data);
        if let Some(piece) = data.queue.pop_front() {
            drop(data);
            self.shared.return_tokens(piece.len());
            return Some(Poll::Ready(Ok(piece)));
        }
        if self.state.remote_fin.load(Ordering::SeqCst) {
            return Some(Poll::Ready(Ok(Bytes::new())));
        }
        if self.shared.closed.load(Ordering::SeqCst) {
            return Some(Poll::Ready(Err(self.shared.closed_error())));
        }
        data.waker = Some(cx.waker().clone());
        Some(Poll::Pending)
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
        self.check_writable()?;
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
        let this = self.get_mut();
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        let waker = cx.waker().clone();
        let mut data = lock(&this.state.data);
        let mut taken = 0;
        while buf.remaining() > 0 {
            let Some(front) = data.queue.front_mut() else {
                break;
            };
            let size = buf.remaining().min(front.len());
            buf.put_slice(&front[..size]);
            front.advance(size);
            if front.is_empty() {
                data.queue.pop_front();
            }
            taken += size;
        }
        if taken > 0 {
            drop(data);
            this.shared.return_tokens(taken);
            return Poll::Ready(Ok(()));
        }
        if this.state.remote_fin.load(Ordering::SeqCst) {
            return Poll::Ready(Ok(()));
        }
        if this.shared.closed.load(Ordering::SeqCst) {
            return Poll::Ready(Err(this.shared.closed_error()));
        }
        data.waker = Some(waker);
        Poll::Pending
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
        self.check_writable()?;
        let size = buf.len().min(MAX_WRITE);
        std::task::ready!(self.poll_queue(cx, || Bytes::copy_from_slice(&buf[..size])))?;
        Poll::Ready(Ok(size))
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        self.poll_pending(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        let result = std::task::ready!(self.poll_pending(cx));
        // smux v1 has no half-close: a FIN tells a peer of the reference to stop both ways.
        // Between two ours ends the other way goes on: the stream stays registered for
        // what comes until the peer's FIN, and data still goes out after that FIN.
        self.send_fin();
        self.closed = true;
        Poll::Ready(result)
    }
}

/// The frame bytes as they go on the wire, for the wire-level tests.
#[cfg(test)]
fn encode_frame(cmd: u8, sid: u32, payload: &[u8]) -> Vec<u8> {
    let mut out = smux::encode(cmd, sid, payload.len()).to_vec();
    out.extend_from_slice(payload);
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::AsyncWriteExt;

    #[test]
    fn frame_bytes_match_xtaci_smux() {
        // SYN of stream 1, empty payload: version, cmd, little-endian length, little-endian id.
        assert_eq!(encode_frame(SYN, 1, b""), [1, 0, 0, 0, 1, 0, 0, 0]);
        assert_eq!(
            encode_frame(PSH, 2, b"hi"),
            [1, 2, 2, 0, 2, 0, 0, 0, b'h', b'i']
        );
        assert_eq!(
            encode_frame(FIN, 0x0102_0304, b""),
            [1, 1, 0, 0, 4, 3, 2, 1]
        );
    }

    #[test]
    fn header_round_trips() {
        let bytes = smux::encode(CMD_PUSH_LIKE, 0xdead_beef, 300);
        assert_eq!(bytes[0], smux::VERSION);
        assert_eq!(bytes[1], 2);
        assert_eq!(u16::from_le_bytes([bytes[2], bytes[3]]), 300);
        assert_eq!(
            u32::from_le_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]),
            0xdead_beef
        );
    }

    const CMD_PUSH_LIKE: u8 = PSH;

    /// A shutdown sends FIN at once, and what the peer sends until its own FIN is still read.
    #[tokio::test]
    async fn reads_after_local_shutdown_go_on_until_the_peer_fin() {
        let (conn, peer) = tokio::io::duplex(1 << 16);
        let session = Session::client(conn, Config::default()).unwrap();
        let mut stream = session.open().await.unwrap();
        stream.shutdown().await.unwrap();
        let (mut peer_read, mut peer_write) = tokio::io::split(peer);
        let mut sent = [0u8; 16];
        peer_read.read_exact(&mut sent).await.unwrap();
        assert_eq!(
            sent[..],
            [encode_frame(SYN, 1, b""), encode_frame(FIN, 1, b"")].concat()[..]
        );
        peer_write
            .write_all(&[encode_frame(PSH, 1, b"late"), encode_frame(FIN, 1, b"")].concat())
            .await
            .unwrap();
        let mut read = Vec::new();
        tokio::time::timeout(Duration::from_secs(1), stream.read_to_end(&mut read))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(read, b"late");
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

    /// What streams leave unread stops the connection at the session's buffer, and reading it
    /// lets the rest come.
    #[tokio::test(start_paused = true)]
    async fn unread_data_stops_the_connection_at_the_buffer() {
        const FRAME: usize = 1000;
        const BUFFER: usize = 16 * FRAME;
        let config = Config {
            max_receive_buffer: BUFFER,
            ..Config::default()
        };
        let (mut peer, conn) = tokio::io::duplex(64);
        let session = Session::server(conn, config).unwrap();
        peer.write_all(&encode_frame(SYN, 1, b"")).await.unwrap();
        let mut stream = session.accept().await.unwrap();
        let writing = ours_api::task::spawn(async move {
            for index in 0..100u8 {
                let frame = encode_frame(PSH, 1, &[index; FRAME]);
                peer.write_all(&frame).await.unwrap();
            }
            peer
        });
        tokio::time::sleep(Duration::from_secs(1)).await;
        let held: usize = lock(&stream.state.data).queue.iter().map(Bytes::len).sum();
        assert_eq!(held, BUFFER);
        let mut data = vec![0; 100 * FRAME];
        stream.read_exact(&mut data).await.unwrap();
        assert!(
            data.iter()
                .enumerate()
                .all(|(at, &byte)| byte == (at / FRAME) as u8)
        );
        writing.await.unwrap();
    }

    #[test]
    fn config_rejects_out_of_range() {
        let config = Config {
            max_frame_size: 1 << 17,
            ..Config::default()
        };
        assert!(Session::start(tokio::io::duplex(64).1, config, true).is_err());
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

    #[tokio::test]
    async fn used_up_stream_ids_go_away() {
        let (_peer, conn) = tokio::io::duplex(64);
        let session = Session::client(conn, Config::default()).unwrap();
        session.next_stream_id.store(u32::MAX - 3, Ordering::SeqCst);
        assert!(session.open().await.is_err());
        assert!(
            !session.can_take_new_request(),
            "a session out of ids stayed in the pool"
        );
        session.close();
    }
}
