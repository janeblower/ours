//! A session (`sing-anytls/session`): frames of a command, a stream id and a length over one
//! connection, with the client's first packets padded as the scheme says.

use ours_api::lock;
use std::collections::{HashMap, VecDeque};
use std::io::{self, IoSlice};
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU8, AtomicU32, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, Waker, ready};
use std::time::Duration;

use arc_swap::ArcSwap;
use bytes::Bytes;
use ours_api::stream::{AsyncStream, ReadForm, ReadPieces, Splice, WriteForm, WriteOwned};
use ours_bufpool::Buf;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf, ReadHalf, WriteHalf};
use tokio::sync::Notify;
use tokio::task::AbortHandle;
use tracing::{debug, error, warn};

use ours_wire::anytls::{
    self, ALERT, FIN, HEADER, HEART_REQUEST, HEART_RESPONSE, PSH, SERVER_SETTINGS, SETTINGS, SYN,
    SYNACK, UPDATE_PADDING_SCHEME, WASTE,
};

use crate::padding::{Padding, Size, string_map};
/// Bytes waiting for the connection before a stream's writes wait too.
const WRITE_LIMIT: usize = 256 * 1024;
/// Bytes waiting for the connection past which the session closes: answers the peer asks for,
/// a heartbeat's or a stream's, do not wait, so a peer that never reads must not grow them.
const QUEUE_LIMIT: usize = 4 * WRITE_LIMIT;
/// Streams a peer may keep open on one session; a SYN past them is answered with FIN.
const MAX_STREAMS: usize = 1024;
/// Bytes a stream holds unread before the session stops reading the connection.
const READ_LIMIT: usize = 256 * 1024;
/// How long a version 2 server has to acknowledge a stream on a session used before, or to
/// answer the client's settings.
const SYNACK_TIMEOUT: Duration = Duration::from_secs(3);
/// The settings key by which an ours end says a FIN ends only its own way. The reference ignores
/// keys it does not know and takes a FIN for the end of both ways.
const HALF_CLOSE: &str = "half-close";
/// What the peer said of [`HALF_CLOSE`]: nothing yet, kept or not.
const HALVES_UNTOLD: u8 = 0;
const HALVES_KEPT: u8 = 1;
const HALVES_NOT_KEPT: u8 = 2;

type Conn = Box<dyn AsyncStream>;
type Hook = Box<dyn Fn() + Send + Sync>;
type Accept = Box<dyn Fn(Stream) + Send + Sync>;

fn frame(command: u8, stream: u32, data: &[u8]) -> Vec<u8> {
    let mut frame = Vec::with_capacity(HEADER + data.len());
    anytls::put(&mut frame, command, stream, data);
    frame
}

#[derive(Default)]
struct WriteQueue {
    /// Each is one write of the reference's `writeConn`: what padding counts as a packet.
    packets: VecDeque<Bytes>,
    bytes: usize,
    waiting: Vec<Waker>,
}

enum End {
    Finished,
    Failed(String),
}

#[derive(Default)]
struct Received {
    chunks: VecDeque<Bytes>,
    bytes: usize,
    end: Option<End>,
    reader: Option<Waker>,
    /// Nobody will read this stream again.
    dropped: bool,
}

struct Half {
    id: u32,
    received: Mutex<Received>,
    /// The session's read loop waits here for the stream to be read.
    room: Notify,
    /// The stream is no longer the session's: it ended at both sides, failed or was dropped.
    released: AtomicBool,
    /// This side shut the stream down and sent its FIN.
    shut: AtomicBool,
}

impl Half {
    fn new(id: u32) -> Arc<Half> {
        Arc::new(Half {
            id,
            received: Mutex::default(),
            room: Notify::new(),
            released: AtomicBool::new(false),
            shut: AtomicBool::new(false),
        })
    }
}

struct Shared {
    client: bool,
    padding: Arc<ArcSwap<Padding>>,
    closed: AtomicBool,
    /// Nobody will open another stream here.
    orphan: AtomicBool,
    queue: Mutex<WriteQueue>,
    writer: Notify,
    streams: Mutex<HashMap<u32, Arc<Half>>>,
    next_stream: AtomicU32,
    peer_version: AtomicU8,
    peer_halves: AtomicU8,
    tasks: Mutex<Vec<AbortHandle>>,
    synack: Mutex<Option<AbortHandle>>,
    on_close: Mutex<Option<Box<dyn FnOnce() + Send>>>,
    on_stream_end: Option<Hook>,
}

impl Shared {
    fn is_closed(&self) -> bool {
        self.closed.load(Ordering::Acquire)
    }

    fn enqueue(&self, packet: Vec<u8>) {
        let mut queue = lock(&self.queue);
        if queue.bytes + packet.len() > QUEUE_LIMIT {
            drop(queue);
            self.close();
            return;
        }
        queue.bytes += packet.len();
        queue.packets.push_back(packet.into());
        drop(queue);
        self.writer.notify_one();
    }

    fn close(&self) {
        if self.closed.swap(true, Ordering::AcqRel) {
            return;
        }
        let streams: Vec<_> = lock(&self.streams).drain().collect();
        for (_, half) in streams {
            half.released.store(true, Ordering::Release);
            finish(&half, End::Failed("session closed".into()));
        }
        let waiting = std::mem::take(&mut lock(&self.queue).waiting);
        waiting.into_iter().for_each(Waker::wake);
        let watch = lock(&self.synack).take();
        if let Some(watch) = watch {
            watch.abort();
        }
        let hook = lock(&self.on_close).take();
        if let Some(hook) = hook {
            hook();
        }
        self.writer.notify_one();
        let tasks: Vec<_> = lock(&self.tasks).drain(..).collect();
        tasks.iter().for_each(AbortHandle::abort);
    }

    /// Takes a server that sent no settings for one that keeps no halves; they may be coming in
    /// on another thread, and what they say stands.
    fn settings_overdue(&self) {
        let untold = self.peer_halves.compare_exchange(
            HALVES_UNTOLD,
            HALVES_NOT_KEPT,
            Ordering::AcqRel,
            Ordering::Acquire,
        );
        if untold.is_ok() {
            self.end_shut_streams();
        }
    }

    /// For a server that ends both ways at a FIN, as the reference does: a stream already shut
    /// would wait for a FIN it never sends.
    fn end_shut_streams(&self) {
        let shut: Vec<_> = lock(&self.streams)
            .values()
            .filter(|half| half.shut.load(Ordering::Acquire))
            .cloned()
            .collect();
        for half in shut {
            finish(&half, End::Finished);
            self.release(&half, false);
        }
    }

    /// Ends `half` for this session, telling the peer when it does not know yet.
    fn release(&self, half: &Half, tell_peer: bool) {
        if half.released.swap(true, Ordering::AcqRel) {
            return;
        }
        lock(&self.streams).remove(&half.id);
        if self.is_closed() {
            return;
        }
        if tell_peer {
            self.enqueue(frame(FIN, half.id, &[]));
        }
        if let Some(hook) = &self.on_stream_end {
            hook();
        }
        if self.orphan.load(Ordering::Acquire) && lock(&self.streams).is_empty() {
            self.close();
        }
    }
}

/// What a client's pool wants to hear of a session.
#[derive(Default)]
pub struct Hooks {
    /// Called once, when the session closes.
    pub on_close: Option<Box<dyn FnOnce() + Send>>,
    /// Called each time a stream ends on a session still open.
    pub on_stream_end: Option<Hook>,
}

/// One connection's streams. Dropping the handle leaves the session running for the streams it
/// carries; [`Session::close`] ends it.
pub struct Session {
    shared: Arc<Shared>,
}

impl Session {
    /// A client's session over `conn`, which the password and its padding were already written
    /// to. The settings go out with the first stream.
    pub fn client(conn: Conn, padding: Arc<ArcSwap<Padding>>, hooks: Hooks) -> Session {
        Session::start(conn, padding, hooks, None)
    }

    /// A server's session over `conn`, whose client authenticated; `accept` gets each stream the
    /// client opens.
    pub fn server(
        conn: Conn,
        padding: Arc<ArcSwap<Padding>>,
        accept: impl Fn(Stream) + Send + Sync + 'static,
    ) -> Session {
        Session::start(conn, padding, Hooks::default(), Some(Box::new(accept)))
    }

    fn start(
        conn: Conn,
        padding: Arc<ArcSwap<Padding>>,
        hooks: Hooks,
        accept: Option<Accept>,
    ) -> Session {
        let shared = Arc::new(Shared {
            client: accept.is_none(),
            padding,
            closed: AtomicBool::new(false),
            orphan: AtomicBool::new(false),
            queue: Mutex::default(),
            writer: Notify::new(),
            streams: Mutex::default(),
            next_stream: AtomicU32::new(0),
            peer_version: AtomicU8::new(0),
            peer_halves: AtomicU8::new(HALVES_UNTOLD),
            tasks: Mutex::default(),
            synack: Mutex::default(),
            on_close: Mutex::new(hooks.on_close),
            on_stream_end: hooks.on_stream_end,
        });
        let (reader, writer) = tokio::io::split(conn);
        let write = write_loop(writer, Arc::clone(&shared));
        let read = read_loop(reader, Arc::clone(&shared), accept);
        let (write, read) = if shared.client {
            // A client's session waits in a pool, which would keep one whose task died.
            (ours_api::task::spawn(write), ours_api::task::spawn(read))
        } else {
            // A server reads frames anyone may send: a panic ends the session, not the process.
            let close = |shared: &Arc<Shared>| {
                let shared = Arc::clone(shared);
                move || shared.close()
            };
            (
                ours_api::task::spawn_isolated_or(write, close(&shared)),
                ours_api::task::spawn_isolated_or(read, close(&shared)),
            )
        };
        lock(&shared.tasks).extend([write.abort_handle(), read.abort_handle()]);
        Session { shared }
    }

    pub fn is_closed(&self) -> bool {
        self.shared.is_closed()
    }

    pub fn close(&self) {
        self.shared.close();
    }

    /// Closes the session once it carries no stream: at once if it carries none now.
    pub fn close_when_idle(&self) {
        self.shared.orphan.store(true, Ordering::Release);
        if lock(&self.shared.streams).is_empty() {
            self.shared.close();
        }
    }

    /// Opens a stream whose first bytes are `first`: the destination, which the reference's
    /// client writes at once as well. `client` is what the settings name this client as.
    pub fn open(&self, first: &[u8], client: &str) -> io::Result<Stream> {
        let shared = &self.shared;
        if shared.is_closed() {
            return Err(io::ErrorKind::BrokenPipe.into());
        }
        let id = shared.next_stream.fetch_add(1, Ordering::AcqRel) + 1;
        let mut packet = Vec::with_capacity(3 * HEADER + first.len() + 96);
        if id == 1 {
            let settings = format!(
                "v=2\nclient={client}\npadding-md5={}\n{HALF_CLOSE}=1",
                shared.padding.load().md5
            );
            anytls::put(&mut packet, SETTINGS, 0, settings.as_bytes());
            // A version 1 server answers the settings with nothing at all.
            let watched = Arc::downgrade(shared);
            let watch = ours_api::task::spawn(async move {
                tokio::time::sleep(SYNACK_TIMEOUT).await;
                if let Some(shared) = watched.upgrade() {
                    shared.settings_overdue();
                }
            });
            lock(&shared.tasks).push(watch.abort_handle());
        } else if shared.peer_version.load(Ordering::Acquire) >= 2 {
            let watched = Arc::downgrade(shared);
            let watch = ours_api::task::spawn(async move {
                tokio::time::sleep(SYNACK_TIMEOUT).await;
                if let Some(shared) = watched.upgrade() {
                    lock(&shared.synack).take();
                    shared.close();
                }
            });
            let previous = lock(&shared.synack).replace(watch.abort_handle());
            if let Some(previous) = previous {
                previous.abort();
            }
        }
        anytls::put(&mut packet, SYN, id, &[]);
        anytls::put(&mut packet, PSH, id, first);
        let half = Half::new(id);
        lock(&shared.streams).insert(id, Arc::clone(&half));
        if shared.is_closed() {
            lock(&shared.streams).remove(&id);
            return Err(io::ErrorKind::BrokenPipe.into());
        }
        shared.enqueue(packet);
        Ok(Stream {
            half,
            session: Arc::clone(shared),
            current: Bytes::new(),
        })
    }
}

struct Writer {
    conn: WriteHalf<Conn>,
    padding: Arc<ArcSwap<Padding>>,
    /// Only a client pads, and only until the scheme's `stop`.
    pad: bool,
    packets: u32,
}

impl Writer {
    /// One TLS record, as far as the layer below keeps a write and its flush together.
    async fn record(&mut self, bytes: &[u8]) -> io::Result<()> {
        self.conn.write_all(bytes).await?;
        self.conn.flush().await
    }

    async fn packet(&mut self, packet: Bytes) -> io::Result<()> {
        let mut rest = &packet[..];
        if self.pad {
            self.packets += 1;
            let padding = self.padding.load_full();
            if self.packets >= padding.stop {
                self.pad = false;
            } else {
                for size in padding.sizes(self.packets) {
                    let size = match size {
                        Size::Check if rest.is_empty() => break,
                        Size::Check => continue,
                        Size::Record(size) => size,
                    };
                    if rest.len() > size {
                        self.record(&rest[..size]).await?;
                        rest = &rest[size..];
                    } else if !rest.is_empty() {
                        let mut last = rest.to_vec();
                        if let Some(waste) = size
                            .checked_sub(rest.len() + HEADER)
                            .filter(|&waste| waste > 0)
                        {
                            anytls::put(&mut last, WASTE, 0, &vec![0; waste]);
                        }
                        self.record(&last).await?;
                        rest = &[];
                    } else {
                        self.record(&frame(WASTE, 0, &vec![0; size])).await?;
                    }
                }
                if rest.is_empty() {
                    return Ok(());
                }
            }
        }
        self.record(rest).await
    }

    /// Writes `packets` together, done padding: TLS packs them into full records and the
    /// connection is flushed once.
    async fn batch(&mut self, packets: &[Bytes]) -> io::Result<()> {
        let mut slices: Vec<_> = packets.iter().map(|packet| IoSlice::new(packet)).collect();
        let mut slices = slices.as_mut_slice();
        while !slices.is_empty() {
            match self.conn.write_vectored(slices).await? {
                0 => return Err(io::ErrorKind::WriteZero.into()),
                n => IoSlice::advance_slices(&mut slices, n),
            }
        }
        self.conn.flush().await
    }
}

async fn write_loop(conn: WriteHalf<Conn>, shared: Arc<Shared>) {
    let mut writer = Writer {
        conn,
        padding: Arc::clone(&shared.padding),
        pad: shared.client,
        packets: 0,
    };
    let mut packets = Vec::new();
    loop {
        {
            let mut queue = lock(&shared.queue);
            if writer.pad {
                packets.extend(queue.packets.pop_front());
            } else {
                packets.extend(queue.packets.drain(..));
            }
        }
        if packets.is_empty() {
            if shared.is_closed() {
                break;
            }
            shared.writer.notified().await;
            continue;
        }
        let bytes: usize = packets.iter().map(Bytes::len).sum();
        let written = match writer.pad {
            true => writer.packet(packets.pop().expect("a packet")).await,
            false => writer.batch(&packets).await,
        };
        packets.clear();
        if let Err(error) = written {
            debug!("anytls: write: {error}");
            break;
        }
        let mut queue = lock(&shared.queue);
        queue.bytes -= bytes;
        if queue.bytes < WRITE_LIMIT {
            queue.waiting.drain(..).for_each(Waker::wake);
        }
    }
    shared.close();
}

async fn read_loop(mut conn: ReadHalf<Conn>, shared: Arc<Shared>, accept: Option<Accept>) {
    if let Err(error) = read_frames(&mut conn, &shared, accept).await
        && error.kind() != io::ErrorKind::UnexpectedEof
    {
        debug!("anytls: read: {error}");
    }
    shared.close();
}

/// Read into memory nobody zeroes first: the stream that frees a payload often runs on another
/// shard, and jemalloc then zeroes a recycled block of that size with page faults.
async fn payload(conn: &mut ReadHalf<Conn>, length: usize) -> io::Result<Vec<u8>> {
    let mut data = Vec::with_capacity(length);
    let mut frame = conn.take(length as u64);
    while data.len() < length {
        if frame.read_buf(&mut data).await? == 0 {
            return Err(io::ErrorKind::UnexpectedEof.into());
        }
    }
    Ok(data)
}

async fn read_frames(
    conn: &mut ReadHalf<Conn>,
    shared: &Arc<Shared>,
    accept: Option<Accept>,
) -> io::Result<()> {
    let mut settled = false;
    let mut header = [0u8; HEADER];
    loop {
        conn.read_exact(&mut header).await?;
        let anytls::Header {
            command,
            stream: id,
            length,
        } = anytls::decode(&header);
        let length = usize::from(length);
        match command {
            PSH => {
                let data = Bytes::from(payload(conn, length).await?);
                let half = lock(&shared.streams).get(&id).cloned();
                if let Some(half) = half
                    && !data.is_empty()
                {
                    deliver(&half, data).await;
                }
            }
            SYN => {
                let Some(accept) = &accept else { continue };
                if !settled {
                    shared.enqueue(frame(ALERT, 0, b"client did not send its settings"));
                    // The alert is the last thing this session says; give the writer time for it.
                    tokio::time::sleep(Duration::from_millis(100)).await;
                    return Ok(());
                }
                if lock(&shared.streams).len() >= MAX_STREAMS {
                    shared.enqueue(frame(FIN, id, &[]));
                    continue;
                }
                let half = Half::new(id);
                let known = lock(&shared.streams).insert(id, Arc::clone(&half));
                if let Some(known) = known {
                    lock(&shared.streams).insert(id, known);
                    continue;
                }
                accept(Stream {
                    half,
                    session: Arc::clone(shared),
                    current: Bytes::new(),
                });
            }
            SYNACK => {
                let watch = lock(&shared.synack).take();
                if let Some(watch) = watch {
                    watch.abort();
                }
                let data = payload(conn, length).await?;
                let half = lock(&shared.streams).get(&id).cloned();
                if let Some(half) = half
                    && !data.is_empty()
                {
                    finish(
                        &half,
                        End::Failed(format!("remote: {}", String::from_utf8_lossy(&data))),
                    );
                    shared.release(&half, true);
                }
            }
            FIN => {
                let half = lock(&shared.streams).get(&id).cloned();
                if let Some(half) = half {
                    // A peer that keeps no halves drops the stream at its FIN and sends no other.
                    if half.shut.load(Ordering::Acquire)
                        || shared.peer_halves.load(Ordering::Acquire) != HALVES_KEPT
                    {
                        shared.release(&half, false);
                    }
                    finish(&half, End::Finished);
                }
            }
            WASTE => drop(payload(conn, length).await?),
            SETTINGS => {
                let data = payload(conn, length).await?;
                if shared.client || data.is_empty() {
                    continue;
                }
                settled = true;
                let settings = string_map(&data);
                let halves = settings.get(HALF_CLOSE).is_some_and(|value| value == "1");
                shared.peer_halves.store(
                    if halves { HALVES_KEPT } else { HALVES_NOT_KEPT },
                    Ordering::Release,
                );
                let padding = shared.padding.load_full();
                if settings.get("padding-md5") != Some(&padding.md5) {
                    shared.enqueue(frame(UPDATE_PADDING_SCHEME, 0, &padding.raw));
                }
                if let Some(version) = settings
                    .get("v")
                    .and_then(|version| version.parse::<i64>().ok())
                    .filter(|&version| version >= 2)
                {
                    shared.peer_version.store(version as u8, Ordering::Release);
                    let answer = match halves {
                        true => format!("v=2\n{HALF_CLOSE}=1"),
                        false => "v=2".to_string(),
                    };
                    shared.enqueue(frame(SERVER_SETTINGS, 0, answer.as_bytes()));
                }
            }
            ALERT => {
                let data = payload(conn, length).await?;
                if data.is_empty() {
                    continue;
                }
                if shared.client {
                    error!(
                        "anytls: alert from server: {}",
                        String::from_utf8_lossy(&data)
                    );
                }
                return Ok(());
            }
            UPDATE_PADDING_SCHEME => {
                let data = payload(conn, length).await?;
                if !shared.client || data.is_empty() {
                    continue;
                }
                match Padding::new(&data) {
                    Some(padding) => {
                        debug!("anytls: padding scheme updated: {}", padding.md5);
                        shared.padding.store(Arc::new(padding));
                    }
                    None => warn!("anytls: the server's padding scheme is invalid"),
                }
            }
            HEART_REQUEST => shared.enqueue(frame(HEART_RESPONSE, id, &[])),
            HEART_RESPONSE => {}
            SERVER_SETTINGS => {
                let data = payload(conn, length).await?;
                if !shared.client {
                    continue;
                }
                let settings = string_map(&data);
                if let Some(version) = settings
                    .get("v")
                    .and_then(|version| version.parse::<i64>().ok())
                {
                    shared.peer_version.store(version as u8, Ordering::Release);
                }
                if settings.get(HALF_CLOSE).is_some_and(|value| value == "1") {
                    shared.peer_halves.store(HALVES_KEPT, Ordering::Release);
                } else {
                    shared.peer_halves.store(HALVES_NOT_KEPT, Ordering::Release);
                    shared.end_shut_streams();
                }
            }
            // The reference reads no payload for a command it does not know.
            _ => {}
        }
    }
}

fn finish(half: &Half, end: End) {
    let mut received = lock(&half.received);
    if received.end.is_none() {
        received.end = Some(end);
    }
    if let Some(waker) = received.reader.take() {
        waker.wake();
    }
}

/// Hands `data` to the stream, waiting while it holds too much unread: the connection is not
/// read meanwhile, which is the reference's backpressure too.
async fn deliver(half: &Half, data: Bytes) {
    loop {
        {
            let mut received = lock(&half.received);
            if received.dropped || received.end.is_some() {
                return;
            }
            if received.bytes < READ_LIMIT {
                received.bytes += data.len();
                received.chunks.push_back(data);
                if let Some(waker) = received.reader.take() {
                    waker.wake();
                }
                return;
            }
        }
        half.room.notified().await;
    }
}

/// A stream of a session. AnyTLS has no half-close: the reference takes a FIN for the end of
/// both ways. A shutdown still sends FIN at once and reads on, and data goes out after the
/// peer's FIN, so between two ours ends the other way goes on.
pub struct Stream {
    half: Arc<Half>,
    session: Arc<Shared>,
    current: Bytes,
}

impl Stream {
    /// A server's word that the stream is open, which a version 2 client waits for on a session
    /// it used before.
    pub fn acknowledge(&self) {
        if self.session.peer_version.load(Ordering::Acquire) >= 2
            && !self.half.released.load(Ordering::Acquire)
        {
            self.session.enqueue(frame(SYNACK, self.half.id, &[]));
        }
    }
}

impl Drop for Stream {
    fn drop(&mut self) {
        {
            let mut received = lock(&self.half.received);
            received.dropped = true;
            received.chunks.clear();
            received.bytes = 0;
        }
        self.half.room.notify_one();
        let told = self.half.shut.load(Ordering::Acquire);
        self.session.release(&self.half, !told);
    }
}

impl Stream {
    /// The next data received, empty at the end.
    fn poll_chunk(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<Bytes>> {
        if !self.current.is_empty() {
            return Poll::Ready(Ok(std::mem::take(&mut self.current)));
        }
        let mut received = lock(&self.half.received);
        match received.chunks.pop_front() {
            Some(chunk) => {
                received.bytes -= chunk.len();
                drop(received);
                self.half.room.notify_one();
                Poll::Ready(Ok(chunk))
            }
            None => match &received.end {
                Some(End::Finished) => Poll::Ready(Ok(Bytes::new())),
                Some(End::Failed(error)) => Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    error.clone(),
                ))),
                None => {
                    received.reader = Some(cx.waker().clone());
                    Poll::Pending
                }
            },
        }
    }

    /// Queues the packet `packet` makes, unless the connection holds enough already.
    fn poll_send(
        &self,
        cx: &mut Context<'_>,
        packet: impl FnOnce() -> Bytes,
    ) -> Poll<io::Result<()>> {
        if self.half.released.load(Ordering::Acquire)
            || self.half.shut.load(Ordering::Acquire)
            || self.session.is_closed()
        {
            return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
        }
        let mut queue = lock(&self.session.queue);
        if queue.bytes >= WRITE_LIMIT {
            queue.waiting.push(cx.waker().clone());
            return Poll::Pending;
        }
        let packet = packet();
        queue.bytes += packet.len();
        queue.packets.push_back(packet);
        drop(queue);
        self.session.writer.notify_one();
        Poll::Ready(Ok(()))
    }
}

impl AsyncRead for Stream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let mut chunk = ready!(self.poll_chunk(cx))?;
        let n = buf.remaining().min(chunk.len());
        buf.put_slice(&chunk.split_to(n));
        self.current = chunk;
        Poll::Ready(Ok(()))
    }
}

impl AsyncWrite for Stream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let n = buf.len().min(usize::from(u16::MAX));
        ready!(self.poll_send(cx, || frame(PSH, self.half.id, &buf[..n]).into()))?;
        Poll::Ready(Ok(n))
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let released = self.half.released.load(Ordering::Acquire);
        if self.half.shut.swap(true, Ordering::AcqRel) {
            return Poll::Ready(Ok(()));
        }
        // From here on whoever releases the stream takes the peer for told. Modelled in
        // formal/tla/HalfClose.tla.
        if !released && !self.session.is_closed() {
            self.session.enqueue(frame(FIN, self.half.id, &[]));
        }
        let ended = lock(&self.half.received).end.is_some();
        if self.session.peer_halves.load(Ordering::Acquire) == HALVES_NOT_KEPT {
            // The peer ends both ways at this FIN: so does this side, as the reference does.
            finish(&self.half, End::Finished);
            self.session.release(&self.half, false);
        } else if ended {
            self.session.release(&self.half, false);
        }
        Poll::Ready(Ok(()))
    }
}

impl Splice for Stream {
    /// A frame's length is 16 bits: the relay's 64 KiB buffer, less the header, fills one.
    fn copy_buffer_size(&self) -> Option<usize> {
        Some(64 * 1024)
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

    fn put_back(&mut self, data: Vec<u8>) {
        if !data.is_empty() {
            self.current = [&data[..], &self.current].concat().into();
        }
    }
}

impl ReadPieces for Stream {
    fn poll_read_piece(&mut self, cx: &mut Context<'_>) -> Option<Poll<io::Result<Bytes>>> {
        Some(self.poll_chunk(cx))
    }
}

impl WriteOwned for Stream {
    fn headroom(&self) -> usize {
        HEADER
    }

    /// The data is framed in place, behind the header written into the room before it.
    fn poll_write_owned(
        &mut self,
        cx: &mut Context<'_>,
        buf: &mut Option<Buf>,
    ) -> Poll<io::Result<()>> {
        let id = self.half.id;
        ready!(self.poll_send(cx, || {
            let mut data = buf.take().expect("a buffer to write");
            match data.len() <= usize::from(u16::MAX)
                && data.prepend(&anytls::encode(PSH, id, data.len())).is_ok()
            {
                true => Bytes::from_owner(data),
                false => {
                    let mut packet =
                        Vec::with_capacity(data.len() + data.len().div_ceil(0xffff) * HEADER);
                    for part in data.chunks(usize::from(u16::MAX)) {
                        anytls::put(&mut packet, PSH, id, part);
                    }
                    packet.into()
                }
            }
        }))?;
        Poll::Ready(Ok(()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn shared(client: bool) -> Arc<Shared> {
        Arc::new(Shared {
            client,
            padding: Arc::new(ArcSwap::from_pointee(Padding::default_scheme())),
            closed: AtomicBool::new(false),
            orphan: AtomicBool::new(false),
            queue: Mutex::default(),
            writer: Notify::new(),
            streams: Mutex::default(),
            next_stream: AtomicU32::new(1),
            peer_version: AtomicU8::new(0),
            peer_halves: AtomicU8::new(HALVES_UNTOLD),
            tasks: Mutex::default(),
            synack: Mutex::default(),
            on_close: Mutex::default(),
            on_stream_end: None,
        })
    }

    /// Frames a peer sends after it authenticated, truncated or garbled, end the session or are
    /// read past; none panics.
    #[test]
    fn hostile_frames_are_errors() {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .build()
            .unwrap();
        let read = |bytes: &[u8], client: bool| {
            runtime.block_on(async {
                let (near, mut far) = tokio::io::duplex(1 << 20);
                far.write_all(bytes).await.unwrap();
                drop(far);
                let (mut conn, _) = tokio::io::split(Box::new(near) as Conn);
                let shared = shared(client);
                lock(&shared.streams).insert(1, Half::new(1));
                let accept: Option<Accept> = (!client).then(|| Box::new(drop) as Accept);
                let _ = read_frames(&mut conn, &shared, accept).await;
            })
        };
        let md5 = Padding::default_scheme().md5;
        let from_client = [
            frame(
                SETTINGS,
                0,
                format!("v=2\nclient=test\npadding-md5={md5}").as_bytes(),
            ),
            frame(SYN, 2, &[]),
            frame(PSH, 2, b"data"),
            frame(WASTE, 0, &[0; 8]),
            frame(HEART_REQUEST, 0, &[]),
            frame(FIN, 2, &[]),
            frame(ALERT, 0, b"bye"),
        ]
        .concat();
        ours_testkit::hostile_inputs(&from_client, |bytes| read(bytes, false));
        let from_server = [
            frame(SERVER_SETTINGS, 0, b"v=2"),
            frame(SYNACK, 1, &[]),
            frame(PSH, 1, b"data"),
            frame(UPDATE_PADDING_SCHEME, 0, b"stop=2\n0=30-30\n1=100-400"),
            frame(HEART_RESPONSE, 0, &[]),
            frame(SYNACK, 1, b"refused"),
            frame(FIN, 1, &[]),
            frame(ALERT, 0, b"bye"),
        ]
        .concat();
        ours_testkit::hostile_inputs(&from_server, |bytes| read(bytes, true));
    }

    fn settings() -> Vec<u8> {
        let md5 = Padding::default_scheme().md5;
        frame(
            SETTINGS,
            0,
            format!("v=2\nclient=test\npadding-md5={md5}").as_bytes(),
        )
    }

    /// Reads `frames` as a server session whose writer never runs, as when the peer never reads.
    async fn read_unanswered(frames: Vec<u8>) -> (Arc<Shared>, Arc<AtomicU32>) {
        let (near, mut far) = tokio::io::duplex(1 << 20);
        let writing = ours_api::task::spawn(async move {
            far.write_all(&frames).await.unwrap();
            far
        });
        let (mut conn, _) = tokio::io::split(Box::new(near) as Conn);
        let shared = shared(false);
        let accepted = Arc::new(AtomicU32::new(0));
        let count = Arc::clone(&accepted);
        let accept: Accept = Box::new(move |stream| {
            count.fetch_add(1, Ordering::SeqCst);
            std::mem::forget(stream);
        });
        let reading = read_frames(&mut conn, &shared, Some(accept));
        let _ = tokio::time::timeout(Duration::from_secs(10), reading).await;
        drop(writing);
        (shared, accepted)
    }

    #[tokio::test(start_paused = true)]
    async fn heartbeats_a_peer_never_reads_the_answers_to_close_the_session() {
        let heartbeats = frame(HEART_REQUEST, 0, &[]).repeat(QUEUE_LIMIT / HEADER + 1);
        let (shared, _) = read_unanswered([settings(), heartbeats].concat()).await;
        assert!(shared.is_closed(), "the session outlived its write queue");
        let queued = lock(&shared.queue).bytes;
        assert!(queued <= QUEUE_LIMIT, "{queued} bytes queued");
    }

    #[tokio::test(start_paused = true)]
    async fn a_stream_past_the_limit_is_finished_at_once() {
        let syns: Vec<u8> = (1..=MAX_STREAMS as u32 + 1)
            .flat_map(|id| frame(SYN, id, &[]))
            .collect();
        let (shared, accepted) = read_unanswered([settings(), syns].concat()).await;
        assert_eq!(accepted.load(Ordering::SeqCst) as usize, MAX_STREAMS);
        assert!(!lock(&shared.streams).contains_key(&(MAX_STREAMS as u32 + 1)));
        let last = lock(&shared.queue).packets.back().cloned().unwrap();
        assert_eq!(&last[..], &frame(FIN, MAX_STREAMS as u32 + 1, &[])[..]);
    }

    /// A client whose scheme is not the server's is sent the server's and pads by it.
    #[tokio::test]
    async fn a_client_takes_the_scheme_of_its_server() {
        let (near, far) = tokio::io::duplex(1 << 16);
        let scheme = |text: &[u8]| Arc::new(ArcSwap::from_pointee(Padding::new(text).unwrap()));
        let (ours, theirs) = (scheme(b"stop=1"), scheme(b"stop=3\n1=50-60"));
        let _server = Session::server(Box::new(far), Arc::clone(&theirs), |mut stream| {
            ours_api::task::spawn(async move { stream.write_all(b"hello").await });
        });
        let client = Session::client(Box::new(near), Arc::clone(&ours), Hooks::default());
        let mut stream = client.open(b"first", "test").unwrap();
        stream.read_exact(&mut [0; 5]).await.unwrap();
        assert_eq!(ours.load().raw, theirs.load().raw);
    }

    /// A stream before the settings gets an alert, and nothing after it is read.
    #[tokio::test(start_paused = true)]
    async fn a_client_that_sends_no_settings_is_refused() {
        let frames = [frame(SYN, 1, &[]), settings(), frame(SYN, 2, &[])].concat();
        let (shared, accepted) = read_unanswered(frames).await;
        assert_eq!(accepted.load(Ordering::SeqCst), 0);
        let queue = lock(&shared.queue);
        assert_eq!(queue.packets.len(), 1);
        assert_eq!(queue.packets[0][0], ALERT);
    }

    /// A server's scheme may name a record larger than a WASTE frame's length holds: written as
    /// the scheme asks, its length wraps and the stream falls out of step (a size large enough
    /// takes down the process allocating it instead). Every frame must cover what follows it.
    #[tokio::test]
    async fn a_scheme_past_a_frame_does_not_break_the_stream() {
        let (near, mut far) = tokio::io::duplex(1 << 20);
        let (_, conn) = tokio::io::split(Box::new(near) as Conn);
        let padding = Arc::new(ArcSwap::from_pointee(
            Padding::new(b"stop=3\n1=70000-70000\n2=70000-70000").unwrap(),
        ));
        let mut writer = Writer {
            conn,
            padding,
            pad: true,
            packets: 0,
        };
        writer.packet(Bytes::new()).await.unwrap();
        writer.packet(frame(PSH, 1, b"data").into()).await.unwrap();
        drop(writer);
        let mut out = Vec::new();
        far.read_to_end(&mut out).await.unwrap();
        let mut at = 0;
        while at + HEADER <= out.len() {
            at += HEADER + usize::from(u16::from_be_bytes([out[at + 5], out[at + 6]]));
        }
        assert_eq!(
            at,
            out.len(),
            "the frames do not cover the {} bytes written",
            out.len()
        );
    }

    /// Reads as a peer's frame that a parser panics on: telling first whether the task reading
    /// was isolated.
    struct Panics(Arc<Mutex<Option<bool>>>);

    impl AsyncRead for Panics {
        fn poll_read(
            self: Pin<&mut Self>,
            _: &mut Context<'_>,
            _: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            *lock(&self.0) = Some(ours_api::panic::isolated());
            panic!("a frame the parser did not expect");
        }
    }

    /// A panic in the session of a server is the connection's, and closes the session.
    #[tokio::test(start_paused = true)]
    async fn a_panic_reading_a_server_session_closes_it_alone() {
        let isolated = Arc::new(Mutex::new(None));
        let (writer, _peer) = tokio::io::duplex(64);
        let conn = tokio::io::join(Panics(Arc::clone(&isolated)), writer);
        let padding = Arc::new(ArcSwap::from_pointee(Padding::default_scheme()));
        let session = Session::server(Box::new(conn), padding, drop);
        tokio::time::timeout(Duration::from_secs(1), async {
            while !session.is_closed() {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("the session closes");
        assert_eq!(*lock(&isolated), Some(true));
    }

    /// The reference's client takes its FIN for the end of both ways and drops the stream: the
    /// server ends it too, rather than relaying to a stream nobody reads.
    #[tokio::test]
    async fn a_fin_ends_both_ways_from_a_peer_that_keeps_no_halves() {
        let (near, mut far) = tokio::io::duplex(1 << 20);
        let (streams, mut accepted) = tokio::sync::mpsc::unbounded_channel();
        let padding = Arc::new(ArcSwap::from_pointee(Padding::default_scheme()));
        let _session = Session::server(Box::new(near), padding, move |stream| {
            let _ = streams.send(stream);
        });
        let md5 = Padding::default_scheme().md5;
        let frames = [
            frame(SETTINGS, 0, format!("v=2\npadding-md5={md5}").as_bytes()),
            frame(SYN, 1, &[]),
            frame(PSH, 1, b"hello"),
            frame(FIN, 1, &[]),
        ];
        far.write_all(&frames.concat()).await.unwrap();
        let mut stream = accepted.recv().await.unwrap();
        let mut got = Vec::new();
        stream.read_to_end(&mut got).await.unwrap();
        assert_eq!(got, b"hello");
        let error = stream.write_all(b"late").await.unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::BrokenPipe, "{error}");
    }

    /// The reference's server sends no FIN after the client's: a shut stream ends once the
    /// server's settings show it keeps no halves, not at the relay's half-close timeout.
    #[tokio::test(start_paused = true)]
    async fn a_shut_stream_ends_with_a_server_that_keeps_no_halves() {
        let (near, mut far) = tokio::io::duplex(1 << 20);
        let padding = Arc::new(ArcSwap::from_pointee(Padding::default_scheme()));
        let session = Session::client(Box::new(near), padding, Hooks::default());
        let mut early = session.open(b"first", "test").unwrap();
        early.shutdown().await.unwrap();
        far.write_all(&frame(SERVER_SETTINGS, 0, b"v=2"))
            .await
            .unwrap();
        let mut got = Vec::new();
        tokio::time::timeout(Duration::from_secs(1), early.read_to_end(&mut got))
            .await
            .expect("a stream shut before the settings came ends with them")
            .unwrap();
        let mut late = session.open(b"second", "test").unwrap();
        late.shutdown().await.unwrap();
        tokio::time::timeout(Duration::from_secs(1), late.read_to_end(&mut got))
            .await
            .expect("a stream shut after the settings came ends at once")
            .unwrap();
        assert!(got.is_empty(), "{got:?}");
    }

    /// Settings that come in as they fall overdue are not overruled.
    #[test]
    fn overdue_settings_do_not_overrule_those_that_came() {
        let sessions: Vec<_> = (0..20_000).map(|_| shared(true)).collect();
        let (turn, done) = (AtomicU32::new(0), AtomicU32::new(0));
        let wait = |count: &AtomicU32, until: u32| {
            while count.load(Ordering::Acquire) != until {
                std::thread::yield_now();
            }
        };
        std::thread::scope(|scope| {
            scope.spawn(|| {
                for (round, session) in (1..).zip(&sessions) {
                    wait(&turn, round);
                    session.peer_halves.store(HALVES_KEPT, Ordering::Release);
                    done.store(round, Ordering::Release);
                }
            });
            for (round, session) in (1..).zip(&sessions) {
                turn.store(round, Ordering::Release);
                session.settings_overdue();
                wait(&done, round);
            }
        });
        let overruled = sessions
            .iter()
            .filter(|session| session.peer_halves.load(Ordering::Acquire) != HALVES_KEPT)
            .count();
        assert_eq!(overruled, 0, "of {} sessions", sessions.len());
    }

    /// A version 1 server sends no settings and no FIN after the client's: a shut stream ends
    /// once the settings are overdue, not at the relay's half-close timeout.
    #[tokio::test(start_paused = true)]
    async fn a_shut_stream_ends_with_a_server_that_sends_no_settings() {
        let (near, _far) = tokio::io::duplex(1 << 20);
        let padding = Arc::new(ArcSwap::from_pointee(Padding::default_scheme()));
        let session = Session::client(Box::new(near), padding, Hooks::default());
        let mut stream = session.open(b"first", "test").unwrap();
        stream.shutdown().await.unwrap();
        let mut got = Vec::new();
        tokio::time::timeout(2 * SYNACK_TIMEOUT, stream.read_to_end(&mut got))
            .await
            .expect("a stream shut on a version 1 session ends when the settings are overdue")
            .unwrap();
        assert!(got.is_empty(), "{got:?}");
        assert!(!session.is_closed());
    }

    /// The peer's end of a stream, handled while this side shuts it, takes the peer for told:
    /// the FIN goes out all the same, or the peer would keep the stream.
    #[test]
    fn a_stream_released_as_it_is_shut_still_sends_its_fin() {
        let shared = shared(true);
        let half = Half::new(1);
        lock(&shared.streams).insert(1, Arc::clone(&half));
        let mut stream = Stream {
            half: Arc::clone(&half),
            session: Arc::clone(&shared),
            current: Bytes::new(),
        };
        // Holds the shutdown up between its first step and its last.
        let received = lock(&half.received);
        std::thread::scope(|scope| {
            scope.spawn(|| {
                let mut cx = Context::from_waker(Waker::noop());
                assert!(Pin::new(&mut stream).poll_shutdown(&mut cx).is_ready());
            });
            while !half.shut.load(Ordering::Acquire) {
                std::thread::yield_now();
            }
            shared.release(&half, false);
            drop(received);
        });
        drop(stream);
        let queue = lock(&shared.queue);
        assert_eq!(queue.packets.len(), 1);
        assert_eq!(&queue.packets[0][..], &frame(FIN, 1, &[])[..]);
    }
}
