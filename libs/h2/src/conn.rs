//! A connection: the state its streams share, and the driver that does its I/O.
use crate::fields::{self, Fields, Kind};
use crate::frame::{self, HEADER_LEN, Head, Reason, Settings};
use crate::lock;
use crate::{Error, hpack};
use bytes::{Buf as _, Bytes, BytesMut};
use ours_bufpool::{Buf, BufPool, RecordRoom};
use std::collections::{HashMap, VecDeque};
use std::io::IoSlice;
use std::pin::Pin;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, OnceLock};
use std::task::{Context, Poll, Waker, ready};
use std::time::{Duration, Instant};
use tokio::io::ReadBuf;

/// What this side allows its peer.
#[derive(Clone, Copy, Debug)]
pub struct Config {
    /// The receive window a stream starts with (SETTINGS_INITIAL_WINDOW_SIZE). It then has at
    /// most half of what the other streams in use leave of the connection's, so that streams
    /// nobody reads cannot take the whole connection from the rest.
    pub stream_window: u32,
    /// The receive window of the connection: what all its streams may hold unread.
    pub connection_window: u32,
    /// The largest frame payload the peer may send (SETTINGS_MAX_FRAME_SIZE).
    pub max_frame_size: u32,
    /// Streams the peer may have open at once (SETTINGS_MAX_CONCURRENT_STREAMS).
    pub max_concurrent_streams: u32,
    /// Whether a server announces `max_concurrent_streams` or only refuses streams past it.
    pub announce_max_concurrent_streams: bool,
    /// The largest header list taken (SETTINGS_MAX_HEADER_LIST_SIZE).
    pub max_header_list_size: u32,
    /// This side's SETTINGS were written before the connection was handed over, saying what
    /// this config does: the driver writes none of its own.
    pub settings_written: bool,
    /// Windows start at the default and grow as grpc-go's do: a PING times what arrives in a
    /// round trip, and twice that, up to 16 MiB, becomes both the connection's window and
    /// SETTINGS_INITIAL_WINDOW_SIZE. `connection_window` still bounds what streams are given.
    pub estimate_window: bool,
}

impl Default for Config {
    fn default() -> Self {
        Config {
            stream_window: 256 * 1024,
            connection_window: 1024 * 1024,
            max_frame_size: 64 * 1024,
            max_concurrent_streams: 256,
            announce_max_concurrent_streams: true,
            max_header_list_size: 64 * 1024,
            settings_written: false,
            estimate_window: false,
        }
    }
}

impl Config {
    /// What Go's `x/net/http2` client announces, as the HTTP/2 transports of sing-box and Xray
    /// do: SETTINGS {ENABLE_PUSH 0, INITIAL_WINDOW_SIZE 4 MiB, MAX_FRAME_SIZE 16 KiB,
    /// MAX_HEADER_LIST_SIZE 10 MiB} and a connection WINDOW_UPDATE of 1 GiB.
    pub fn go_client() -> Config {
        Config {
            stream_window: 4 << 20,
            connection_window: (1 << 30) + frame::DEFAULT_WINDOW,
            max_frame_size: frame::DEFAULT_MAX_FRAME_SIZE,
            max_header_list_size: 10 << 20,
            ..Config::default()
        }
    }
}

/// Reads go into batches of this size, taken from a pool; one holds several of the largest
/// frames this side allows.
const CHUNK: usize = 128 * 1024;
const CACHED_CHUNKS: usize = 64;
/// DATA content, and any part of it from one batch, smaller than this is copied out, so that it
/// does not keep a batch alive: what batches hold is then at most `CHUNK / COPY_BELOW` times
/// the DATA held, which the windows bound. Below the 16 KiB a TLS record carries, so that DATA
/// read through records stays where it was read.
const COPY_BELOW: usize = CHUNK / 16;
/// Batches a connection keeps alive, past which all DATA is copied out: 32 MiB whatever the
/// windows. Twice the largest window, so that DATA read in order is copied only when its batches
/// hold far more than the DATA in them.
const MAX_BATCHES: usize = 256;
/// What a stream may have queued and not yet written before its writes wait.
const SEND_BUFFER: usize = 256 * 1024;
/// Frames queued and not written beyond which a peer provoking replies is refused, and answers
/// to streams beyond which the peer's frames are left unread.
const MAX_QUEUED: usize = 4096;
/// Streams a peer may reset in a second before the connection is closed (rapid reset).
const MAX_RESETS_PER_SECOND: u32 = 200;
/// Streams reset by this side that are remembered after their slots are gone, so that what the
/// peer sent before it saw the reset is ignored rather than taken for a protocol error.
const RECENT_RESETS: usize = 64;
const MAX_CONTINUATIONS: u32 = 64;
/// Consecutive DATA frames without content or END_STREAM taken from a peer.
const MAX_EMPTY_DATA: u32 = 1024;
const MAX_IOV: usize = 64;
/// How long a connection that is done waits for the peer to close it.
const LINGER: Duration = Duration::from_secs(1);
/// grpc-go's BDP estimation: its PING payload, the largest window it grows to, and how it
/// weighs samples (`internal/transport/bdp_estimator.go`).
const BDP_PING: [u8; 8] = [2, 4, 16, 16, 9, 14, 7, 7];
const BDP_LIMIT: u32 = 16 << 20;
const BDP_ALPHA: f64 = 0.9;
const BDP_BETA: f64 = 0.66;

#[derive(Default)]
struct Bdp {
    /// Bytes received since the PING was sent, while one is in flight.
    sample: Option<u32>,
    sent_at: Option<Instant>,
    samples: u64,
    rtt: f64,
    bandwidth: f64,
}

/// The least window a stream is left with, however little of the connection's is free.
const MIN_WINDOW: u32 = 16 * 1024;
/// How long the sum of the windows of the streams in use serves before it is taken anew.
const SURVEY: Duration = Duration::from_millis(10);

fn chunks() -> &'static BufPool {
    static CHUNKS: OnceLock<BufPool> = OnceLock::new();
    CHUNKS.get_or_init(|| BufPool::new(CHUNK, 0, CACHED_CHUNKS))
}

/// A read batch shared by the slices of it handed out; back to the pool when the last goes.
/// A read batch, counted in its connection's batches while anything holds it.
struct Chunk(Buf, Arc<AtomicUsize>);

impl Drop for Chunk {
    fn drop(&mut self) {
        self.1.fetch_sub(1, Ordering::Relaxed);
    }
}

impl AsRef<[u8]> for Chunk {
    fn as_ref(&self) -> &[u8] {
        &self.0
    }
}

pub(crate) enum Out {
    Data {
        head: [u8; HEADER_LEN],
        payload: Bytes,
        stream: u32,
    },
    /// Frames encoded whole: a header block, the preface and first settings.
    Block(Bytes),
    Small {
        bytes: [u8; 17],
        len: u8,
    },
    /// DATA frames laid out one to a record of the I/O, which seals them where they lie;
    /// `records` are their plaintext in `buf`, `len` the window they use.
    Records {
        buf: Option<Buf>,
        records: Vec<std::ops::Range<usize>>,
        stream: u32,
        len: usize,
    },
}

impl Out {
    fn len(&self) -> usize {
        match self {
            Out::Data { payload, .. } => HEADER_LEN + payload.len(),
            Out::Block(bytes) => bytes.len(),
            Out::Small { len, .. } => usize::from(*len),
            Out::Records { records, .. } => records.iter().map(|record| record.len()).sum(),
        }
    }

    fn parts(&self) -> impl Iterator<Item = &[u8]> {
        let (pair, buf, records): ([&[u8]; 2], &[u8], &[std::ops::Range<usize>]) = match self {
            Out::Data { head, payload, .. } => ([head, payload], &[], &[]),
            Out::Block(bytes) => ([bytes, &[]], &[], &[]),
            Out::Small { bytes, len } => ([&bytes[..usize::from(*len)], &[]], &[], &[]),
            Out::Records { buf, records, .. } => {
                ([&[], &[]], buf.as_deref().unwrap_or_default(), records)
            }
        };
        pair.into_iter()
            .chain(records.iter().map(move |record| &buf[record.clone()]))
    }

    /// The stream whose DATA this is and the window it used, once written.
    fn sent(&self) -> Option<(u32, usize)> {
        match self {
            Out::Data {
                stream, payload, ..
            } if !payload.is_empty() => Some((*stream, payload.len())),
            Out::Records { stream, len, .. } => Some((*stream, *len)),
            _ => None,
        }
    }
}

pub(crate) struct Slot {
    recv: VecDeque<Bytes>,
    recv_len: usize,
    recv_end: bool,
    recv_window: i64,
    recv_unacked: u32,
    /// The window the stream has now.
    recv_limit: u32,
    /// Data came since the last survey, and what the stream has in the sum of windows in use.
    fresh: bool,
    counted: u32,
    reader: Option<Waker>,
    send_window: i64,
    /// Connection window assigned to this stream and not yet used.
    granted: i64,
    /// Waits in turn for connection window, for this many bytes.
    waiting: bool,
    wanted: usize,
    send_end: bool,
    queued: usize,
    writer: Option<Waker>,
    reset: Option<Reason>,
    /// The reset came from the peer, which then sends nothing more on the stream.
    peer_reset: bool,
    /// What is left of the body that content-length declared.
    body_left: Option<u64>,
    /// A client's request was HEAD, so content-length does not describe the response body.
    head: bool,
    /// A client's final response, until taken.
    response: Option<Fields>,
    got_response: bool,
    /// The trailers that ended the peer's side, until taken.
    trailers: Option<Fields>,
    responded: bool,
    responder: Option<Waker>,
    /// Counted among the open streams.
    open: bool,
}

impl Slot {
    fn new(recv_window: u32, send_window: u32) -> Slot {
        Slot {
            recv: VecDeque::new(),
            recv_len: 0,
            recv_end: false,
            recv_window: i64::from(recv_window),
            recv_unacked: 0,
            recv_limit: recv_window,
            fresh: false,
            counted: 0,
            reader: None,
            send_window: i64::from(send_window),
            granted: 0,
            waiting: false,
            wanted: 0,
            send_end: false,
            queued: 0,
            writer: None,
            reset: None,
            peer_reset: false,
            body_left: None,
            head: false,
            response: None,
            got_response: false,
            trailers: None,
            responded: false,
            responder: None,
            open: true,
        }
    }

    fn wake_all(&mut self) {
        for waker in [
            self.reader.take(),
            self.writer.take(),
            self.responder.take(),
        ]
        .into_iter()
        .flatten()
        {
            waker.wake();
        }
    }
}

fn park(slot: &mut Option<Waker>, cx: &Context<'_>) {
    match slot {
        Some(waker) if waker.will_wake(cx.waker()) => {}
        _ => *slot = Some(cx.waker().clone()),
    }
}

pub(crate) struct Shared {
    state: Mutex<State>,
}

impl Shared {
    pub(crate) fn lock(&self) -> MutexGuard<'_, State> {
        lock(&self.state)
    }
}

pub(crate) struct State {
    pub(crate) client: bool,
    pub(crate) config: Config,
    peer_initial_window: u32,
    /// The peer acknowledged our settings, so streams have the window they set.
    acked: bool,
    peer_max_frame: u32,
    /// The largest the connection's send window has been.
    window_peak: i64,
    peer_max_concurrent: u32,
    pub(crate) streams: HashMap<u32, Slot>,
    local_open: usize,
    remote_open: usize,
    next_id: u32,
    last_remote: u32,
    /// The connection's send window: what is assigned to streams and what is free.
    send_window: i64,
    assigned: i64,
    /// Streams waiting for connection window, served in turn.
    waiters: VecDeque<u32>,
    recv_window: i64,
    recv_unacked: u32,
    /// The connection's receive window as announced.
    recv_limit: u32,
    bdp: Option<Bdp>,
    /// DATA held by streams and not yet read.
    unread: usize,
    /// Connection window received and not given back on receipt.
    held_back: usize,
    /// The sum of the windows of the streams in use, and when the idle ones last left it.
    claimed: u64,
    surveyed: Option<tokio::time::Instant>,
    queue: VecDeque<Out>,
    /// Header blocks and RST_STREAM of streams in `queue`.
    answers: usize,
    driver: Option<Waker>,
    pub(crate) accepted: VecDeque<(u32, Fields)>,
    ready: Vec<Waker>,
    pub(crate) going_away: bool,
    peer_last: Option<u32>,
    /// The error code of the peer's GOAWAY.
    peer_goaway: Option<Reason>,
    /// The peer allows extended CONNECT (RFC 8441).
    peer_connect_protocol: bool,
    failed: Option<Error>,
    pub(crate) handles: usize,
    ping: Option<([u8; 8], bool)>,
    ping_waker: Option<Waker>,
    pings: u64,
    resets: (Instant, u32),
    /// Streams this side reset last, whose slots may be gone.
    recent_resets: VecDeque<u32>,
    scratch: Vec<u8>,
    encoder: hpack::Encoder,
    /// How the I/O lays out records it seals in place, if it does: DATA is then read into them.
    pub(crate) records: Option<RecordRoom>,
}

impl State {
    fn new(client: bool, config: Config) -> State {
        State {
            client,
            config,
            peer_initial_window: frame::DEFAULT_WINDOW,
            acked: false,
            peer_max_frame: frame::DEFAULT_MAX_FRAME_SIZE,
            window_peak: i64::from(frame::DEFAULT_WINDOW),
            peer_max_concurrent: u32::MAX,
            streams: HashMap::new(),
            local_open: 0,
            remote_open: 0,
            next_id: if client { 1 } else { 2 },
            last_remote: 0,
            send_window: i64::from(frame::DEFAULT_WINDOW),
            assigned: 0,
            waiters: VecDeque::new(),
            recv_window: i64::from(config.connection_window),
            recv_unacked: 0,
            recv_limit: config.connection_window,
            bdp: config.estimate_window.then(Bdp::default),
            unread: 0,
            held_back: 0,
            claimed: 0,
            surveyed: None,
            queue: VecDeque::new(),
            answers: 0,
            driver: None,
            accepted: VecDeque::new(),
            ready: Vec::new(),
            going_away: false,
            peer_last: None,
            peer_goaway: None,
            peer_connect_protocol: false,
            failed: None,
            handles: 1,
            ping: None,
            ping_waker: None,
            pings: 0,
            resets: (Instant::now(), 0),
            recent_resets: VecDeque::new(),
            scratch: Vec::new(),
            encoder: hpack::Encoder::default(),
            records: None,
        }
    }

    pub(crate) fn wake_driver(&mut self) {
        if let Some(waker) = self.driver.take() {
            waker.wake();
        }
    }

    fn small(&mut self, put: impl FnOnce(&mut Vec<u8>)) {
        let mut scratch = std::mem::take(&mut self.scratch);
        scratch.clear();
        put(&mut scratch);
        let mut bytes = [0u8; 17];
        bytes[..scratch.len()].copy_from_slice(&scratch);
        self.queue.push_back(Out::Small {
            bytes,
            len: scratch.len() as u8,
        });
        self.scratch = scratch;
        self.wake_driver();
    }

    /// A reply the peer asked for; a peer asking faster than it reads is refused.
    fn reply(&mut self, put: impl FnOnce(&mut Vec<u8>)) -> Result<(), Reason> {
        if self.queue.len() >= MAX_QUEUED {
            return Err(Reason::ENHANCE_YOUR_CALM);
        }
        self.small(put);
        Ok(())
    }

    pub(crate) fn failed(&self) -> Option<Error> {
        self.failed.clone()
    }

    pub(crate) fn peer_goaway(&self) -> Option<Reason> {
        self.peer_goaway
    }

    pub(crate) fn peer_connect_protocol(&self) -> bool {
        self.peer_connect_protocol
    }

    pub(crate) fn peer_initial_window(&self) -> u32 {
        self.peer_initial_window
    }

    pub(crate) fn peer_max_frame(&self) -> u32 {
        self.peer_max_frame
    }

    pub(crate) fn window_peak(&self) -> usize {
        self.window_peak as usize
    }

    pub(crate) fn peer_max_concurrent(&self) -> u32 {
        self.peer_max_concurrent
    }

    fn ours(&self, id: u32) -> bool {
        (id % 2 == 1) == self.client
    }

    /// A stream in the idle state: not yet opened by the side whose it is.
    fn idle(&self, id: u32) -> bool {
        if self.ours(id) {
            id >= self.next_id
        } else {
            id > self.last_remote
        }
    }

    pub(crate) fn fail(&mut self, error: Error) {
        if self.failed.is_none() {
            self.failed = Some(error);
        }
        for slot in self.streams.values_mut() {
            slot.wake_all();
        }
        for waker in self.ready.drain(..) {
            waker.wake();
        }
        if let Some(waker) = self.ping_waker.take() {
            waker.wake();
        }
        self.wake_driver();
    }

    fn close_if_done(&mut self, id: u32) {
        let Some(slot) = self.streams.get_mut(&id) else {
            return;
        };
        if slot.open && (slot.reset.is_some() || (slot.recv_end && slot.send_end)) {
            slot.open = false;
            self.uncount(id);
        }
        self.reclaim(id);
    }

    fn uncount(&mut self, id: u32) {
        if self.ours(id) {
            self.local_open -= 1;
            for waker in self.ready.drain(..) {
                waker.wake();
            }
        } else {
            self.remote_open -= 1;
        }
    }

    fn encode_block(&mut self, id: u32, fields: &Fields, end: bool) {
        let mut block = std::mem::take(&mut self.scratch);
        block.clear();
        fields.encode(&mut self.encoder, &mut block);
        let max = self.peer_max_frame as usize;
        let mut out = Vec::with_capacity(block.len() + HEADER_LEN * (block.len() / max + 1));
        let mut rest = &block[..];
        let mut first = true;
        loop {
            let n = rest.len().min(max);
            let last = n == rest.len();
            let mut flags = if last { frame::END_HEADERS } else { 0 };
            if first && end {
                flags |= frame::END_STREAM;
            }
            let kind = if first {
                frame::HEADERS
            } else {
                frame::CONTINUATION
            };
            Head {
                len: n as u32,
                kind,
                flags,
                stream: id,
            }
            .put(&mut out);
            out.extend_from_slice(&rest[..n]);
            rest = &rest[n..];
            first = false;
            if last {
                break;
            }
        }
        self.scratch = block;
        self.answers += 1;
        self.queue.push_back(Out::Block(out.into()));
        self.wake_driver();
    }

    pub(crate) fn poll_ready(&mut self, cx: &Context<'_>) -> Poll<Result<(), Error>> {
        if let Some(error) = self.failed() {
            return Poll::Ready(Err(error));
        }
        if self.peer_last.is_some() || self.going_away || self.next_id > frame::MAX_WINDOW {
            return Poll::Ready(Err(Error::Closed));
        }
        if (self.local_open as u64) < u64::from(self.peer_max_concurrent) {
            return Poll::Ready(Ok(()));
        }
        self.ready.push(cx.waker().clone());
        Poll::Pending
    }

    pub(crate) fn open(&mut self, fields: &Fields, end: bool) -> Result<u32, Error> {
        if let Some(error) = self.failed() {
            return Err(error);
        }
        if self.peer_last.is_some() || self.going_away || self.next_id > frame::MAX_WINDOW {
            return Err(Error::Closed);
        }
        let id = self.next_id;
        self.next_id += 2;
        let mut slot = Slot::new(self.recv_initial(), self.peer_initial_window);
        slot.send_end = end;
        slot.head = fields.get(":method") == Some(b"HEAD");
        self.streams.insert(id, slot);
        self.local_open += 1;
        self.encode_block(id, fields, end);
        Ok(id)
    }

    pub(crate) fn respond(&mut self, id: u32, fields: &Fields, end: bool) -> Result<(), Error> {
        if let Some(error) = self.failed() {
            return Err(error);
        }
        let Some(slot) = self.streams.get_mut(&id) else {
            return Err(Error::Closed);
        };
        if let Some(reason) = slot.reset {
            return Err(Error::Stream(reason));
        }
        if std::mem::replace(&mut slot.responded, true) {
            return Err(Error::Stream(Reason::INTERNAL_ERROR));
        }
        if end {
            slot.send_end = true;
        }
        self.encode_block(id, fields, end);
        self.close_if_done(id);
        Ok(())
    }

    pub(crate) fn poll_response(
        &mut self,
        id: u32,
        cx: &Context<'_>,
    ) -> Poll<Result<Fields, Error>> {
        let failed = self.failed();
        let Some(slot) = self.streams.get_mut(&id) else {
            return Poll::Ready(Err(Error::Closed));
        };
        if let Some(fields) = slot.response.take() {
            return Poll::Ready(Ok(fields));
        }
        if let Some(reason) = slot.reset {
            return Poll::Ready(Err(Error::Stream(reason)));
        }
        if let Some(error) = failed {
            return Poll::Ready(Err(error));
        }
        park(&mut slot.responder, cx);
        Poll::Pending
    }

    /// The next received data of a stream, at most `max` bytes; `None` at its end.
    pub(crate) fn poll_read(
        &mut self,
        id: u32,
        max: usize,
        cx: &Context<'_>,
    ) -> Poll<Result<Option<Bytes>, Error>> {
        let failed = self.failed();
        let Some(slot) = self.streams.get_mut(&id) else {
            return Poll::Ready(Err(Error::Closed));
        };
        if let Some(front) = slot.recv.front_mut() {
            let chunk = if front.len() <= max {
                slot.recv.pop_front().expect("a front")
            } else {
                front.split_to(max)
            };
            slot.recv_len -= chunk.len();
            self.unread -= chunk.len();
            self.release(id, chunk.len());
            return Poll::Ready(Ok(Some(chunk)));
        }
        if slot.recv_end {
            return Poll::Ready(Ok(None));
        }
        if let Some(reason) = slot.reset {
            // A reset without error after all was sent ends the stream as END_STREAM would.
            return Poll::Ready(if reason == Reason::NO_ERROR {
                Ok(None)
            } else {
                Err(Error::Stream(reason))
            });
        }
        if let Some(error) = failed {
            return Poll::Ready(Err(error));
        }
        park(&mut slot.reader, cx);
        Poll::Pending
    }

    /// Ready once the stream is gone for the peer: it reset the stream, or the connection
    /// failed. The end of its data alone is not that. Waits in place of a read.
    pub(crate) fn poll_closed(&mut self, id: u32, cx: &Context<'_>) -> Poll<()> {
        let failed = self.failed.is_some();
        let Some(slot) = self.streams.get_mut(&id) else {
            return Poll::Ready(());
        };
        if slot.reset.is_some() || failed {
            return Poll::Ready(());
        }
        park(&mut slot.reader, cx);
        Poll::Pending
    }

    /// Gives back receive window for `n` bytes the stream consumed.
    fn release(&mut self, id: u32, n: usize) {
        if n == 0 {
            return;
        }
        self.release_connection(n);
        let Some(slot) = self.streams.get_mut(&id) else {
            return;
        };
        if slot.recv_end || slot.reset.is_some() {
            return;
        }
        slot.recv_unacked += n as u32;
        if slot.recv_unacked < slot.recv_limit / self.update_divisor() {
            return;
        }
        self.survey();
        let (most, whole, claimed, acked) = (
            self.config.stream_window,
            u64::from(self.config.connection_window),
            self.claimed,
            self.acked,
        );
        let Some(slot) = self.streams.get_mut(&id) else {
            return;
        };
        let limit = slot.recv_limit;
        let free = whole.saturating_sub(claimed - u64::from(slot.counted));
        let fair = ((free / 2).min(u64::from(most)) as u32).max(MIN_WINDOW.min(most));
        // Credit given cannot be taken back: a window narrows by what is not given anew.
        // Until the peer acknowledged our settings a stream has the default window, which the
        // acknowledgement then corrects.
        if acked {
            slot.recv_limit = if fair < limit {
                limit - (limit - fair).min(slot.recv_unacked)
            } else {
                fair
            };
        }
        let counted = std::mem::replace(&mut slot.counted, slot.recv_limit);
        let increment = std::mem::take(&mut slot.recv_unacked) + slot.recv_limit - limit;
        if increment > 0 {
            slot.recv_window += i64::from(increment);
        }
        self.claimed = self.claimed - u64::from(counted) + u64::from(slot.recv_limit);
        if increment > 0 {
            self.small(|out| frame::put_window_update(out, id, increment));
        }
    }

    /// Drops from the sum of windows in use the streams that hold no unread data and got none
    /// lately: an idle stream claims nothing, so many of them leave the busy ones full windows.
    fn survey(&mut self) {
        let now = tokio::time::Instant::now();
        if self
            .surveyed
            .is_some_and(|at| now.duration_since(at) < SURVEY)
        {
            return;
        }
        self.surveyed = Some(now);
        for slot in self.streams.values_mut() {
            if !std::mem::take(&mut slot.fresh) && slot.recv_len == 0 {
                self.claimed -= u64::from(std::mem::take(&mut slot.counted));
            }
        }
    }

    /// Gives back connection window for `n` bytes consumed or dropped. With a window estimate
    /// it was given back on receipt, unless held back while streams held too much unread.
    fn release_connection(&mut self, n: usize) {
        if self.bdp.is_some() {
            let n = n.min(self.held_back);
            self.held_back -= n;
            return self.credit_connection(n);
        }
        self.credit_connection(n);
    }

    fn credit_connection(&mut self, n: usize) {
        self.recv_unacked += n as u32;
        // Half the window at a time while there is plenty, and sooner once what is left of it
        // is less than what waits to be given back: unread streams may hold most of it.
        if self.recv_unacked >= self.recv_limit / self.update_divisor()
            || i64::from(self.recv_unacked) >= self.recv_window.max(i64::from(MIN_WINDOW))
        {
            let increment = std::mem::take(&mut self.recv_unacked);
            self.recv_window += i64::from(increment);
            self.small(|out| frame::put_window_update(out, 0, increment));
        }
    }

    /// Window is given back once this part of it is used: grpc-go waits for a quarter.
    fn update_divisor(&self) -> u32 {
        if self.bdp.is_some() { 4 } else { 2 }
    }

    /// Counts DATA received towards a window estimate, and starts one with a PING if none is
    /// in flight, giving back the connection's window first as grpc-go does.
    fn on_data_received(&mut self, n: u32) {
        if self.bdp.is_none() {
            // With less of the window left, what waits to be given back may be due now: when the
            // rest of it goes to streams nobody reads, no later read would give it back.
            self.credit_connection(0);
            return;
        }
        // grpc-go gives back the connection's window on receipt, so a stream nobody reads
        // holds back no other; `connection_window` still bounds what all of them hold.
        if self.unread < self.config.connection_window as usize {
            self.credit_connection(n as usize);
        } else {
            self.held_back += n as usize;
            self.credit_connection(0);
        }
        let Some(bdp) = &mut self.bdp else {
            return;
        };
        if self.config.stream_window >= BDP_LIMIT {
            return;
        }
        if let Some(sample) = &mut bdp.sample {
            *sample = sample.saturating_add(n);
            return;
        }
        bdp.sample = Some(n);
        bdp.sent_at = Some(Instant::now());
        bdp.samples += 1;
        let increment = std::mem::take(&mut self.recv_unacked);
        if increment > 0 {
            self.recv_window += i64::from(increment);
            self.small(|out| frame::put_window_update(out, 0, increment));
        }
        self.small(|out| frame::put_ping(out, false, BDP_PING));
    }

    /// Ends a window estimate on the PING's acknowledgement and grows both windows to twice
    /// what arrived in the round trip if it filled most of them and was the fastest yet.
    fn on_bdp_pong(&mut self) {
        let window = self.config.stream_window;
        let Some(bdp) = &mut self.bdp else {
            return;
        };
        let (Some(sample), Some(sent_at)) = (bdp.sample.take(), bdp.sent_at.take()) else {
            return;
        };
        let rtt = sent_at.elapsed().as_secs_f64();
        if bdp.samples < 10 {
            bdp.rtt += (rtt - bdp.rtt) / bdp.samples as f64;
        } else {
            bdp.rtt += (rtt - bdp.rtt) * BDP_ALPHA;
        }
        let bandwidth = f64::from(sample) / (bdp.rtt * 1.5);
        if bandwidth > bdp.bandwidth {
            bdp.bandwidth = bandwidth;
        }
        if f64::from(sample) < BDP_BETA * f64::from(window)
            || bandwidth != bdp.bandwidth
            || window >= BDP_LIMIT
        {
            return;
        }
        let grown = sample.saturating_mul(2).min(BDP_LIMIT);
        if grown <= window {
            return;
        }
        let delta = grown - window;
        self.config.stream_window = grown;
        // The peer widens open streams by the change when it takes the SETTINGS (RFC 9113,
        // section 6.9.2); before our first SETTINGS is acknowledged the ack applies it all.
        if self.acked {
            for slot in self.streams.values_mut() {
                slot.recv_window += i64::from(delta);
                slot.recv_limit += delta;
            }
        }
        let increment = grown.saturating_sub(self.recv_limit);
        self.recv_limit = self.recv_limit.max(grown);
        if increment > 0 {
            self.recv_window += i64::from(increment);
            self.small(|out| frame::put_window_update(out, 0, increment));
        }
        self.small(|out| {
            Settings {
                initial_window_size: Some(grown),
                ..Default::default()
            }
            .put(out)
        });
    }

    /// Queues as much of `data` as the windows allow; ready once all of it is queued, and
    /// END_STREAM with its last byte if `end`.
    pub(crate) fn poll_send(
        &mut self,
        id: u32,
        data: &mut Bytes,
        end: bool,
        cx: &Context<'_>,
    ) -> Poll<Result<(), Error>> {
        loop {
            if let Some(error) = self.failed() {
                return Poll::Ready(Err(error));
            }
            // Free connection window goes straight to a writer only while no stream waits for
            // its turn; otherwise a writer polled first, as one on the driver's own thread is,
            // would take every update and starve the rest.
            let free = if self.waiters.is_empty() {
                (self.send_window - self.assigned).max(0)
            } else {
                0
            };
            let max_frame = self.peer_max_frame as usize;
            let Some(slot) = self.streams.get_mut(&id) else {
                return Poll::Ready(Err(Error::Closed));
            };
            if let Some(reason) = slot.reset {
                return Poll::Ready(Err(Error::Stream(reason)));
            }
            if data.is_empty() && (!end || slot.send_end) {
                return Poll::Ready(Ok(()));
            }
            if slot.send_end {
                return Poll::Ready(Err(Error::Closed));
            }
            if data.is_empty() {
                slot.send_end = true;
                let head = Head {
                    len: 0,
                    kind: frame::DATA,
                    flags: frame::END_STREAM,
                    stream: id,
                }
                .encode();
                self.queue.push_back(Out::Data {
                    head,
                    payload: Bytes::new(),
                    stream: id,
                });
                self.close_if_done(id);
                self.wake_driver();
                return Poll::Ready(Ok(()));
            }
            if slot.queued >= SEND_BUFFER || slot.send_window <= 0 {
                park(&mut slot.writer, cx);
                return Poll::Pending;
            }
            let credit = slot.granted + free;
            if credit <= 0 {
                slot.wanted = data.len();
                if !std::mem::replace(&mut slot.waiting, true) {
                    self.waiters.push_back(id);
                }
                park(&mut slot.writer, cx);
                return Poll::Pending;
            }
            let n = data
                .len()
                .min(slot.send_window.min(credit) as usize)
                .min(max_frame);
            let from_grant = (n as i64).min(slot.granted);
            slot.granted -= from_grant;
            self.assigned -= from_grant;
            let payload = data.split_to(n);
            let last = end && data.is_empty();
            slot.send_window -= n as i64;
            slot.queued += n;
            if last {
                slot.send_end = true;
            }
            let flags = if last { frame::END_STREAM } else { 0 };
            let head = Head {
                len: n as u32,
                kind: frame::DATA,
                flags,
                stream: id,
            }
            .encode();
            self.send_window -= n as i64;
            self.queue.push_back(Out::Data {
                head,
                payload,
                stream: id,
            });
            if last {
                self.close_if_done(id);
            }
            self.wake_driver();
            if data.is_empty() {
                // What was assigned for more than this write is not held while the stream idles.
                self.reclaim(id);
                return Poll::Ready(Ok(()));
            }
        }
    }

    /// Queues what is left of `data`, then `trailers` with END_STREAM.
    pub(crate) fn poll_trailers(
        &mut self,
        id: u32,
        data: &mut Bytes,
        trailers: &Fields,
        cx: &Context<'_>,
    ) -> Poll<Result<(), Error>> {
        ready!(self.poll_send(id, data, false, cx))?;
        let Some(slot) = self.streams.get_mut(&id) else {
            return Poll::Ready(Err(Error::Closed));
        };
        if let Some(reason) = slot.reset {
            return Poll::Ready(Err(Error::Stream(reason)));
        }
        if std::mem::replace(&mut slot.send_end, true) {
            return Poll::Ready(Ok(()));
        }
        self.encode_block(id, trailers, true);
        self.close_if_done(id);
        Poll::Ready(Ok(()))
    }

    /// The trailers the peer ended its side with, once it has.
    pub(crate) fn take_trailers(&mut self, id: u32) -> Option<Fields> {
        self.streams.get_mut(&id)?.trailers.take()
    }

    /// Takes up to `want` bytes of the stream's and the connection's send windows for frames
    /// queued later by `push_records`; ready once the stream's window has `stream` bytes free
    /// and the connection's `alone` while no other stream waits for it, `least` otherwise, as
    /// `poll_send` waits for any.
    #[allow(
        clippy::too_many_arguments,
        reason = "each argument is a distinct piece of per-call state; a bundling struct would only restate them"
    )]
    pub(crate) fn poll_reserve(
        &mut self,
        id: u32,
        want: usize,
        stream: usize,
        alone: usize,
        least: usize,
        cx: &Context<'_>,
    ) -> Poll<Result<usize, Error>> {
        if let Some(error) = self.failed() {
            return Poll::Ready(Err(error));
        }
        let free = if self.waiters.is_empty() {
            (self.send_window - self.assigned).max(0)
        } else {
            0
        };
        let Some(slot) = self.streams.get_mut(&id) else {
            return Poll::Ready(Err(Error::Closed));
        };
        if let Some(reason) = slot.reset {
            return Poll::Ready(Err(Error::Stream(reason)));
        }
        if slot.send_end {
            return Poll::Ready(Err(Error::Closed));
        }
        let least = least as i64;
        if slot.queued >= SEND_BUFFER || slot.send_window < least.max(stream as i64) {
            park(&mut slot.writer, cx);
            return Poll::Pending;
        }
        let credit = slot.granted + free;
        // Streams that wait together share what comes free, and each waiting for more than a
        // little of it could hold a share the others need.
        let others = self.waiters.iter().any(|&waiter| waiter != id);
        if credit
            < if others {
                least
            } else {
                least.max(alone as i64)
            }
        {
            slot.wanted = want;
            if !std::mem::replace(&mut slot.waiting, true) {
                self.waiters.push_back(id);
            }
            park(&mut slot.writer, cx);
            return Poll::Pending;
        }
        let n = (want as i64).min(slot.send_window).min(credit);
        let from_grant = n.min(slot.granted);
        slot.granted -= from_grant;
        self.assigned -= from_grant;
        slot.send_window -= n;
        self.send_window -= n;
        Poll::Ready(Ok(n as usize))
    }

    /// Gives back window `poll_reserve` took and no frame used.
    pub(crate) fn unreserve(&mut self, id: u32, n: usize) {
        if n == 0 {
            return;
        }
        self.send_window += n as i64;
        if let Some(slot) = self.streams.get_mut(&id) {
            slot.send_window += n as i64;
        }
        self.distribute();
    }

    /// Queues frames laid out by [`crate::frames::Frames`] in the window reserved for them:
    /// `len` of it used, `unused` given back.
    pub(crate) fn push_records(
        &mut self,
        id: u32,
        buf: Buf,
        records: Vec<std::ops::Range<usize>>,
        len: usize,
        unused: usize,
    ) -> Result<(), Error> {
        self.unreserve(id, unused);
        if let Some(error) = self.failed() {
            return Err(error);
        }
        let slot = match self.streams.get_mut(&id) {
            Some(slot) if slot.reset.is_none() && !slot.send_end => slot,
            Some(Slot {
                reset: Some(reason),
                ..
            }) => {
                let reason = *reason;
                self.unreserve(id, len);
                return Err(Error::Stream(reason));
            }
            _ => {
                self.unreserve(id, len);
                return Err(Error::Closed);
            }
        };
        slot.queued += len;
        self.queue.push_back(Out::Records {
            buf: Some(buf),
            records,
            stream: id,
            len,
        });
        self.wake_driver();
        self.reclaim(id);
        Ok(())
    }

    /// Assigns free connection window to waiting streams in turn: an equal share each, or a
    /// frame's worth if that is more, but no more than a stream waits to send and its own window
    /// takes. Modelled in formal/tla/H2Windows.tla.
    fn distribute(&mut self) {
        let mut free = self.send_window - self.assigned;
        while free > 0 {
            let Some(id) = self.waiters.pop_front() else {
                break;
            };
            let share = (free / (self.waiters.len() as i64 + 1))
                .max(i64::from(self.peer_max_frame))
                .min(free);
            let Some(slot) = self.streams.get_mut(&id) else {
                continue;
            };
            slot.waiting = false;
            if slot.reset.is_some() || slot.send_end {
                continue;
            }
            // More than its own window takes would stay with the stream while the others wait.
            let share = share
                .min(slot.wanted.max(1) as i64)
                .min((slot.send_window - slot.granted).max(0));
            slot.granted += share;
            self.assigned += share;
            free -= share;
            if let Some(waker) = slot.writer.take() {
                waker.wake();
            }
        }
    }

    /// Gives a stream's unused connection window back to the others.
    fn reclaim(&mut self, id: u32) {
        let Some(slot) = self.streams.get_mut(&id) else {
            return;
        };
        let granted = std::mem::take(&mut slot.granted);
        if granted > 0 {
            self.assigned -= granted;
            self.distribute();
        }
    }

    /// Resets a stream from this side.
    pub(crate) fn reset(&mut self, id: u32, reason: Reason) {
        let Some(slot) = self.streams.get_mut(&id) else {
            return;
        };
        if slot.reset.is_some() || (slot.recv_end && slot.send_end) {
            return;
        }
        slot.reset = Some(reason);
        slot.wake_all();
        let peer_ended = slot.recv_end;
        self.answers += 1;
        self.small(|out| frame::put_rst_stream(out, id, reason));
        if !peer_ended {
            self.remember_reset(id);
        }
        self.close_if_done(id);
    }

    /// The stream's handle is gone: an unfinished stream is cancelled and what it did not read
    /// is credited back to the connection.
    pub(crate) fn drop_stream(&mut self, id: u32) {
        self.reset(id, Reason::CANCEL);
        self.reclaim(id);
        if let Some(slot) = self.streams.remove(&id) {
            self.claimed -= u64::from(slot.counted);
            if slot.open {
                self.uncount(id);
            }
            self.unread -= slot.recv_len;
            self.release_connection(slot.recv_len);
        }
        self.wake_driver();
    }

    pub(crate) fn poll_ping(&mut self, cx: &Context<'_>) -> Poll<Result<(), Error>> {
        if let Some(error) = self.failed() {
            return Poll::Ready(Err(error));
        }
        match self.ping {
            Some((_, true)) => {
                self.ping = None;
                return Poll::Ready(Ok(()));
            }
            Some((_, false)) => {}
            None => {
                self.pings += 1;
                let opaque = self.pings.to_be_bytes();
                self.ping = Some((opaque, false));
                self.small(|out| frame::put_ping(out, false, opaque));
            }
        }
        park(&mut self.ping_waker, cx);
        Poll::Pending
    }

    pub(crate) fn shutdown(&mut self) {
        if !std::mem::replace(&mut self.going_away, true) {
            let last = self.last_remote;
            self.small(|out| frame::put_goaway(out, last, Reason::NO_ERROR));
            for waker in self.ready.drain(..) {
                waker.wake();
            }
        }
    }

    /// A new stream's receive window: until the peer acknowledges our settings, it may send as
    /// much as the default allows (RFC 9113, section 6.9.2).
    fn recv_initial(&self) -> u32 {
        if self.acked {
            self.initial_window()
        } else {
            frame::DEFAULT_WINDOW
        }
    }

    /// The window a stream starts with (SETTINGS_INITIAL_WINDOW_SIZE).
    fn initial_window(&self) -> u32 {
        self.config.stream_window
    }

    fn on_settings_ack(&mut self) {
        if std::mem::replace(&mut self.acked, true) {
            return;
        }
        let delta = i64::from(self.initial_window()) - i64::from(frame::DEFAULT_WINDOW);
        for slot in self.streams.values_mut() {
            slot.recv_window += delta;
            slot.recv_limit = (i64::from(slot.recv_limit) + delta) as u32;
        }
    }

    fn on_settings(&mut self, settings: Settings) -> Result<(), Reason> {
        if let Some(window) = settings.initial_window_size {
            let delta = i64::from(window) - i64::from(self.peer_initial_window);
            for slot in self.streams.values_mut() {
                slot.send_window += delta;
                if slot.send_window > i64::from(frame::MAX_WINDOW) {
                    return Err(Reason::FLOW_CONTROL_ERROR);
                }
                if delta > 0
                    && let Some(waker) = slot.writer.take()
                {
                    waker.wake();
                }
            }
            self.peer_initial_window = window;
        }
        if let Some(enabled) = settings.enable_connect_protocol {
            self.peer_connect_protocol = enabled == 1;
        }
        if let Some(size) = settings.max_frame_size {
            self.peer_max_frame = size;
        }
        if let Some(size) = settings.header_table_size {
            self.encoder.set_max_table_size(size);
        }
        if let Some(max) = settings.max_concurrent_streams {
            self.peer_max_concurrent = max;
            for waker in self.ready.drain(..) {
                waker.wake();
            }
        }
        self.reply(frame::put_settings_ack)
    }

    fn on_window_update(&mut self, id: u32, increment: u32) -> Result<(), Reason> {
        if id == 0 {
            if increment == 0 {
                return Err(Reason::PROTOCOL_ERROR);
            }
            self.send_window += i64::from(increment);
            if self.send_window > i64::from(frame::MAX_WINDOW) {
                return Err(Reason::FLOW_CONTROL_ERROR);
            }
            self.window_peak = self.window_peak.max(self.send_window);
            self.distribute();
            return Ok(());
        }
        if self.idle(id) {
            return Err(Reason::PROTOCOL_ERROR);
        }
        let Some(slot) = self.streams.get_mut(&id) else {
            return Ok(());
        };
        if increment == 0 {
            self.reset(id, Reason::PROTOCOL_ERROR);
            return Ok(());
        }
        slot.send_window += i64::from(increment);
        if slot.send_window > i64::from(frame::MAX_WINDOW) {
            self.reset(id, Reason::FLOW_CONTROL_ERROR);
        } else if let Some(waker) = slot.writer.take() {
            waker.wake();
        }
        Ok(())
    }

    fn on_reset(&mut self, id: u32, reason: Reason) -> Result<(), Reason> {
        if self.idle(id) {
            return Err(Reason::PROTOCOL_ERROR);
        }
        if !self.ours(id) {
            let now = Instant::now();
            if now.duration_since(self.resets.0) > Duration::from_secs(1) {
                self.resets = (now, 0);
            }
            self.resets.1 += 1;
            if self.resets.1 > MAX_RESETS_PER_SECOND {
                return Err(Reason::ENHANCE_YOUR_CALM);
            }
        }
        if let Some(slot) = self.streams.get_mut(&id)
            && slot.reset.is_none()
        {
            slot.reset = Some(reason);
            slot.peer_reset = true;
            slot.wake_all();
            self.close_if_done(id);
        }
        Ok(())
    }

    fn on_goaway(&mut self, last: u32, reason: Reason) {
        self.peer_last = Some(last);
        self.peer_goaway = Some(reason);
        let refused: Vec<u32> = self
            .streams
            .keys()
            .copied()
            .filter(|&id| self.ours(id) && id > last)
            .collect();
        for id in refused {
            if let Some(slot) = self.streams.get_mut(&id) {
                slot.reset = Some(Reason::REFUSED_STREAM);
                slot.wake_all();
            }
            self.close_if_done(id);
        }
        for waker in self.ready.drain(..) {
            waker.wake();
        }
    }

    fn on_pong(&mut self, opaque: [u8; 8]) {
        if opaque == BDP_PING {
            return self.on_bdp_pong();
        }
        if let Some((sent, acked)) = &mut self.ping
            && *sent == opaque
        {
            *acked = true;
            if let Some(waker) = self.ping_waker.take() {
                waker.wake();
            }
        }
    }

    /// A header block received; `malformed` when its frame already made it a stream error.
    fn on_headers(
        &mut self,
        id: u32,
        fields: Fields,
        end: bool,
        malformed: bool,
    ) -> Result<(), Reason> {
        if self.client {
            // A server opens no streams: push is off.
            if !self.ours(id) || self.idle(id) {
                return Err(Reason::PROTOCOL_ERROR);
            }
            let Some(slot) = self.streams.get_mut(&id) else {
                return Ok(());
            };
            if slot.reset.is_some() || slot.recv_end {
                return self.on_closed(id);
            }
            if !slot.got_response {
                if malformed || !fields::well_formed(&fields, Kind::Response) {
                    self.reset(id, Reason::PROTOCOL_ERROR);
                    return Ok(());
                }
                let status = fields.status().unwrap_or(0);
                if (100..200).contains(&status) {
                    // Informational responses precede the final one; 101 has no place in HTTP/2.
                    if end || status == 101 {
                        self.reset(id, Reason::PROTOCOL_ERROR);
                    }
                    return Ok(());
                }
                // RFC 9110, section 8.6: these responses have no content whatever their length says.
                if !slot.head && status != 204 && status != 304 {
                    slot.body_left = fields::content_length(&fields);
                }
                if end && slot.body_left.is_some_and(|left| left > 0) {
                    self.reset(id, Reason::PROTOCOL_ERROR);
                    return Ok(());
                }
                slot.got_response = true;
                slot.response = Some(fields);
                if let Some(waker) = slot.responder.take() {
                    waker.wake();
                }
            } else if !end
                || malformed
                || !fields::well_formed(&fields, Kind::Trailers)
                || slot.body_left.is_some_and(|left| left > 0)
            {
                self.reset(id, Reason::PROTOCOL_ERROR);
                return Ok(());
            } else {
                slot.trailers = Some(fields);
            }
            if end {
                self.end_recv(id);
            }
            return Ok(());
        }
        if self.ours(id) {
            return Err(Reason::PROTOCOL_ERROR);
        }
        if id > self.last_remote {
            self.last_remote = id;
            if self.going_away || self.remote_open >= self.config.max_concurrent_streams as usize {
                return self.refuse(id, Reason::REFUSED_STREAM, end);
            }
            let body_left = fields::content_length(&fields);
            if malformed
                || !fields::well_formed(&fields, Kind::Request)
                || (end && body_left.is_some_and(|left| left > 0))
            {
                return self.refuse(id, Reason::PROTOCOL_ERROR, end);
            }
            let mut slot = Slot::new(self.recv_initial(), self.peer_initial_window);
            slot.recv_end = end;
            slot.body_left = body_left;
            self.streams.insert(id, slot);
            self.remote_open += 1;
            self.accepted.push_back((id, fields));
            return Ok(());
        }
        let Some(slot) = self.streams.get_mut(&id) else {
            if self.recent_resets.contains(&id) {
                return Ok(());
            }
            // Below a stream opened before: a closed one, or a new one out of order (RFC 9113,
            // section 5.1.1).
            return Err(Reason::PROTOCOL_ERROR);
        };
        if slot.reset.is_some() || slot.recv_end {
            return self.on_closed(id);
        }
        if !end
            || malformed
            || !fields::well_formed(&fields, Kind::Trailers)
            || slot.body_left.is_some_and(|left| left > 0)
        {
            self.reset(id, Reason::PROTOCOL_ERROR);
        } else {
            slot.trailers = Some(fields);
            self.end_recv(id);
        }
        Ok(())
    }

    /// A frame other than PRIORITY on a stream that has a slot and that the peer ended or
    /// reset, or that this side reset (RFC 9113, section 5.1).
    fn on_closed(&mut self, id: u32) -> Result<(), Reason> {
        let Some(slot) = self.streams.get(&id) else {
            return Ok(());
        };
        match slot.reset {
            // Sent before our RST_STREAM reached the peer.
            Some(_) if !slot.peer_reset => Ok(()),
            Some(_) => self.reply(|out| frame::put_rst_stream(out, id, Reason::STREAM_CLOSED)),
            None if slot.send_end => Err(Reason::STREAM_CLOSED),
            None => {
                self.reset(id, Reason::STREAM_CLOSED);
                Ok(())
            }
        }
    }

    /// RST_STREAM for a stream the peer opened and that gets no slot; frames the peer sent
    /// before it learns of it are then ignored.
    fn refuse(&mut self, id: u32, reason: Reason, peer_ended: bool) -> Result<(), Reason> {
        self.reply(|out| frame::put_rst_stream(out, id, reason))?;
        if !peer_ended {
            self.remember_reset(id);
        }
        Ok(())
    }

    fn remember_reset(&mut self, id: u32) {
        if self.recent_resets.len() == RECENT_RESETS {
            self.recent_resets.pop_front();
        }
        self.recent_resets.push_back(id);
    }

    fn end_recv(&mut self, id: u32) {
        if let Some(slot) = self.streams.get_mut(&id) {
            slot.recv_end = true;
            if let Some(waker) = slot.reader.take() {
                waker.wake();
            }
        }
        self.close_if_done(id);
    }
}

struct Block {
    stream: u32,
    end: bool,
    malformed: bool,
    data: Vec<u8>,
    frames: u32,
}

/// Does a connection's I/O; whoever polls it drives the connection.
pub(crate) struct Driver<T> {
    io: T,
    pub(crate) shared: Arc<Shared>,
    decoder: hpack::Decoder,
    /// Bytes of the client preface still to be read, on a server.
    preface: usize,
    started: bool,
    head: [u8; HEADER_LEN],
    head_len: usize,
    current: Option<Head>,
    need: usize,
    segments: Vec<Bytes>,
    /// Where the data of a read batch lies in it.
    ranges: Vec<std::ops::Range<usize>>,
    /// The read batches still alive.
    batches: Arc<AtomicUsize>,
    block: Option<Block>,
    scratch: Vec<u8>,
    empty_data: u32,
    sending: VecDeque<Out>,
    /// Bytes of the front of `sending` already written.
    offset: usize,
    unflushed: bool,
    written: Vec<(u32, usize)>,
    vectored: bool,
    /// The I/O seals queued records in place; until it refuses to.
    records: bool,
    stage: Vec<u8>,
    eof: bool,
    closing: Option<Result<(), Error>>,
    /// Done, its write side shut once `.1`: what the peer still sends is read and dropped.
    linger: Option<(Pin<Box<tokio::time::Sleep>>, bool)>,
}

impl<T: crate::Io> Driver<T> {
    pub(crate) fn new(mut io: T, client: bool, mut config: Config) -> Driver<T> {
        config.max_frame_size = config
            .max_frame_size
            .clamp(frame::DEFAULT_MAX_FRAME_SIZE, frame::MAX_MAX_FRAME_SIZE);
        config.stream_window = config.stream_window.min(frame::MAX_WINDOW);
        config.connection_window = config
            .connection_window
            .clamp(frame::DEFAULT_WINDOW, frame::MAX_WINDOW);
        if config.estimate_window {
            config.stream_window = frame::DEFAULT_WINDOW;
        }
        let mut state = State::new(client, config);
        if config.estimate_window {
            state.recv_window = i64::from(frame::DEFAULT_WINDOW);
            state.recv_limit = frame::DEFAULT_WINDOW;
        }
        state.records = io.record_room();
        let records = state.records.is_some();
        let mut first = Vec::new();
        if client {
            first.extend_from_slice(frame::PREFACE);
        }
        if !config.settings_written {
            Settings {
                enable_push: client.then_some(0),
                max_concurrent_streams: (!client
                    && config.announce_max_concurrent_streams
                    && config.max_concurrent_streams < u32::MAX)
                    .then_some(config.max_concurrent_streams),
                initial_window_size: Some(state.initial_window()),
                max_frame_size: Some(config.max_frame_size),
                max_header_list_size: Some(config.max_header_list_size),
                ..Default::default()
            }
            .put(&mut first);
        }
        let increment = state.recv_limit - frame::DEFAULT_WINDOW;
        if increment > 0 {
            frame::put_window_update(&mut first, 0, increment);
        }
        if !first.is_empty() {
            state.queue.push_back(Out::Block(first.into()));
        }
        let vectored = io.is_write_vectored();
        Driver {
            io,
            shared: Arc::new(Shared {
                state: Mutex::new(state),
            }),
            decoder: hpack::Decoder::default(),
            preface: if client { 0 } else { frame::PREFACE.len() },
            started: false,
            head: [0; HEADER_LEN],
            head_len: 0,
            current: None,
            need: 0,
            segments: Vec::new(),
            ranges: Vec::new(),
            batches: Arc::default(),
            block: None,
            scratch: Vec::new(),
            empty_data: 0,
            sending: VecDeque::new(),
            offset: 0,
            unflushed: false,
            written: Vec::new(),
            vectored,
            records,
            stage: Vec::new(),
            eof: false,
            closing: None,
            linger: None,
        }
    }

    /// Reads and writes until both would block; ready when the connection is over.
    pub(crate) fn poll_drive(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), Error>> {
        {
            let mut state = self.shared.lock();
            park(&mut state.driver, cx);
        }
        if self.linger.is_some() {
            return self.poll_linger(cx);
        }
        // A busy connection yields now and then to the other tasks of its thread.
        for _ in 0..32 {
            let mut progress = false;
            // Answers to streams, like replies, are only written as fast as the peer reads; the
            // peer's frames wait while those not yet written pile up.
            let held = self.shared.lock().answers >= MAX_QUEUED;
            if !self.eof && self.closing.is_none() && !held {
                match self.poll_read_batch(cx) {
                    Poll::Ready(Ok(())) => progress = true,
                    Poll::Ready(Err(error)) => return Poll::Ready(Err(self.end(error))),
                    Poll::Pending => {}
                }
            }
            if let Poll::Ready(Err(error)) = self.poll_write(cx) {
                return Poll::Ready(Err(self.end(error)));
            }
            if held && self.shared.lock().answers < MAX_QUEUED {
                progress = true;
            }
            if let Some(result) = self.done() {
                if result.is_ok() && !self.eof {
                    self.linger = Some((Box::pin(tokio::time::sleep(LINGER)), false));
                    return self.poll_linger(cx);
                }
                return Poll::Ready(result);
            }
            if !progress {
                return Poll::Pending;
            }
        }
        cx.waker().wake_by_ref();
        Poll::Pending
    }

    /// Closing with the peer's frames unread, or with more of them on the way, makes the kernel
    /// reset the connection, and a reset drops what the peer received and has not read yet.
    fn poll_linger(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), Error>> {
        let (timer, shut) = self.linger.as_mut().expect("lingering");
        if timer.as_mut().poll(cx).is_ready() {
            return Poll::Ready(Ok(()));
        }
        if !*shut {
            if Pin::new(&mut self.io).poll_shutdown(cx).is_pending() {
                return Poll::Pending;
            }
            *shut = true;
        }
        let mut scratch = [0; 4096];
        for _ in 0..32 {
            let mut buf = ReadBuf::new(&mut scratch);
            match Pin::new(&mut self.io).poll_read(cx, &mut buf) {
                Poll::Ready(Ok(())) if !buf.filled().is_empty() => {}
                Poll::Ready(_) => return Poll::Ready(Ok(())),
                Poll::Pending => return Poll::Pending,
            }
        }
        cx.waker().wake_by_ref();
        Poll::Pending
    }

    fn end(&mut self, error: Error) -> Error {
        self.shared.lock().fail(error.clone());
        self.closing = Some(Err(error.clone()));
        error
    }

    fn done(&mut self) -> Option<Result<(), Error>> {
        let mut state = self.shared.lock();
        let flushed = self.sending.is_empty() && state.queue.is_empty() && !self.unflushed;
        if let Some(result) = &self.closing {
            return flushed.then(|| result.clone());
        }
        if self.eof {
            state.fail(Error::Closed);
            return Some(Ok(()));
        }
        let idle = state.streams.is_empty() && state.accepted.is_empty() && flushed;
        let finished =
            state.going_away || (state.client && (state.handles == 0 || state.peer_last.is_some()));
        (idle && finished).then_some(Ok(()))
    }

    /// A connection error of ours: GOAWAY, then the connection ends once it is written.
    fn abort(&mut self, reason: Reason) {
        let mut state = self.shared.lock();
        let last = state.last_remote;
        state.small(|out| frame::put_goaway(out, last, reason));
        state.fail(Error::Connection(reason));
        self.closing = Some(Err(Error::Connection(reason)));
    }

    fn poll_read_batch(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), Error>> {
        let mut chunk = chunks().get();
        let data = chunk.spare_mut();
        let mut filled = 0;
        let mut failure = None;
        self.ranges.clear();
        while filled < data.len() {
            let first = self.ranges.len();
            let read = match self
                .io
                .poll_read_ranges(cx, &mut data[filled..], &mut self.ranges)
            {
                Some(read) => read,
                None => {
                    let mut buf = ReadBuf::new(&mut data[filled..]);
                    match Pin::new(&mut self.io).poll_read(cx, &mut buf) {
                        Poll::Ready(Ok(())) => {
                            let n = buf.filled().len();
                            if n > 0 {
                                self.ranges.push(0..n);
                            }
                            Poll::Ready(Ok(n))
                        }
                        Poll::Ready(Err(error)) => Poll::Ready(Err(error)),
                        Poll::Pending => Poll::Pending,
                    }
                }
            };
            match read {
                Poll::Ready(Ok(0)) => {
                    self.eof = true;
                    break;
                }
                Poll::Ready(Ok(n)) => {
                    for range in &mut self.ranges[first..] {
                        *range = range.start + filled..range.end + filled;
                    }
                    filled += n;
                }
                Poll::Ready(Err(error)) => {
                    failure = Some(Error::Io(error.kind()));
                    break;
                }
                Poll::Pending => break,
            }
        }
        if filled > 0 {
            chunk.commit(filled);
            self.batches.fetch_add(1, Ordering::Relaxed);
            let batch = Bytes::from_owner(Chunk(chunk, Arc::clone(&self.batches)));
            let ranges = std::mem::take(&mut self.ranges);
            for range in &ranges {
                if let Err(reason) = self.feed(batch.slice(range.clone())) {
                    self.abort(reason);
                    break;
                }
            }
            self.ranges = ranges;
        }
        match failure {
            Some(error) => Poll::Ready(Err(error)),
            None if filled > 0 || self.eof => Poll::Ready(Ok(())),
            None => Poll::Pending,
        }
    }

    fn feed(&mut self, mut input: Bytes) -> Result<(), Reason> {
        let shared = Arc::clone(&self.shared);
        let mut state = shared.lock();
        loop {
            if self.preface > 0 {
                let n = self.preface.min(input.len());
                if n == 0 {
                    return Ok(());
                }
                let at = frame::PREFACE.len() - self.preface;
                if input[..n] != frame::PREFACE[at..at + n] {
                    return Err(Reason::PROTOCOL_ERROR);
                }
                input.advance(n);
                self.preface -= n;
                continue;
            }
            if self.current.is_none() {
                if input.is_empty() {
                    return Ok(());
                }
                let n = (HEADER_LEN - self.head_len).min(input.len());
                self.head[self.head_len..self.head_len + n].copy_from_slice(&input[..n]);
                input.advance(n);
                self.head_len += n;
                if self.head_len < HEADER_LEN {
                    return Ok(());
                }
                self.head_len = 0;
                let head = Head::parse(&self.head);
                if head.len > state.config.max_frame_size {
                    return Err(Reason::FRAME_SIZE_ERROR);
                }
                self.current = Some(head);
                self.need = head.len as usize;
            }
            let n = self.need.min(input.len());
            if n > 0 {
                self.segments.push(input.split_to(n));
                self.need -= n;
            }
            if self.need > 0 {
                return Ok(());
            }
            let head = self.current.take().expect("a frame in progress");
            let segments = std::mem::take(&mut self.segments);
            let result = self.frame(&mut state, head, &segments);
            self.segments = segments;
            self.segments.clear();
            result?;
        }
    }

    fn frame(&mut self, state: &mut State, head: Head, segments: &[Bytes]) -> Result<(), Reason> {
        if !self.started {
            if head.kind != frame::SETTINGS || head.flags & frame::ACK != 0 {
                return Err(Reason::PROTOCOL_ERROR);
            }
            self.started = true;
        }
        if let Some(block) = &self.block
            && (head.kind != frame::CONTINUATION || head.stream != block.stream)
        {
            return Err(Reason::PROTOCOL_ERROR);
        }
        if head.kind == frame::DATA {
            return self.data(state, head, segments);
        }
        let payload = contiguous(segments, &mut self.scratch);
        match head.kind {
            frame::HEADERS => {
                if head.stream == 0 {
                    return Err(Reason::PROTOCOL_ERROR);
                }
                let range = frame::content(frame::HEADERS, head.flags, payload)?;
                if range.len() > state.config.max_header_list_size as usize {
                    return Err(Reason::ENHANCE_YOUR_CALM);
                }
                // A stream that depends on itself is a stream error (RFC 9113, section 5.3.1).
                let malformed = head.flags & frame::PRIORITY_FLAG != 0
                    && frame::dependency(&payload[range.start - 5..]) == head.stream;
                self.block = Some(Block {
                    stream: head.stream,
                    end: head.flags & frame::END_STREAM != 0,
                    malformed,
                    data: payload[range].to_vec(),
                    frames: 0,
                });
                if head.flags & frame::END_HEADERS != 0 {
                    return self.end_block(state);
                }
                Ok(())
            }
            frame::CONTINUATION => {
                let Some(block) = &mut self.block else {
                    return Err(Reason::PROTOCOL_ERROR);
                };
                block.frames += 1;
                if block.frames > MAX_CONTINUATIONS
                    || block.data.len() + payload.len() > state.config.max_header_list_size as usize
                {
                    return Err(Reason::ENHANCE_YOUR_CALM);
                }
                block.data.extend_from_slice(payload);
                if head.flags & frame::END_HEADERS != 0 {
                    return self.end_block(state);
                }
                Ok(())
            }
            frame::PRIORITY => {
                if head.stream == 0 {
                    return Err(Reason::PROTOCOL_ERROR);
                }
                let id = head.stream;
                if head.len != 5 {
                    state.reply(|out| frame::put_rst_stream(out, id, Reason::FRAME_SIZE_ERROR))?;
                } else if frame::dependency(payload) == id {
                    state.reply(|out| frame::put_rst_stream(out, id, Reason::PROTOCOL_ERROR))?;
                }
                Ok(())
            }
            frame::RST_STREAM => {
                if head.stream == 0 {
                    return Err(Reason::PROTOCOL_ERROR);
                }
                let reason = frame::rst_stream(payload)?;
                state.on_reset(head.stream, reason)
            }
            frame::SETTINGS => {
                if head.stream != 0 {
                    return Err(Reason::PROTOCOL_ERROR);
                }
                if head.flags & frame::ACK != 0 {
                    if head.len != 0 {
                        return Err(Reason::FRAME_SIZE_ERROR);
                    }
                    state.on_settings_ack();
                    return Ok(());
                }
                let settings = Settings::parse(payload)?;
                state.on_settings(settings)
            }
            frame::PUSH_PROMISE => Err(Reason::PROTOCOL_ERROR),
            frame::PING => {
                if head.stream != 0 {
                    return Err(Reason::PROTOCOL_ERROR);
                }
                let opaque = frame::ping(payload)?;
                if head.flags & frame::ACK != 0 {
                    state.on_pong(opaque);
                    Ok(())
                } else {
                    state.reply(|out| frame::put_ping(out, true, opaque))
                }
            }
            frame::GOAWAY => {
                if head.stream != 0 {
                    return Err(Reason::PROTOCOL_ERROR);
                }
                let (last, reason) = frame::goaway(payload)?;
                state.on_goaway(last, reason);
                Ok(())
            }
            frame::WINDOW_UPDATE => {
                let increment = frame::window_update(payload)?;
                state.on_window_update(head.stream, increment)
            }
            _ => Ok(()),
        }
    }

    fn end_block(&mut self, state: &mut State) -> Result<(), Reason> {
        let block = self.block.take().expect("a header block");
        let mut fields = Fields::new();
        let max = state.config.max_header_list_size as usize;
        self.decoder
            .decode(&block.data, max, |name, value| {
                fields.push(name, value);
                Ok::<_, hpack::Error>(())
            })
            .map_err(|error| {
                if error == hpack::Error::ListSize {
                    Reason::ENHANCE_YOUR_CALM
                } else {
                    Reason::COMPRESSION_ERROR
                }
            })?;
        state.on_headers(block.stream, fields, block.end, block.malformed)
    }

    fn data(&mut self, state: &mut State, head: Head, segments: &[Bytes]) -> Result<(), Reason> {
        let id = head.stream;
        if id == 0 || state.idle(id) {
            return Err(Reason::PROTOCOL_ERROR);
        }
        let total = head.len as usize;
        if total as i64 > state.recv_window {
            return Err(Reason::FLOW_CONTROL_ERROR);
        }
        state.recv_window -= total as i64;
        state.on_data_received(head.len);
        let (start, end) = if head.flags & frame::PADDED != 0 {
            let pad = usize::from(
                *segments
                    .iter()
                    .find_map(|s| s.first())
                    .ok_or(Reason::FRAME_SIZE_ERROR)?,
            );
            if pad >= total {
                return Err(Reason::PROTOCOL_ERROR);
            }
            (1, total - pad)
        } else {
            (0, total)
        };
        let end_stream = head.flags & frame::END_STREAM != 0;
        if total == 0 && !end_stream {
            self.empty_data += 1;
            if self.empty_data > MAX_EMPTY_DATA {
                return Err(Reason::ENHANCE_YOUR_CALM);
            }
        } else {
            self.empty_data = 0;
        }
        let client = state.client;
        let len = end - start;
        let refusal = match state.streams.get(&id) {
            // Reset by us and gone: what is still in flight is ignored.
            None if state.recent_resets.contains(&id) => Some(None),
            // Gone otherwise, so closed (RFC 9113, section 5.1).
            None => Some(Some(Reason::STREAM_CLOSED)),
            Some(slot) if slot.reset.is_some() || slot.recv_end => {
                state.release_connection(total);
                return state.on_closed(id);
            }
            Some(slot) if client && !slot.got_response => Some(Some(Reason::PROTOCOL_ERROR)),
            Some(slot) if total as i64 > slot.recv_window => Some(Some(Reason::FLOW_CONTROL_ERROR)),
            // The body differs from content-length (RFC 9113, section 8.1.1).
            Some(slot)
                if slot.body_left.is_some_and(|left| {
                    len as u64 > left || (end_stream && len as u64 != left)
                }) =>
            {
                Some(Some(Reason::PROTOCOL_ERROR))
            }
            Some(_) => None,
        };
        if let Some(reset) = refusal {
            state.release_connection(total);
            match reset {
                Some(reason) if state.streams.contains_key(&id) => state.reset(id, reason),
                Some(reason) => state.reply(|out| frame::put_rst_stream(out, id, reason))?,
                None => {}
            }
            return Ok(());
        }
        let copy = len < COPY_BELOW || self.batches.load(Ordering::Relaxed) > MAX_BATCHES;
        let slot = state.streams.get_mut(&id).expect("a checked stream");
        slot.recv_window -= total as i64;
        if let Some(left) = &mut slot.body_left {
            *left -= len as u64;
        }
        if len > 0 {
            if copy {
                let mut copy = BytesMut::with_capacity(len);
                for_each_part(segments, start, end, |part| copy.extend_from_slice(part));
                slot.recv.push_back(copy.freeze());
            } else {
                for_each_slice(segments, start, end, |part| {
                    slot.recv.push_back(if part.len() < COPY_BELOW {
                        Bytes::copy_from_slice(&part)
                    } else {
                        part
                    })
                });
            }
            slot.recv_len += len;
            state.unread += len;
            slot.fresh = true;
            if slot.counted == 0 {
                slot.counted = slot.recv_limit;
                state.claimed += u64::from(slot.counted);
            }
            if let Some(waker) = slot.reader.take() {
                waker.wake();
            }
        }
        // Padding counts against the windows and is given back at once.
        state.release(id, total - len);
        if end_stream {
            state.end_recv(id);
        }
        Ok(())
    }

    /// Writes queued frames until all are written and flushed, or the connection would block.
    fn poll_write(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), Error>> {
        loop {
            if self.sending.is_empty() {
                let mut state = self.shared.lock();
                std::mem::swap(&mut state.queue, &mut self.sending);
                state.answers = 0;
            }
            if self.sending.is_empty() {
                if self.unflushed {
                    match Pin::new(&mut self.io).poll_flush(cx) {
                        Poll::Ready(Ok(())) => self.unflushed = false,
                        Poll::Ready(Err(error)) => {
                            return Poll::Ready(Err(Error::Io(error.kind())));
                        }
                        Poll::Pending => return Poll::Pending,
                    }
                }
                return Poll::Ready(Ok(()));
            }
            if self.records
                && let Some(Out::Records { buf, records, .. }) = self.sending.front_mut()
            {
                match self.io.poll_write_records(cx, buf, records) {
                    Poll::Ready(Ok(())) => {
                        self.unflushed = true;
                        let len = self.sending.front().map_or(0, Out::len);
                        self.advance(len);
                        continue;
                    }
                    Poll::Ready(Err(error)) if error.kind() == std::io::ErrorKind::Unsupported => {
                        self.records = false
                    }
                    Poll::Ready(Err(error)) => return Poll::Ready(Err(Error::Io(error.kind()))),
                    Poll::Pending => return Poll::Pending,
                }
            }
            let mut iov = [IoSlice::new(&[]); MAX_IOV];
            let mut count = 0;
            let mut skip = self.offset;
            'gather: for out in &self.sending {
                if self.records && count > 0 && matches!(out, Out::Records { .. }) {
                    break;
                }
                for part in out.parts() {
                    if skip >= part.len() {
                        skip -= part.len();
                        continue;
                    }
                    iov[count] = IoSlice::new(&part[skip..]);
                    skip = 0;
                    count += 1;
                    if count == MAX_IOV {
                        break 'gather;
                    }
                }
            }
            let written = if self.vectored || count == 1 {
                Pin::new(&mut self.io).poll_write_vectored(cx, &iov[..count])
            } else {
                // Without vectored writes, one copy keeps a frame header and its payload in one
                // write.
                self.stage.clear();
                for slice in &iov[..count] {
                    self.stage.extend_from_slice(slice);
                }
                Pin::new(&mut self.io).poll_write(cx, &self.stage)
            };
            let n = match written {
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(Error::Io(std::io::ErrorKind::WriteZero)));
                }
                Poll::Ready(Ok(n)) => n,
                Poll::Ready(Err(error)) => return Poll::Ready(Err(Error::Io(error.kind()))),
                Poll::Pending => return Poll::Pending,
            };
            self.unflushed = true;
            self.advance(n);
        }
    }

    fn advance(&mut self, n: usize) {
        let mut n = n + self.offset;
        self.offset = 0;
        while let Some(front) = self.sending.front() {
            let len = front.len();
            if n < len {
                self.offset = n;
                break;
            }
            n -= len;
            if let Some(sent) = self.sending.pop_front().and_then(|out| out.sent()) {
                self.written.push(sent);
            }
        }
        if self.written.is_empty() {
            return;
        }
        let mut state = self.shared.lock();
        for (id, len) in self.written.drain(..) {
            if let Some(slot) = state.streams.get_mut(&id) {
                slot.queued -= len;
                // Half the buffer at a time: a writer on another thread costs a wakeup each.
                if slot.queued <= SEND_BUFFER / 2
                    && let Some(waker) = slot.writer.take()
                {
                    waker.wake();
                }
            }
        }
    }
}

impl<T> Drop for Driver<T> {
    fn drop(&mut self) {
        self.shared.lock().fail(Error::Closed);
    }
}

fn contiguous<'a>(segments: &'a [Bytes], scratch: &'a mut Vec<u8>) -> &'a [u8] {
    match segments {
        [] => &[],
        [one] => one,
        many => {
            scratch.clear();
            for segment in many {
                scratch.extend_from_slice(segment);
            }
            scratch
        }
    }
}

/// Calls `f` with each part of `segments` between the offsets `start` and `end` of their
/// concatenation.
fn for_each_part(segments: &[Bytes], start: usize, end: usize, mut f: impl FnMut(&[u8])) {
    let mut at = 0;
    for segment in segments {
        let (from, to) = (start.max(at), end.min(at + segment.len()));
        if from < to {
            f(&segment[from - at..to - at]);
        }
        at += segment.len();
    }
}

fn for_each_slice(segments: &[Bytes], start: usize, end: usize, mut f: impl FnMut(Bytes)) {
    let mut at = 0;
    for segment in segments {
        let (from, to) = (start.max(at), end.min(at + segment.len()));
        if from < to {
            f(segment.slice(from - at..to - at));
        }
        at += segment.len();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Config, server};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    fn put(out: &mut Vec<u8>, kind: u8, flags: u8, stream: u32, payload: &[u8]) {
        let len = payload.len() as u32;
        Head {
            len,
            kind,
            flags,
            stream,
        }
        .put(out);
        out.extend_from_slice(payload);
    }

    /// Sends `frames` DATA frames of `frame` bytes over `streams` streams nobody reads, each in a
    /// read of its own, and gives the batches kept and the DATA sent.
    async fn unread_data(
        config: Config,
        frame: usize,
        streams: u32,
        frames: usize,
    ) -> (usize, usize) {
        // A pipe no bigger than one frame: each is read on its own, into a batch of its own.
        let (c, s) = tokio::io::duplex(HEADER_LEN + frame);
        let held = tokio::spawn(async move {
            let mut connection = server::handshake(s, config);
            let mut held = Vec::new();
            while let Some(Ok((_, stream))) = connection.accept().await {
                held.push(stream);
            }
        });
        let (mut r, mut w) = tokio::io::split(c);
        let mut start = frame::PREFACE.to_vec();
        put(&mut start, frame::SETTINGS, 0, 0, &[]);
        frame::put_settings_ack(&mut start);
        for n in 0..streams {
            let mut block = Vec::new();
            for (name, value) in [(":method", "POST"), (":scheme", "https")]
                .into_iter()
                .chain([(":authority", "a"), (":path", "/")])
            {
                hpack::encode(name.as_bytes(), value.as_bytes(), &mut block);
            }
            put(
                &mut start,
                frame::HEADERS,
                frame::END_HEADERS,
                1 + 2 * n,
                &block,
            );
        }
        let drain = tokio::spawn(async move {
            let mut sink = vec![0; 4096];
            while r.read(&mut sink).await.is_ok_and(|n| n > 0) {}
        });
        for piece in start.chunks(HEADER_LEN + frame) {
            w.write_all(piece).await.unwrap();
        }
        let before = chunks().in_use();
        let mut data = Vec::new();
        let payload = vec![7; frame];
        for i in 0..frames {
            data.clear();
            put(
                &mut data,
                frame::DATA,
                0,
                1 + 2 * (i as u32 % streams),
                &payload,
            );
            w.write_all(&data).await.unwrap();
        }
        // The last frame is read once the pipe has room for another.
        let mut ping = Vec::new();
        put(&mut ping, frame::PING, 0, 0, &[0; 8]);
        w.write_all(&ping).await.unwrap();
        tokio::task::yield_now().await;
        let kept = chunks().in_use().saturating_sub(before);
        held.abort();
        drain.abort();
        (kept, frame * frames)
    }

    /// DATA a peer sends in reads of their own, to streams nobody reads, keeps no more batches
    /// alive than its share of them.
    #[tokio::test]
    async fn unread_data_holds_batches_in_proportion() {
        let (kept, sent) = unread_data(Config::default(), 4096, 4, 240).await;
        assert!(
            kept * CHUNK <= 16 * sent,
            "{kept} batches of {CHUNK} bytes kept for {sent} bytes of unread DATA"
        );
    }

    /// However large the windows, unread DATA keeps no more batches alive than the bound.
    #[tokio::test]
    async fn unread_data_holds_batches_up_to_a_bound() {
        let config = Config {
            stream_window: 4 << 20,
            connection_window: 16 << 20,
            ..Config::default()
        };
        let frame = 2 * COPY_BELOW;
        let (kept, sent) = unread_data(config, frame, 8, 2 * MAX_BATCHES).await;
        let bound = MAX_BATCHES + 1;
        assert!(
            kept <= bound,
            "{kept} batches kept for {sent} bytes of unread DATA, bound {bound}"
        );
    }
}
