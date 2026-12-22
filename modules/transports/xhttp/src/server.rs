use super::*;
use crate::split::{Ends, ReadEnd, Split, Wire, WriteEnd};
use bytes::Bytes;
use ours_api::lock;
use ours_api::{BoxFuture, Stream};
use ours_proto::h2::tunnel::Tunnel;
use ours_proto::http1 as go;
use ours_transport_api::{Connection, Driver, Incoming, ServerTransport};
use std::{
    collections::{BTreeMap, HashMap, VecDeque},
    net::{IpAddr, SocketAddr},
    sync::Weak,
    sync::atomic::{AtomicBool, AtomicUsize, Ordering},
    task::{Context, Poll, Waker},
    time::{Duration, Instant},
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt, ReadBuf},
    sync::mpsc,
};
/// How long an HTTP/1.1 connection is kept for its next request.
const KEEP_ALIVE: Duration = Duration::from_secs(60);
/// How long a session may stay without its download request.
const UNCLAIMED: Duration = Duration::from_secs(30);
/// How many sessions may wait for their download request at once.
const MAX_UNCLAIMED: usize = 1024;
/// The bytes of uploaded packets an inbound holds.
const BUDGET: usize = 64 * 1024 * 1024;
/// One peer address, an IPv6 /64 for IPv6, takes at most this part of the waiting sessions and
/// of the packets the budget holds: neither is counted per connection, as a client that knows
/// the path opens as many connections as it likes.
const SHARES: usize = 8;
/// Clients nobody knows take at most this part of the packets the budget holds, whatever
/// addresses they come from: the rest is left to the clients the inbound authenticated.
const UNKNOWN: usize = 2;
/// What one peer address holds of an inbound's waiting sessions and packets.
struct Share {
    /// Its sessions that wait for their download.
    waiting: AtomicUsize,
    /// Places of its packets that are read, or wait for a packet before them, or for a
    /// download: the reader takes them only once those come.
    packets: Arc<tokio::sync::Semaphore>,
    /// The places all clients nobody knows share, of which each of its packets takes one too.
    unknown: Arc<tokio::sync::Semaphore>,
    key: IpAddr,
    shares: Weak<std::sync::Mutex<HashMap<IpAddr, Weak<Share>>>>,
}
impl Drop for Share {
    fn drop(&mut self) {
        if let Some(shares) = self.shares.upgrade() {
            let mut shares = lock(&shares);
            if shares.get(&self.key).is_some_and(|s| s.strong_count() == 0) {
                shares.remove(&self.key);
            }
        }
    }
}
type Shares = Arc<std::sync::Mutex<HashMap<IpAddr, Weak<Share>>>>;
/// The share of `peer`'s address, with `packets` places, in `unknown`.
fn share(
    shares: &Shares,
    peer: SocketAddr,
    packets: usize,
    unknown: &Arc<tokio::sync::Semaphore>,
) -> Arc<Share> {
    let key = match peer.ip().to_canonical() {
        IpAddr::V6(ip) => IpAddr::V6((u128::from(ip) & (u128::MAX << 64)).into()),
        ip => ip,
    };
    let mut map = lock(shares);
    if let Some(share) = map.get(&key).and_then(Weak::upgrade) {
        return share;
    }
    let share = Arc::new(Share {
        waiting: AtomicUsize::new(0),
        packets: Arc::new(tokio::sync::Semaphore::new(packets)),
        unknown: Arc::clone(unknown),
        key,
        shares: Arc::downgrade(shares),
    });
    map.insert(key, Arc::downgrade(&share));
    share
}
/// A waiting session's count in its address's share.
struct Waiting(Arc<Share>);
impl Drop for Waiting {
    fn drop(&mut self) {
        self.0.waiting.fetch_sub(1, Ordering::Release);
    }
}
/// One upload request's place in its session, and its body in the pieces it arrived in
/// once it has: a request takes its place before its body is read.
struct Packet {
    chunks: VecDeque<Bytes>,
    permit: Option<tokio::sync::OwnedSemaphorePermit>,
    /// The share is kept with the place: were it dropped, its address would get a new one.
    slot: Option<(Arc<Share>, [tokio::sync::OwnedSemaphorePermit; 2])>,
}
struct Upload {
    next: u64,
    packets: BTreeMap<u64, Packet>,
    stream: Option<Wire>,
    stream_claimed: bool,
    /// The download's reader, waiting for the next packet or the upload stream.
    waker: Option<Waker>,
    /// The download is gone, or never came.
    ended: bool,
    /// Bytes of the packets held.
    bytes: usize,
    /// Until the download comes.
    waiting: Option<Waiting>,
    /// The inbound knows the client: its packets take no places in its address's share.
    authenticated: bool,
}
impl Upload {
    /// Lets the places of the packets the reader takes next go: what holds them now is
    /// the reader, not the client.
    fn settle(&mut self) {
        let mut seq = self.next;
        while let Some(packet) = self.packets.get_mut(&seq)
            && packet.permit.is_some()
        {
            packet.slot = None;
            seq += 1;
        }
    }
}
struct Session {
    created: Instant,
    claimed: AtomicBool,
    state: std::sync::Mutex<Upload>,
    /// Signals upload requests that wait for a place.
    room: tokio::sync::Notify,
}
impl Session {
    fn new(waiting: Option<Waiting>) -> Self {
        Self {
            created: Instant::now(),
            claimed: AtomicBool::new(false),
            state: std::sync::Mutex::new(Upload {
                next: 0,
                packets: BTreeMap::new(),
                stream: None,
                stream_claimed: false,
                waker: None,
                ended: false,
                bytes: 0,
                waiting,
                authenticated: false,
            }),
            room: tokio::sync::Notify::new(),
        }
    }
    /// Lets go of what was uploaded and of the requests that wait to upload.
    fn end(&self) {
        let mut state = lock(&self.state);
        state.ended = true;
        state.packets.clear();
        state.bytes = 0;
        state.stream = None;
        state.waiting = None;
        drop(state);
        self.room.notify_waiters();
    }
    /// Lets the packets go of their places: the client authenticated, and a share is for
    /// clients nobody knows, so that many clients behind one address are not held to it.
    fn authenticate(&self) {
        let mut state = lock(&self.state);
        state.authenticated = true;
        for packet in state.packets.values_mut() {
            packet.slot = None;
        }
        drop(state);
        self.room.notify_waiters();
    }
    /// Takes the place of packet `seq`: `false` while the session holds as many packets, or
    /// as many bytes, as it may, so the request's body stays unread. That is the last resort,
    /// for a client that sends on without answers: unread bodies fill the window the
    /// connection's other sessions share. The packet the reader waits for always has a place.
    fn claim(&self, seq: u64, buffered: usize, bytes: usize) -> io::Result<bool> {
        let mut state = lock(&self.state);
        if state.ended
            || state.stream_claimed
            || seq < state.next
            || state.packets.contains_key(&seq)
        {
            return Err(bad("XHTTP duplicate/closed upload"));
        }
        if seq != state.next
            && (seq - state.next >= buffered as u64
                || state.packets.len() >= buffered
                || state.bytes >= bytes)
        {
            return Ok(false);
        }
        state.packets.insert(
            seq,
            Packet {
                chunks: VecDeque::new(),
                permit: None,
                slot: None,
            },
        );
        Ok(true)
    }
    async fn admit(&self, seq: u64, buffered: usize, bytes: usize) -> io::Result<()> {
        loop {
            let room = self.room.notified();
            tokio::pin!(room);
            room.as_mut().enable();
            if self.claim(seq, buffered, bytes)? {
                return Ok(());
            }
            // Nothing makes room in a session no download reads.
            if !self.claimed.load(Ordering::Acquire) {
                return Err(bad("XHTTP upload ahead of its session"));
            }
            room.await;
        }
    }
    /// Gives packet `seq` its place among `share`'s packets. The packet the reader waits
    /// for goes without one when later packets of the session hold some: they wait for it.
    async fn slot(&self, seq: u64, share: &Arc<Share>) {
        let both = async {
            let own = Arc::clone(&share.packets).acquire_owned().await;
            let all = Arc::clone(&share.unknown).acquire_owned().await;
            [own, all].map(|slot| slot.expect("a share is never closed"))
        };
        tokio::pin!(both);
        let slot = loop {
            let room = self.room.notified();
            tokio::pin!(room);
            room.as_mut().enable();
            if let Ok(own) = Arc::clone(&share.packets).try_acquire_owned()
                && let Ok(all) = Arc::clone(&share.unknown).try_acquire_owned()
            {
                break [own, all];
            }
            {
                let state = lock(&self.state);
                if state.ended
                    || state.authenticated
                    || state.next == seq && state.packets.values().any(|p| p.slot.is_some())
                {
                    return;
                }
            }
            tokio::select! {
                slot = &mut both => break slot,
                _ = room => {}
            }
        };
        let mut state = lock(&self.state);
        if !state.authenticated
            && let Some(packet) = state.packets.get_mut(&seq)
        {
            packet.slot = Some((Arc::clone(share), slot));
            drop(state);
            self.room.notify_waiters();
        }
    }
    /// Waits until the reader took packet `seq`. A request is answered only then, so a
    /// client that counts what it sent against the answers holds back by itself while this
    /// side reads slowly, and nothing is left unread on the connection.
    async fn taken(&self, seq: u64) {
        loop {
            let room = self.room.notified();
            tokio::pin!(room);
            room.as_mut().enable();
            {
                let state = lock(&self.state);
                if state.ended || state.next > seq {
                    return;
                }
            }
            room.await;
        }
    }
    /// Gives up a place whose body did not arrive.
    fn cancel(&self, seq: u64) {
        let mut state = lock(&self.state);
        if state.packets.get(&seq).is_some_and(|p| p.permit.is_none()) {
            state.packets.remove(&seq);
            drop(state);
            self.room.notify_waiters();
        }
    }
    /// Puts the body of packet `seq` in its place.
    fn fill(
        &self,
        seq: u64,
        chunks: VecDeque<Bytes>,
        permit: tokio::sync::OwnedSemaphorePermit,
    ) -> io::Result<()> {
        let mut guard = lock(&self.state);
        let state = &mut *guard;
        let packet = state
            .packets
            .get_mut(&seq)
            .ok_or_else(|| bad("XHTTP upload closed"))?;
        state.bytes += chunks.iter().map(Bytes::len).sum::<usize>();
        packet.chunks = chunks;
        packet.permit = Some(permit);
        if self.claimed.load(Ordering::Acquire) {
            state.settle();
        }
        let waker = state.waker.take();
        drop(guard);
        if let Some(waker) = waker {
            waker.wake();
        }
        Ok(())
    }
    fn stale(&self) -> bool {
        !self.claimed.load(Ordering::Acquire) && self.created.elapsed() >= UNCLAIMED
    }
}
#[derive(Default)]
struct Registry {
    map: HashMap<String, Arc<Session>>,
    /// A task is dropping sessions no download claimed.
    sweeping: bool,
}
impl Registry {
    fn drop_stale(&mut self) {
        self.map.retain(|_, s| {
            let stale = s.stale();
            if stale {
                s.end();
            }
            !stale
        });
    }
}
type Sessions = Arc<std::sync::Mutex<Registry>>;
/// Drops stale sessions for as long as there are unclaimed ones: one task for all of them.
async fn sweep(sessions: std::sync::Weak<std::sync::Mutex<Registry>>) {
    loop {
        tokio::time::sleep(UNCLAIMED).await;
        let Some(sessions) = sessions.upgrade() else {
            return;
        };
        let mut registry = lock(&sessions);
        registry.drop_stale();
        if registry
            .map
            .values()
            .all(|s| s.claimed.load(Ordering::Acquire))
        {
            registry.sweeping = false;
            return;
        }
    }
}
pub struct Server {
    options: Arc<Options>,
    sessions: Sessions,
    budget: Arc<tokio::sync::Semaphore>,
    shares: Shares,
    unknown: Arc<tokio::sync::Semaphore>,
}
impl Server {
    pub fn new(o: &crate::Config, s: &Setup) -> Result<Self, String> {
        let options = Options::new(o, s)?;
        let unknown = (BUDGET / options.post / UNKNOWN).max(1);
        Ok(Self {
            options,
            sessions: Sessions::default(),
            budget: Arc::new(tokio::sync::Semaphore::new(BUDGET)),
            shares: Shares::default(),
            unknown: Arc::new(tokio::sync::Semaphore::new(unknown)),
        })
    }
    fn places(&self) -> usize {
        (BUDGET / self.options.post / SHARES).max(1)
    }
}
struct Lease {
    sessions: Sessions,
    id: String,
}
impl Drop for Lease {
    fn drop(&mut self) {
        lock(&self.sessions).map.remove(&self.id);
    }
}
/// The upload of a split session as its download's connection reads it: packets in order,
/// or the body of the stream-up request, handed on as they arrived.
struct Reader {
    session: Arc<Session>,
    up: Option<Wire>,
    up_ended: bool,
    packet: Option<Packet>,
    _lease: Lease,
}
impl Reader {
    /// Ready with `true` once `packet` has data, with `false` once `up` took over.
    fn poll_packet(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<bool>> {
        loop {
            if let Some(packet) = &mut self.packet {
                while packet.chunks.front().is_some_and(Bytes::is_empty) {
                    packet.chunks.pop_front();
                }
                if !packet.chunks.is_empty() {
                    return Poll::Ready(Ok(true));
                }
                self.packet = None;
            }
            let mut state = lock(&self.session.state);
            if let Some(stream) = state.stream.take() {
                self.up = Some(stream);
                return Poll::Ready(Ok(false));
            }
            let next = state.next;
            if state.packets.get(&next).is_some_and(|p| p.permit.is_some()) {
                state.next = next
                    .checked_add(1)
                    .ok_or_else(|| bad("XHTTP sequence overflow"))?;
                self.packet = state.packets.remove(&next);
                let len: usize = self
                    .packet
                    .iter()
                    .flat_map(|p| &p.chunks)
                    .map(Bytes::len)
                    .sum();
                state.bytes -= len;
                drop(state);
                self.session.room.notify_waiters();
                continue;
            }
            if !state
                .waker
                .as_ref()
                .is_some_and(|w| w.will_wake(cx.waker()))
            {
                state.waker = Some(cx.waker().clone());
            }
            return Poll::Pending;
        }
    }
    /// The upload stream ended: its request gets the end of its response.
    fn end_up(&mut self, cx: &mut Context<'_>) {
        if !self.up_ended {
            self.up_ended = true;
            if let Some(up) = &mut self.up {
                let _ = up.poll_shutdown(cx);
            }
        }
    }
}
impl Drop for Reader {
    fn drop(&mut self) {
        self.session.end();
    }
}
impl ReadEnd for Reader {
    fn poll_read(&mut self, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        if self.up.is_none() && std::task::ready!(self.poll_packet(cx))? {
            let chunk = self
                .packet
                .as_mut()
                .and_then(|p| p.chunks.front_mut())
                .expect("a packet with data");
            let n = chunk.len().min(buf.remaining());
            buf.put_slice(&chunk.split_to(n));
            return Poll::Ready(Ok(()));
        }
        let up = self.up.as_mut().expect("the upload stream");
        let before = buf.filled().len();
        std::task::ready!(up.poll_read(cx, buf))?;
        if buf.filled().len() == before {
            self.end_up(cx);
        }
        Poll::Ready(Ok(()))
    }
    fn poll_read_owned(&mut self, cx: &mut Context<'_>) -> Option<Poll<io::Result<Bytes>>> {
        if self.up.is_none() {
            match self.poll_packet(cx) {
                Poll::Pending => return Some(Poll::Pending),
                Poll::Ready(Err(error)) => return Some(Poll::Ready(Err(error))),
                Poll::Ready(Ok(true)) => {
                    let chunk = self
                        .packet
                        .as_mut()
                        .and_then(|p| p.chunks.pop_front())
                        .expect("a packet with data");
                    return Some(Poll::Ready(Ok(chunk)));
                }
                Poll::Ready(Ok(false)) => {}
            }
        }
        let polled = self
            .up
            .as_mut()
            .expect("the upload stream")
            .poll_read_owned(cx)?;
        if matches!(&polled, Poll::Ready(Ok(chunk)) if chunk.is_empty()) {
            self.end_up(cx);
        }
        Some(polled)
    }
}
/// A split session as its download request carries it: the upload is read for as long as
/// the client keeps that request, however long it sends nothing.
struct Download {
    reader: Reader,
    wire: Wire,
}
impl Download {
    fn closed(&mut self, cx: &mut Context<'_>) -> Option<io::Error> {
        self.wire
            .poll_closed(cx)
            .is_ready()
            .then(|| io::Error::new(io::ErrorKind::ConnectionAborted, "XHTTP download closed"))
    }
}
impl Ends for Download {
    type R = Download;
    type W = Wire;
    fn reader(&mut self) -> &mut Download {
        self
    }
    fn writer(&mut self) -> &mut Wire {
        &mut self.wire
    }
    fn writer_ref(&self) -> &Wire {
        &self.wire
    }
}
impl ReadEnd for Download {
    fn poll_read(&mut self, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        match self.reader.poll_read(cx, buf) {
            Poll::Pending => match self.closed(cx) {
                Some(error) => Poll::Ready(Err(error)),
                None => Poll::Pending,
            },
            ready => ready,
        }
    }
    fn poll_read_owned(&mut self, cx: &mut Context<'_>) -> Option<Poll<io::Result<Bytes>>> {
        match self.reader.poll_read_owned(cx)? {
            Poll::Pending => match self.closed(cx) {
                Some(error) => Some(Poll::Ready(Err(error))),
                None => Some(Poll::Pending),
            },
            ready => Some(ready),
        }
    }
}
struct Handler {
    options: Arc<Options>,
    sessions: Sessions,
    tx: mpsc::Sender<io::Result<Connection>>,
    peer: SocketAddr,
    budget: Arc<tokio::sync::Semaphore>,
    /// The share of the peer's address.
    share: Arc<Share>,
    shares: Shares,
    places: usize,
    unknown: Arc<tokio::sync::Semaphore>,
}
impl Handler {
    /// The share of `remote`, the client a request comes from: behind a trusted proxy that is
    /// not the peer, whose share all its clients would take otherwise.
    fn share(&self, remote: SocketAddr) -> Arc<Share> {
        if remote == self.peer {
            return Arc::clone(&self.share);
        }
        share(&self.shares, remote, self.places, &self.unknown)
    }
    /// The client a request comes from.
    fn remote(&self, view: &meta::View<'_>) -> SocketAddr {
        let forwarded = view
            .headers
            .iter()
            .filter(|(name, _)| *name == "x-forwarded-for");
        ours_transport_api::forwarded_source(
            forwarded.map(|(_, value)| *value),
            self.peer,
            &self.options.trusted,
        )
    }
    /// The session `id`, made if there is none; `upload` is the share of the client of an
    /// upload request, none when a download request asks.
    fn session(&self, id: &str, upload: Option<&Arc<Share>>) -> io::Result<Arc<Session>> {
        let mut registry = lock(&self.sessions);
        if let Some(session) = registry.map.get(id) {
            return Ok(Arc::clone(session));
        }
        // Only sessions that wait for their download are counted: a download is a connection
        // the protocol serves, bounded as the streams and connections that carry it are.
        let mut waiting = None;
        if let Some(share) = upload {
            if share.waiting.load(Ordering::Acquire) >= MAX_UNCLAIMED / SHARES {
                registry.drop_stale();
                if share.waiting.load(Ordering::Acquire) >= MAX_UNCLAIMED / SHARES {
                    return Err(bad("XHTTP session limit of the address"));
                }
            }
            if registry.map.len() >= MAX_UNCLAIMED {
                registry.drop_stale();
                let waiting = registry
                    .map
                    .values()
                    .filter(|s| !s.claimed.load(Ordering::Acquire))
                    .count();
                if waiting >= MAX_UNCLAIMED {
                    return Err(bad("XHTTP session limit"));
                }
            }
            // Counted under the registry's lock, which every count is taken under.
            share.waiting.fetch_add(1, Ordering::AcqRel);
            waiting = Some(Waiting(Arc::clone(share)));
        }
        let session = Arc::new(Session::new(waiting));
        registry.map.insert(id.into(), Arc::clone(&session));
        if !registry.sweeping {
            registry.sweeping = true;
            ours_api::task::spawn(sweep(Arc::downgrade(&self.sessions)));
        }
        Ok(session)
    }
    /// The most bytes a session holds before it leaves requests unread.
    fn held(&self) -> usize {
        self.options
            .post
            .saturating_mul(self.options.buffered.min(4))
    }
    /// An empty share of the budget, for a packet about to be read.
    fn reservation(&self) -> tokio::sync::OwnedSemaphorePermit {
        Arc::clone(&self.budget)
            .try_acquire_many_owned(0)
            .expect("the upload budget is never closed")
    }
    /// Adds `len` bytes that arrived to `permit`. The budget is taken as the body arrives, so a
    /// request that announces a packet and sends nothing holds none of it; while other uploads
    /// hold it all, the rest of the body stays unread and flow control holds the sender back.
    async fn reserve(&self, permit: &mut tokio::sync::OwnedSemaphorePermit, len: usize) {
        if len > 0 {
            permit.merge(
                Arc::clone(&self.budget)
                    .acquire_many_owned(len as u32)
                    .await
                    .expect("the upload budget is never closed"),
            );
        }
    }
    /// Puts a packet's body, which `permit` holds the budget for, in the place it took.
    fn put(
        &self,
        session: &Session,
        seq: u64,
        chunks: VecDeque<Bytes>,
        permit: tokio::sync::OwnedSemaphorePermit,
    ) -> io::Result<()> {
        let len: usize = chunks.iter().map(Bytes::len).sum();
        let result = if len > self.options.post {
            Err(bad("XHTTP packet exceeds limit"))
        } else {
            session.fill(seq, chunks, permit)
        };
        if result.is_err() {
            session.cancel(seq);
        }
        result
    }
    /// The session a request that opens a stream joins, none for stream-one; found before the
    /// request is answered, so a refusal is a status rather than a reset after `200`.
    fn open(&self, call: Call, id: &str, remote: SocketAddr) -> io::Result<Option<Arc<Session>>> {
        match call {
            Call::One => Ok(None),
            Call::Down => self.session(id, None).map(Some),
            _ => self.session(id, Some(&self.share(remote))).map(Some),
        }
    }
    /// Takes a request that opens a stream: `call` and `id` are what `Options::classify` found,
    /// `session` what `open` gave.
    async fn handle(
        &self,
        call: Call,
        session: Option<Arc<Session>>,
        id: &str,
        wire: Wire,
        remote: SocketAddr,
    ) -> io::Result<()> {
        let Some(session) = session else {
            self.tx
                .send(Ok(Connection::with_remote(Split::stream(wire, ()), remote)))
                .await
                .map_err(|_| bad("closed inbound"))?;
            return Ok(());
        };
        if call == Call::Down {
            if session.claimed.swap(true, Ordering::AcqRel) {
                return Err(bad("duplicate XHTTP download"));
            }
            {
                let mut state = lock(&session.state);
                state.waiting = None;
                state.settle();
            }
            let promoted = Arc::downgrade(&session);
            // The download defines the session's lifetime, including packet mode, where
            // Xray has no wire signal for an upload half-close.
            let reader = Reader {
                session,
                up: None,
                up_ended: false,
                packet: None,
                _lease: Lease {
                    sessions: Arc::clone(&self.sessions),
                    id: id.into(),
                },
            };
            let mut connection =
                Connection::with_remote(Split::stream(Download { reader, wire }, ()), remote);
            connection.authenticated = Some(Box::new(move || {
                if let Some(session) = promoted.upgrade() {
                    session.authenticate();
                }
            }));
            self.tx
                .send(Ok(connection))
                .await
                .map_err(|_| bad("closed inbound"))?;
        } else {
            let mut state = lock(&session.state);
            if state.stream_claimed || state.next != 0 || !state.packets.is_empty() {
                return Err(bad("duplicate XHTTP upload"));
            }
            state.stream_claimed = true;
            state.stream = Some(wire);
            let waker = state.waker.take();
            drop(state);
            if let Some(waker) = waker {
                waker.wake();
            }
        }
        Ok(())
    }
}
/// One request a server answers, over HTTP/2 or HTTP/3.
enum Exchange {
    H2(ours_h2::Stream, Arc<Driver>),
    H3(crate::h3::Body),
}
impl Exchange {
    async fn respond(&mut self, fields: &ours_h2::Fields, end: bool) -> io::Result<()> {
        match self {
            Exchange::H2(stream, _) => stream.send_response(fields, end).map_err(io::Error::other),
            Exchange::H3(body) => {
                body.send_headers(&crate::h3::list(fields)).await?;
                if end {
                    body.finish().await?;
                }
                Ok(())
            }
        }
    }
    async fn chunk(&mut self) -> io::Result<Option<Bytes>> {
        match self {
            Exchange::H2(stream, _) => std::future::poll_fn(|cx| stream.poll_chunk(cx, usize::MAX))
                .await
                .map_err(io::Error::other),
            Exchange::H3(body) => std::future::poll_fn(|cx| body.poll_chunk(cx, usize::MAX))
                .await
                .map(|chunk| (!chunk.is_empty()).then_some(chunk)),
        }
    }
    async fn closed(&mut self) {
        match self {
            Exchange::H2(stream, _) => std::future::poll_fn(|cx| stream.poll_closed(cx)).await,
            Exchange::H3(body) => std::future::poll_fn(|cx| body.poll_closed(cx)).await,
        }
    }
    fn into_wire(self) -> Wire {
        match self {
            Exchange::H2(stream, keep) => Wire::H2(Tunnel::new(stream, keep)),
            Exchange::H3(body) => Wire::H3(body),
        }
    }
}
/// Answers a request of HTTP/2 or HTTP/3: a packet here, a stream through the handler.
async fn exchange(
    handler: &Handler,
    view: &meta::View<'_>,
    host: &str,
    mut stream: Exchange,
    timeout: Duration,
) {
    let extra = handler.options.shape.response(view);
    let clock = handler.options.setup.clock();
    let (call, id) = match handler.options.classify(view, host) {
        Ok((Call::Preflight, _)) => {
            let _ = stream.respond(&status(200, &extra, &clock), true).await;
            return;
        }
        Ok(found) => found,
        Err(code) => {
            // Xray checks the host and the path before it writes any header of its own.
            let _ = stream
                .respond(
                    &status(code, if code == 404 { &[] } else { &extra }, &clock),
                    true,
                )
                .await;
            return;
        }
    };
    let remote = handler.remote(view);
    let Call::Packet(seq) = call else {
        let Ok(session) = handler.open(call, &id, remote) else {
            let _ = stream.respond(&status(409, &extra, &clock), true).await;
            return;
        };
        if stream
            .respond(&stream_response(&handler.options, &extra), false)
            .await
            .is_err()
        {
            return;
        }
        let _ = handler
            .handle(call, session, &id, stream.into_wire(), remote)
            .await;
        return;
    };
    let Some(placed) = handler.options.shape.packet_data(view) else {
        let _ = stream.respond(&status(400, &extra, &clock), true).await;
        return;
    };
    let share = handler.share(remote);
    let Ok(session) = handler.session(&id, Some(&share)) else {
        let _ = stream.respond(&status(409, &extra, &clock), true).await;
        return;
    };
    // Until the session has a place for it, the body stays unread: flow control then holds the
    // client's sending back.
    let admitted = tokio::select! {
        admitted = session.admit(seq, handler.options.buffered, handler.held()) => admitted.is_ok(),
        _ = stream.closed() => return,
    };
    if !admitted {
        let _ = stream.respond(&status(409, &extra, &clock), true).await;
        return;
    }
    let mut reservation = handler.reservation();
    let body = handler.options.shape.body();
    let read = async {
        session.slot(seq, &share).await;
        let mut chunks = VecDeque::new();
        let mut len = placed.len();
        if len > handler.options.post {
            return Err(413);
        }
        if !placed.is_empty() {
            handler.reserve(&mut reservation, len).await;
            chunks.push_back(Bytes::from(placed));
        }
        while body && let Some(chunk) = stream.chunk().await.map_err(|_| 400u16)? {
            len += chunk.len();
            if len > handler.options.post {
                return Err(413);
            }
            handler.reserve(&mut reservation, chunk.len()).await;
            chunks.push_back(chunk);
        }
        if len > handler.options.post {
            return Err(413);
        }
        Ok::<_, u16>(chunks)
    };
    let code = match tokio::time::timeout(timeout, read).await {
        Ok(Ok(chunks)) => match handler.put(&session, seq, chunks, reservation) {
            Ok(()) => {
                tokio::select! {
                    _ = session.taken(seq) => {}
                    _ = stream.closed() => return,
                }
                200
            }
            Err(_) => 409,
        },
        Ok(Err(code)) => {
            session.cancel(seq);
            code
        }
        Err(_) => {
            session.cancel(seq);
            408
        }
    };
    let mut extra = extra;
    if !body {
        // Methods without a body are cached unless told not to.
        extra.push(("cache-control".into(), "no-store".into()));
    }
    let _ = stream.respond(&status(code, &extra, &clock), true).await;
}
impl ServerTransport for Server {
    fn kind(&self) -> &'static str {
        "xhttp"
    }
    fn alpn(&self) -> &'static [&'static str] {
        if self.options.detect {
            &["h2", "http/1.1"]
        } else {
            self.options.alpn()
        }
    }
    fn quic(&self) -> bool {
        self.options.h3
    }
    fn accept_quic<'a>(
        &'a self,
        connection: ours_transport_api::QuicSession,
        peer: SocketAddr,
    ) -> BoxFuture<'a, io::Result<Incoming>> {
        Box::pin(async move {
            let connection = connection.into_connection();
            let (tx, receiver) = mpsc::channel(32);
            let handler = Arc::new(Handler {
                options: Arc::clone(&self.options),
                sessions: Arc::clone(&self.sessions),
                tx,
                peer,
                budget: Arc::clone(&self.budget),
                share: share(&self.shares, peer, self.places(), &self.unknown),
                shares: Arc::clone(&self.shares),
                places: self.places(),
                unknown: Arc::clone(&self.unknown),
            });
            let (guard, mut stop) = Driver::channel();
            let timeout = self.options.setup.handshake_timeout;
            ours_runtime::balance::spawn_movable(async move {
                let run = async {
                    let _control = ours_quinn_ext::h3::open_server_control(&connection).await?;
                    ours_api::task::spawn(ours_quinn_ext::h3::drain_uni(connection.clone()));
                    while let Ok((send, receive)) = connection.accept_bi().await {
                        let handler = Arc::clone(&handler);
                        let mut body = crate::h3::Body::new(
                            ours_quinn_ext::BiStream::new(send, receive, Vec::new()),
                            &connection,
                            false,
                        );
                        ours_api::task::spawn_isolated(async move {
                            let Ok(Ok(request)) =
                                tokio::time::timeout(timeout, body.headers()).await
                            else {
                                return;
                            };
                            let field = |name: &str| {
                                request
                                    .iter()
                                    .find(|(n, _)| n == name)
                                    .map_or("", |(_, value)| value.as_str())
                            };
                            let view = meta::View {
                                method: field(":method"),
                                target: field(":path"),
                                headers: request
                                    .iter()
                                    .filter(|(name, _)| !name.starts_with(':'))
                                    .map(|(name, value)| (name.as_str(), value.as_str()))
                                    .collect(),
                            };
                            exchange(
                                &handler,
                                &view,
                                field(":authority"),
                                Exchange::H3(body),
                                timeout,
                            )
                            .await;
                        });
                    }
                    Ok::<_, io::Error>(())
                };
                tokio::select! {_=run=>{},_=&mut stop=>{}}
                connection.close(0u32.into(), b"");
            });
            Ok(Incoming {
                receiver,
                guard: Some(guard),
            })
        })
    }
    fn accept<'a>(&'a self, io: Stream, peer: SocketAddr) -> BoxFuture<'a, io::Result<Connection>> {
        Box::pin(async move {
            let mut incoming = self.accept_session(io, peer).await?;
            incoming
                .receiver
                .recv()
                .await
                .ok_or_else(|| bad("XHTTP closed"))?
        })
    }
    fn accept_session<'a>(
        &'a self,
        io: Stream,
        peer: SocketAddr,
    ) -> BoxFuture<'a, io::Result<Incoming>> {
        Box::pin(async move {
            let (tx, receiver) = mpsc::channel(32);
            let handler = Arc::new(Handler {
                options: Arc::clone(&self.options),
                sessions: Arc::clone(&self.sessions),
                tx,
                peer,
                budget: Arc::clone(&self.budget),
                share: share(&self.shares, peer, self.places(), &self.unknown),
                shares: Arc::clone(&self.shares),
                places: self.places(),
                unknown: Arc::clone(&self.unknown),
            });
            let (guard, mut stop) = Driver::channel();
            let keep = Arc::downgrade(&guard);
            let mut h2 = self.options.h2;
            let detect = self.options.detect;
            let timeout = self.options.setup.handshake_timeout;
            ours_runtime::balance::spawn_movable(async move {
                let run = async move {
                    let mut io = io;
                    if detect {
                        const PREFACE: &[u8] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";
                        // Only as much as tells the two apart: a short HTTP/1 request waits
                        // for no more bytes than it has.
                        let mut prefix = Vec::with_capacity(PREFACE.len());
                        let mut chunk = [0; 24];
                        while prefix.len() < PREFACE.len() && PREFACE.starts_with(&prefix) {
                            let want = PREFACE.len() - prefix.len();
                            let read = tokio::time::timeout(timeout, io.read(&mut chunk[..want]))
                                .await
                                .map_err(|_| bad("XHTTP preface timeout"))??;
                            if read == 0 {
                                return Err(bad("XHTTP closed before a request"));
                            }
                            prefix.extend_from_slice(&chunk[..read]);
                        }
                        h2 = prefix == PREFACE;
                        io = ours_proto::http1::Prefixed::wrap(io, prefix);
                    }
                    if h2 {
                        let mut conn = ours_h2::server::handshake(
                            ours_proto::h2::H2Io::new(io),
                            handler.options.h2_server(),
                        );
                        while let Some(result) = conn.accept().await {
                            let (request, stream) = result.map_err(io::Error::other)?;
                            let handler = Arc::clone(&handler);
                            let Some(keep) = keep.upgrade() else { break };
                            ours_api::task::spawn_isolated(async move {
                                let fields: Vec<_> = request
                                    .iter()
                                    .filter(|(name, _)| !name.starts_with(b":"))
                                    .map(|(name, value)| {
                                        (
                                            String::from_utf8_lossy(name),
                                            String::from_utf8_lossy(value),
                                        )
                                    })
                                    .collect();
                                let view = meta::View {
                                    method: request.get_str(":method").unwrap_or(""),
                                    target: request.get_str(":path").unwrap_or("/"),
                                    headers: fields
                                        .iter()
                                        .map(|(name, value)| (&**name, &**value))
                                        .collect(),
                                };
                                let host = request.get_str(":authority").unwrap_or("");
                                exchange(
                                    &handler,
                                    &view,
                                    host,
                                    Exchange::H2(stream, keep),
                                    timeout,
                                )
                                .await;
                            });
                        }
                    } else {
                        h1_loop(io, handler, timeout).await?;
                    }
                    Ok::<_, io::Error>(())
                };
                tokio::select! {_=run=>{},_=&mut stop=>{}}
            });
            Ok(Incoming {
                receiver,
                guard: Some(guard),
            })
        })
    }
}
/// [`go::refuse`], whose answer and skipped body the peer has `timeout` for.
async fn refuse(
    io: Stream,
    head: &go::Head,
    code: u16,
    extra: &[(String, String)],
    clock: &ours_clock::Clock,
    timeout: Duration,
) -> io::Result<Option<Stream>> {
    tokio::time::timeout(timeout, go::refuse(io, head, code, extra, clock))
        .await
        .map_err(|_| bad("XHTTP refused request timeout"))?
}
async fn h1_loop(mut io: Stream, handler: Arc<Handler>, timeout: Duration) -> io::Result<()> {
    let mut kept = false;
    let clock = handler.options.setup.clock();
    loop {
        if std::mem::replace(&mut kept, true) {
            let mut first = [0u8; 1];
            let read = tokio::time::timeout(KEEP_ALIVE, io.read(&mut first)).await;
            match read {
                Ok(Ok(1)) => io = ours_proto::http1::Prefixed::wrap(io, first.to_vec()),
                Ok(result) => return result.map(|_| ()),
                Err(_) => return Ok(()),
            }
        }
        let (head, stream) = tokio::time::timeout(timeout, go::read_request(io))
            .await
            .map_err(|_| bad("XHTTP request timeout"))??;
        io = stream;
        let (method, target) = head.request()?;
        let fields: Vec<_> = head
            .headers
            .iter()
            .map(|(name, value)| (name.as_str(), go::text(value)))
            .collect();
        let view = meta::View {
            method,
            target,
            headers: fields
                .iter()
                .map(|(name, value)| (*name, &**value))
                .collect(),
        };
        let remote = handler.remote(&view);
        let extra = handler.options.shape.response(&view);
        let (call, id) = match handler.options.classify(&view, head.get("host")) {
            Ok((Call::Preflight, _)) => {
                match refuse(io, &head, 200, &extra, &clock, timeout).await? {
                    Some(kept) => io = kept,
                    None => return Ok(()),
                }
                continue;
            }
            Ok(found) => found,
            Err(code) => {
                // Xray checks the host and the path before it writes any header of its own.
                let extra = if code == 404 { Vec::new() } else { extra };
                match refuse(io, &head, code, &extra, &clock, timeout).await? {
                    Some(kept) => io = kept,
                    None => return Err(bad("invalid XHTTP request")),
                }
                continue;
            }
        };
        // A front end that goes by the length would have us read another client's request as the
        // rest of this body: RFC 9112, section 6.1.
        if head.headers.contains_key("transfer-encoding")
            && head.headers.contains_key("content-length")
        {
            refuse(io, &head, 400, &extra, &clock, timeout).await?;
            return Err(bad("ambiguous HTTP framing"));
        }
        let framing = http1::framing(&head, false)?;
        if let Call::Packet(seq) = call {
            let Some(placed) = handler.options.shape.packet_data(&view) else {
                match refuse(io, &head, 400, &extra, &clock, timeout).await? {
                    Some(kept) => io = kept,
                    None => return Err(bad("invalid XHTTP packet")),
                }
                continue;
            };
            let share = handler.share(remote);
            let session = handler.session(&id, Some(&share))?;
            // Until the session has a place for it, the body stays unread in the socket.
            if let Err(error) = session
                .admit(seq, handler.options.buffered, handler.held())
                .await
            {
                refuse(io, &head, 409, &extra, &clock, timeout).await?;
                return Err(error);
            }
            let mut reservation = handler.reservation();
            let mut chunks = VecDeque::new();
            let mut wire = http1::server(io, framing);
            let read = async {
                session.slot(seq, &share).await;
                let mut len = placed.len();
                if len > handler.options.post {
                    return Err(bad("HTTP body exceeds limit"));
                }
                let placed_len = len;
                handler.reserve(&mut reservation, len).await;
                chunks.push_back(Bytes::from(placed));
                // Chunks share the buffer they were read into, so a body that trickles in does
                // not hold a buffer per read.
                let mut buf = bytes::BytesMut::new();
                loop {
                    if buf.capacity() == 0 {
                        buf.reserve(16 * 1024);
                    }
                    let read = wire.read_buf(&mut buf).await?;
                    if read == 0 {
                        return Ok(len > placed_len);
                    }
                    len += read;
                    if len > handler.options.post {
                        return Err(bad("HTTP body exceeds limit"));
                    }
                    handler.reserve(&mut reservation, read).await;
                    chunks.push_back(buf.split().freeze());
                }
            };
            let body = match tokio::time::timeout(timeout, read).await {
                Ok(Ok(body)) => body,
                failed => {
                    session.cancel(seq);
                    failed.map_err(|_| bad("XHTTP packet body timeout"))??;
                    unreachable!("a body that was read")
                }
            };
            io = wire.into_io();
            let result = handler.put(&session, seq, chunks, reservation);
            if result.is_ok() {
                session.taken(seq).await;
                let mut extra = extra;
                if !body {
                    extra.push(("cache-control".into(), "no-store".into()));
                }
                let close = head.first.ends_with(" HTTP/1.0")
                    || go::has_token(&head, "connection", "close");
                let tail = if close {
                    "Content-Length: 0\r\nConnection: close\r\n"
                } else {
                    "Content-Length: 0\r\n"
                };
                io.write_all(go::head(200, &extra, tail, &clock).as_bytes())
                    .await?;
                io.flush().await?;
                if close {
                    let _ = io.shutdown().await;
                    return Ok(());
                }
            } else {
                io.write_all(go::head(409, &extra, "Content-Length: 0\r\n", &clock).as_bytes())
                    .await?;
                return result;
            }
        } else {
            let session = match handler.open(call, &id, remote) {
                Ok(session) => session,
                Err(error) => {
                    refuse(io, &head, 409, &extra, &clock, timeout).await?;
                    return Err(error);
                }
            };
            let mut extra = extra;
            extra.extend([
                ("cache-control".into(), "no-store".into()),
                ("x-accel-buffering".into(), "no".into()),
            ]);
            if handler.options.shape.sse() {
                extra.push(("content-type".into(), "text/event-stream".into()));
            }
            io.write_all(
                go::head(200, &extra, "Transfer-Encoding: chunked\r\n", &clock).as_bytes(),
            )
            .await?;
            io.flush().await?;
            return handler
                .handle(
                    call,
                    session,
                    &id,
                    Wire::H1(http1::server(io, framing)),
                    remote,
                )
                .await;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[tokio::test]
    async fn upload_order_duplicates_and_limits() {
        let options = Options::new(
            &crate::Config {
                path: "/x".into(),
                posts: crate::Posts {
                    max_bytes: 4,
                    max_buffered: 2,
                    ..Default::default()
                },
                ..Default::default()
            },
            &Setup::default(),
        )
        .unwrap();
        let (tx, _rx) = mpsc::channel(2);
        let handler = Handler {
            options: Arc::clone(&options),
            sessions: Sessions::default(),
            tx,
            peer: "127.0.0.1:1".parse().unwrap(),
            budget: Arc::new(tokio::sync::Semaphore::new(16)),
            share: share(
                &Shares::default(),
                "127.0.0.1:1".parse().unwrap(),
                4,
                &unlimited(),
            ),
            shares: Shares::default(),
            places: 4,
            unknown: unlimited(),
        };
        let session = handler.session("id", Some(&handler.share)).unwrap();
        let post = |seq: u64, data: &'static [u8]| -> io::Result<bool> {
            if !session.claim(seq, options.buffered, 16)? {
                return Ok(false);
            }
            let permit = Arc::clone(&handler.budget)
                .try_acquire_many_owned(4)
                .unwrap();
            handler
                .put(
                    &session,
                    seq,
                    VecDeque::from([Bytes::from_static(data)]),
                    permit,
                )
                .map(|()| true)
        };
        assert!(post(1, b"next").unwrap());
        assert!(post(1, b"dupe").is_err());
        assert!(
            !post(2, b"over").unwrap(),
            "a packet past the window took a place"
        );
        assert!(post(0, b"large").is_err());
        assert!(post(0, b"head").unwrap());
        let state = lock(&session.state);
        assert_eq!(state.packets[&0].chunks, [&b"head"[..]]);
        assert_eq!(state.packets[&1].chunks, [&b"next"[..]]);
        assert_eq!(handler.budget.available_permits(), 8);
    }

    #[tokio::test]
    async fn only_sessions_waiting_for_their_download_are_limited() {
        let handler = budgeted(POST);
        for i in 0..MAX_UNCLAIMED {
            handler.session(&format!("busy{i}"), None).unwrap();
            handler.sessions.lock().unwrap().map[&format!("busy{i}")]
                .claimed
                .store(true, Ordering::Release);
        }
        let shares = Shares::default();
        for a in 0..SHARES {
            let from = at(&handler, &shares, &format!("10.0.0.{a}:1"));
            for i in 0..MAX_UNCLAIMED / SHARES {
                from.session(&format!("idle{a}/{i}"), Some(&from.share))
                    .expect("sessions with downloads left no room for one without");
            }
        }
        let last = at(&handler, &shares, "10.0.1.0:1");
        assert!(
            last.session("one more", Some(&last.share)).is_err(),
            "more than {MAX_UNCLAIMED} sessions waited for their downloads"
        );
        handler
            .session("download", None)
            .expect("sessions without downloads left no room for a download");
    }

    #[tokio::test]
    async fn one_address_takes_only_its_share_of_waiting_sessions() {
        let handler = budgeted(POST);
        let shares = Shares::default();
        let first = at(&handler, &shares, "[2001:db8::1]:1");
        for i in 0..MAX_UNCLAIMED / SHARES {
            first.session(&format!("{i}"), Some(&first.share)).unwrap();
        }
        let same = at(&handler, &shares, "[2001:db8::2]:2");
        assert!(
            same.session("one more", Some(&same.share)).is_err(),
            "an address took more than its share of waiting sessions"
        );
        let another = at(&handler, &shares, "[2001:db8:0:1::1]:1");
        another
            .session("another address", Some(&another.share))
            .expect("one address left no room for another");
        handler.sessions.lock().unwrap().map["0"].end();
        same.session("one more", Some(&same.share))
            .expect("a session that ended kept its place in the share");
    }

    #[tokio::test(start_paused = true)]
    async fn one_address_takes_only_its_share_of_packets() {
        let handler = budgeted(64 * POST);
        let budget = || handler.budget.available_permits();
        let _first = post(&handler, "first", POST, &[1; 100]).await;
        let _second = post(&handler, "second", POST, &[2; 100]).await;
        assert_eq!(budget(), 64 * POST - 200);
        let _third = post(&handler, "third", POST, &[3; 100]).await;
        assert_eq!(
            budget(),
            64 * POST - 200,
            "a packet past the share of its address was read"
        );
        let shares = Shares::default();
        let _other = post(
            &at(&handler, &shares, "10.0.0.1:1"),
            "other",
            POST,
            &[4; 100],
        )
        .await;
        assert_eq!(
            budget(),
            64 * POST - 300,
            "one address held back another's packet"
        );
        let first = Arc::clone(&handler.sessions.lock().unwrap().map["first"]);
        first.end();
        tokio::time::sleep(Duration::from_secs(1)).await;
        assert_eq!(
            budget(),
            64 * POST - 400,
            "a packet waiting for its place was not read once there was one"
        );
    }

    #[tokio::test]
    async fn packets_the_reader_takes_next_let_their_places_go() {
        let handler = budgeted(64 * POST);
        let session = handler.session("id", Some(&handler.share)).unwrap();
        let fill = |seq: u64| {
            let permit = Arc::clone(&handler.budget)
                .try_acquire_many_owned(1)
                .unwrap();
            session
                .fill(seq, VecDeque::from([Bytes::from_static(b"x")]), permit)
                .unwrap();
        };
        let free = || handler.share.packets.available_permits();
        for seq in [1, 2] {
            session.admit(seq, 8, POST).await.unwrap();
            session.slot(seq, &handler.share).await;
            fill(seq);
        }
        assert_eq!(
            free(),
            0,
            "packets ahead of a missing one let their places go"
        );
        session.admit(0, 8, POST).await.unwrap();
        tokio::time::timeout(Duration::from_secs(1), session.slot(0, &handler.share))
            .await
            .expect("the packet the reader waits for waited for later ones");
        fill(0);
        assert_eq!(
            free(),
            0,
            "packets let their places go before a download came"
        );
        session.claimed.store(true, Ordering::Release);
        lock(&session.state).settle();
        assert_eq!(free(), 2, "packets the reader takes next held their places");
    }

    #[tokio::test(start_paused = true)]
    async fn only_clients_nobody_knows_are_held_to_their_share() {
        let handler = budgeted(64 * POST);
        let budget = || handler.budget.available_permits();
        let free = || handler.share.packets.available_permits();
        let session = |id: &str| {
            let session = handler.session(id, Some(&handler.share)).unwrap();
            session.claimed.store(true, Ordering::Release);
            lock(&session.state).waiting = None;
            session
        };
        let first = session("first");
        let _first = post(&handler, "first", POST, &[1; 100]).await;
        let _second = post(&handler, "second", POST, &[2; 100]).await;
        assert_eq!(free(), 0);
        session("third");
        let _third = post(&handler, "third", POST, &[3; 100]).await;
        assert_eq!(
            budget(),
            64 * POST - 200,
            "a packet of a client nobody knows was read past its address's share"
        );
        first.authenticate();
        tokio::time::sleep(Duration::from_secs(1)).await;
        assert_eq!(
            budget(),
            64 * POST - 300,
            "an authenticated client kept its place in its address's share"
        );
        assert_eq!(free(), 0);
        let mut known = Vec::new();
        for i in 0..4 {
            let id = format!("known{i}");
            session(&id).authenticate();
            known.push(post(&handler, &id, POST, &[4; 100]).await);
        }
        assert_eq!(
            budget(),
            64 * POST - 700,
            "authenticated clients were held to their address's share"
        );
    }

    /// Clients nobody knows, from however many addresses, leave places to those it knows.
    #[tokio::test(start_paused = true)]
    async fn clients_nobody_knows_leave_places_to_known_ones() {
        let mut handler = Arc::into_inner(budgeted(64 * POST)).unwrap();
        handler.unknown = Arc::new(tokio::sync::Semaphore::new(3));
        let handler = Arc::new(handler);
        let budget = || handler.budget.available_permits();
        let shares = Shares::default();
        let (a, b) = (
            at(&handler, &shares, "10.0.0.1:1"),
            at(&handler, &shares, "10.0.0.2:1"),
        );
        let session = |from: &Arc<Handler>, id: &str| {
            let session = from.session(id, Some(&from.share)).unwrap();
            session.claimed.store(true, Ordering::Release);
            lock(&session.state).waiting = None;
            session
        };
        let mut held = Vec::new();
        let first = session(&a, "a1");
        for (from, id) in [(&a, "a1"), (&a, "a2"), (&b, "b1"), (&b, "b2")] {
            if id != "a1" {
                session(from, id);
            }
            held.push(post(from, id, POST, &[1; 100]).await);
        }
        assert_eq!(
            budget(),
            64 * POST - 300,
            "clients nobody knows were read past the places they all share"
        );
        first.authenticate();
        tokio::time::sleep(Duration::from_secs(1)).await;
        assert_eq!(
            budget(),
            64 * POST - 400,
            "an authenticated client kept its place"
        );
        session(&b, "known").authenticate();
        held.push(post(&b, "known", POST, &[2; 100]).await);
        assert_eq!(
            budget(),
            64 * POST - 500,
            "a known client waited for the places of those nobody knows"
        );
    }

    const POST: usize = 1000;

    fn budgeted(budget: usize) -> Arc<Handler> {
        let options = Options::new(
            &crate::Config {
                path: "/x".into(),
                x_padding_bytes: 10,
                posts: crate::Posts {
                    max_bytes: POST as u32,
                    ..Default::default()
                },
                ..Default::default()
            },
            &Setup::default(),
        )
        .unwrap();
        let (tx, _) = mpsc::channel(1);
        Arc::new(Handler {
            options,
            sessions: Sessions::default(),
            tx,
            peer: "127.0.0.1:1".parse().unwrap(),
            budget: Arc::new(tokio::sync::Semaphore::new(budget)),
            share: share(
                &Shares::default(),
                "127.0.0.1:1".parse().unwrap(),
                2,
                &unlimited(),
            ),
            shares: Shares::default(),
            places: 2,
            unknown: unlimited(),
        })
    }

    /// A connection of `handler`'s inbound from `peer`.
    fn at(handler: &Handler, shares: &Shares, peer: &str) -> Arc<Handler> {
        let peer = peer.parse().unwrap();
        Arc::new(Handler {
            options: Arc::clone(&handler.options),
            sessions: Arc::clone(&handler.sessions),
            tx: handler.tx.clone(),
            peer,
            budget: Arc::clone(&handler.budget),
            share: share(shares, peer, 2, &handler.unknown),
            shares: Arc::clone(shares),
            places: 2,
            unknown: Arc::clone(&handler.unknown),
        })
    }

    fn unlimited() -> Arc<tokio::sync::Semaphore> {
        Arc::new(tokio::sync::Semaphore::new(1 << 20))
    }

    /// A connection that announced packet 0 of session `id`, `length` bytes long, and sent
    /// `body` of it.
    async fn post(
        handler: &Arc<Handler>,
        id: &str,
        length: usize,
        body: &[u8],
    ) -> tokio::io::DuplexStream {
        post_with(handler, id, length, body, "").await
    }

    /// `post`, with the request's `headers`.
    async fn post_with(
        handler: &Arc<Handler>,
        id: &str,
        length: usize,
        body: &[u8],
        headers: &str,
    ) -> tokio::io::DuplexStream {
        let (mut client, server) = tokio::io::duplex(64 * 1024);
        ours_api::task::spawn(h1_loop(
            Stream::Boxed(Box::new(server)),
            Arc::clone(handler),
            Duration::from_secs(60),
        ));
        let head = format!(
            "POST /x/{id}/0?x_padding=XXXXXXXXXXXXXXXX HTTP/1.1\r\nHost: a\r\n{headers}Content-Length: {length}\r\n\r\n"
        );
        client.write_all(head.as_bytes()).await.unwrap();
        client.write_all(body).await.unwrap();
        tokio::time::sleep(Duration::from_secs(1)).await;
        client
    }

    #[tokio::test(start_paused = true)]
    async fn clients_behind_a_trusted_proxy_take_their_own_shares() {
        use ours_codec::types::{IpPrefix, Listable, Prefixable};
        let options = Options::new(
            &crate::Config {
                path: "/x".into(),
                x_padding_bytes: 10,
                trusted_proxies: Listable(vec![Prefixable(
                    IpPrefix::parse("173.245.48.0/20").unwrap(),
                )]),
                ..Default::default()
            },
            &Setup::default(),
        )
        .unwrap();
        let (tx, _) = mpsc::channel(1);
        let shares = Shares::default();
        let handler = Arc::new(Handler {
            options,
            sessions: Sessions::default(),
            tx,
            peer: "173.245.49.1:443".parse().unwrap(),
            budget: Arc::new(tokio::sync::Semaphore::new(64 * POST)),
            share: share(
                &shares,
                "173.245.49.1:443".parse().unwrap(),
                2,
                &unlimited(),
            ),
            shares: Arc::clone(&shares),
            places: 2,
            unknown: unlimited(),
        });
        let from = |client: &str| format!("X-Forwarded-For: 6.6.6.6, {client}\r\n");
        let accepted = |handler: &Handler, id: &str| lock(&handler.sessions).map.contains_key(id);
        let first = handler.share("203.0.113.9:443".parse().unwrap());
        for i in 1..MAX_UNCLAIMED / SHARES {
            handler.session(&format!("{i}"), Some(&first)).unwrap();
        }
        let _last = post_with(&handler, "last", 1, b"x", &from("203.0.113.9")).await;
        assert!(
            accepted(&handler, "last"),
            "a client's request was refused within its share"
        );
        let _over = post_with(&handler, "over", 1, b"x", &from("203.0.113.9")).await;
        assert!(
            !accepted(&handler, "over"),
            "a client behind a trusted proxy took more than its share"
        );
        let _other = post_with(&handler, "other", 1, b"x", &from("203.0.113.10")).await;
        assert!(
            accepted(&handler, "other"),
            "clients behind one trusted proxy shared one share"
        );
        // Whatever encoding it is in, the last field is the last hop.
        let unreadable = from("203.0.113.9") + "X-Forwarded-For: é\r\n";
        let _odd = post_with(&handler, "odd", 1, b"x", &unreadable).await;
        assert!(
            accepted(&handler, "odd"),
            "an address before an unreadable hop was taken for the client's"
        );

        let untrusted = at(&handler, &shares, "198.51.100.1:443");
        for i in 0..MAX_UNCLAIMED / SHARES {
            untrusted
                .session(&format!("untrusted{i}"), Some(&untrusted.share))
                .unwrap();
        }
        let _forged = post_with(&untrusted, "forged", 1, b"x", &from("203.0.113.11")).await;
        assert!(
            !accepted(&untrusted, "forged"),
            "an untrusted peer's X-Forwarded-For chose its share"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn a_packet_holds_the_budget_only_for_what_arrived() {
        let handler = budgeted(4 * POST);
        let _silent = post(&handler, "silent", POST, b"").await;
        assert_eq!(
            handler.budget.available_permits(),
            4 * POST,
            "a packet announced and not sent took the budget"
        );
        let _slow = post(&handler, "slow", POST, &[0; 600]).await;
        assert_eq!(handler.budget.available_permits(), 4 * POST - 600);
    }

    #[tokio::test(start_paused = true)]
    async fn a_packet_waits_for_the_budget_instead_of_failing() {
        let handler = budgeted(POST);
        let _first = post(&handler, "first", POST, &[1; POST]).await;
        assert_eq!(handler.budget.available_permits(), 0);
        let mut second = post(&handler, "second", POST, &[2; POST]).await;
        let mut answer = [0u8; 1];
        assert!(
            tokio::time::timeout(Duration::from_secs(5), second.read(&mut answer))
                .await
                .is_err(),
            "a packet past the budget was answered or cut off rather than held back"
        );
        let first = Arc::clone(&handler.sessions.lock().unwrap().map["first"]);
        first.end();
        tokio::time::sleep(Duration::from_secs(1)).await;
        let second = Arc::clone(&handler.sessions.lock().unwrap().map["second"]);
        let state = second.state.lock().unwrap();
        let held: usize = state.packets[&0].chunks.iter().map(Bytes::len).sum();
        assert_eq!(held, POST, "the held back packet once the budget was free");
    }

    /// What `h1_loop` answers `request` with once it closes the connection.
    async fn answered(handler: &Arc<Handler>, request: &str) -> String {
        let (mut client, server) = tokio::io::duplex(1024 * 1024);
        ours_api::task::spawn(h1_loop(
            Stream::Boxed(Box::new(server)),
            Arc::clone(handler),
            Duration::from_secs(60),
        ));
        client.write_all(request.as_bytes()).await.unwrap();
        let mut answer = Vec::new();
        let read = client.read_to_end(&mut answer);
        let closed = tokio::time::timeout(Duration::from_secs(5), read).await;
        let answer = String::from_utf8(answer).unwrap();
        assert!(closed.is_ok(), "the connection was kept: {answer:?}");
        answer
    }

    #[tokio::test(start_paused = true)]
    async fn a_packet_may_be_the_last_on_its_connection() {
        for (version, headers, len) in [
            ("1.0", "Transfer-Encoding: chunked\r\n", 0),
            (
                "1.1",
                "Transfer-Encoding: chunked\r\nConnection: close\r\n",
                5,
            ),
        ] {
            let handler = budgeted(POST);
            let session = handler.session("s", None).unwrap();
            let taken = async {
                tokio::time::sleep(Duration::from_secs(1)).await;
                let packet: usize = {
                    let state = session.state.lock().unwrap();
                    state.packets[&0].chunks.iter().map(Bytes::len).sum()
                };
                session.end();
                packet
            };
            let request = format!(
                "POST /x/s/0?x_padding=XXXXXXXXXXXXXXXX HTTP/{version}\r\nHost: a\r\n{headers}\r\n5\r\nhello\r\n0\r\n\r\nGET / HTTP/1.1\r\nHost: a\r\n\r\n"
            );
            let (answer, packet) = tokio::join!(answered(&handler, &request), taken);
            assert_eq!(packet, len, "bytes of the packet's body, HTTP/{version}");
            assert!(answer.starts_with("HTTP/1.1 200 OK\r\n"), "{answer:?}");
            assert!(answer.contains("\r\nConnection: close\r\n"), "{answer:?}");
            assert_eq!(answer.matches("HTTP/1.").count(), 1, "{answer:?}");
        }
    }

    #[tokio::test(start_paused = true)]
    async fn a_request_framed_two_ways_is_refused() {
        for (method, path, version) in [
            ("POST", "s/0", "1.1"),
            ("POST", "s/0", "1.0"),
            ("POST", "s", "1.1"),
            ("POST", "", "1.1"),
            ("GET", "s", "1.1"),
        ] {
            let handler = budgeted(POST);
            let request = format!(
                "{method} /x/{path}?x_padding=XXXXXXXXXXXXXXXX HTTP/{version}\r\nHost: a\r\nTransfer-Encoding: chunked\r\nContent-Length: 15\r\n\r\n5\r\nhello\r\n0\r\n\r\nGET / HTTP/1.1\r\nHost: a\r\n\r\n"
            );
            let answer = answered(&handler, &request).await;
            let status = format!("HTTP/{version} 400 Bad Request\r\n");
            assert!(answer.starts_with(&status), "{request:?}: {answer:?}");
            assert_eq!(answer.matches("HTTP/1.").count(), 1, "{answer:?}");
            let sessions = handler.sessions.lock().unwrap().map.len();
            assert_eq!(sessions, 0, "{request:?}: sessions opened");
        }
    }

    #[tokio::test(start_paused = true)]
    async fn a_refused_body_is_not_waited_for_forever() {
        let handler = budgeted(POST);
        let (mut client, server) = tokio::io::duplex(1024);
        let server = Stream::Boxed(Box::new(server));
        let serving = h1_loop(server, handler, Duration::from_secs(1));
        client
            .write_all(b"POST /other HTTP/1.1\r\nHost: a\r\nContent-Length: 5\r\n\r\nhel")
            .await
            .unwrap();
        let ended = tokio::time::timeout(Duration::from_secs(5), serving).await;
        assert!(ended.is_ok(), "the connection waits for the rest");
    }

    #[tokio::test(start_paused = true)]
    async fn a_body_left_unread_is_not_the_next_request() {
        let handler = budgeted(POST);
        let hidden = "GET /hidden HTTP/1.1\r\nHost: a\r\n\r\n";
        let last = "GET /last HTTP/1.1\r\nHost: a\r\nConnection: close\r\n\r\n";
        let preflight = "Access-Control-Request-Method: POST\r\n";
        let length = hidden.len();
        for (request, headers, answers) in [
            (
                "OPTIONS /x/ HTTP/1.1",
                format!("{preflight}Content-Length: {length}\r\n"),
                2,
            ),
            (
                "OPTIONS /x/ HTTP/1.1",
                format!("{preflight}Content-Length: 300000\r\n"),
                1,
            ),
            (
                "OPTIONS /x/ HTTP/1.1",
                format!("{preflight}Transfer-Encoding: chunked\r\n"),
                1,
            ),
            (
                "POST /x/ HTTP/1.1",
                format!("Content-Length: {length}\r\n"),
                2,
            ),
            (
                "POST /other HTTP/1.1",
                format!("Content-Length: {length}\r\n"),
                2,
            ),
            (
                "POST /other HTTP/1.1",
                format!("Content-Length: {length}\r\nTransfer-Encoding: chunked\r\n"),
                1,
            ),
            (
                "POST /other HTTP/1.0",
                "Connection: keep-alive\r\nTransfer-Encoding: chunked\r\n".into(),
                1,
            ),
        ] {
            let request = format!("{request}\r\nHost: a\r\n{headers}\r\n{hidden}{last}");
            let answer = answered(&handler, &request).await;
            assert_eq!(
                answer.matches("HTTP/1.").count(),
                answers,
                "{request:?}: {answer:?}"
            );
        }
    }
}
