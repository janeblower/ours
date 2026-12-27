//! Owned TCP/UDP zerocopy writes. The completion collector, not the sending task, owns buffers
//! until Linux releases them. Shared UDP sockets share one ID sequence via SO_COOKIE.
use crate::lock;
use ours_sys::cmsg;
use std::{
    collections::{BTreeMap, HashMap, HashSet, VecDeque},
    io::{self, IoSlice},
    net::SocketAddr,
    ops::Range,
    os::fd::{AsFd, BorrowedFd, OwnedFd},
    sync::{
        Arc, Mutex, OnceLock, Weak,
        atomic::{AtomicBool, AtomicU8, AtomicU32, AtomicUsize, Ordering},
        mpsc,
    },
    task::{Context, Poll, ready},
    time::{Duration, Instant},
};
use tokio::io::Interest;
use tokio::io::unix::AsyncFd;
use tokio::net::{TcpStream, UdpSocket};
// Linux UAPI linux/errqueue.h (not exported by the current libc crate).
const ORIGIN_ZEROCOPY: u8 = 5;
const CODE_COPIED: u8 = 1;
const MAX_IDENTITIES: usize = 4096;
pub const MIN_WRITE: usize = 10 * 1024;
const MAX_BYTES: usize = 16 * 1024 * 1024;
static IN_FLIGHT: AtomicUsize = AtomicUsize::new(0);
/// Slices in one zerocopy send at most.
pub const MAX_SLICES: usize = 64;
/// Data a zerocopy send leaves with the kernel until it reports the send complete. The value is
/// boxed before [`Owned::slices`] is asked for them and stays so until then, so the slices only
/// have to lie in memory the value owns or keeps alive.
pub trait Owned: Send + Sync + 'static {
    /// Fills `out` with the data to send, in order; how many slices it filled.
    fn slices<'a>(&'a self, out: &mut [IoSlice<'a>]) -> usize;
}
/// A whole shared buffer.
impl<B: AsRef<[u8]> + Send + Sync + 'static> Owned for Arc<B> {
    fn slices<'a>(&'a self, out: &mut [IoSlice<'a>]) -> usize {
        match out.first_mut() {
            Some(slot) => {
                *slot = IoSlice::new((**self).as_ref());
                1
            }
            None => 0,
        }
    }
}
/// Ranges of a shared buffer, in order.
pub struct Ranges<B>(pub Arc<B>, pub Vec<Range<usize>>);
impl<B: AsRef<[u8]> + Send + Sync + 'static> Owned for Ranges<B> {
    fn slices<'a>(&'a self, out: &mut [IoSlice<'a>]) -> usize {
        let bytes = (*self.0).as_ref();
        let mut count = 0;
        for (slot, range) in out.iter_mut().zip(&self.1) {
            *slot = IoSlice::new(&bytes[range.clone()]);
            count += 1;
        }
        count
    }
}
struct Reservation(usize);
impl Reservation {
    fn new(bytes: usize) -> io::Result<Self> {
        let mut current = IN_FLIGHT.load(Ordering::Relaxed);
        loop {
            let next = current
                .checked_add(bytes)
                .filter(|n| *n <= MAX_BYTES)
                .ok_or(io::ErrorKind::Unsupported)?;
            match IN_FLIGHT.compare_exchange_weak(
                current,
                next,
                Ordering::Relaxed,
                Ordering::Relaxed,
            ) {
                Ok(_) => return Ok(Self(bytes)),
                Err(observed) => current = observed,
            }
        }
    }
}
impl Drop for Reservation {
    fn drop(&mut self) {
        IN_FLIGHT.fetch_sub(self.0, Ordering::Relaxed);
    }
}
struct Pending {
    _owner: Box<dyn Owned>,
    _reservation: Reservation,
}
/// How far zerocopy goes: `runtime.zerocopy` of the configuration, which [`set_extent`] sets.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Extent {
    /// Every send copies.
    Off,
    /// A whole buffer the relay read itself into a plain TCP socket, and UDP batches.
    #[default]
    Basic,
    /// Also the relay's ranges and pieces into a plain TCP socket and the record batches of our
    /// TLS, with at most [`ALL_IN_FLIGHT`] sends in flight on a TCP socket.
    All,
}
/// What `OURS_ZEROCOPY` asks for: `0` turns zerocopy off and `all` makes it go all the way,
/// whatever the configuration says; `force` keeps it on a route the kernel copies for (between
/// namespaces the copy falls to the receiving CPU, so a bench can see what a sender saves on a
/// real NIC); anything else or nothing leaves it to the configuration.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct Env {
    extent: Option<Extent>,
    forced: bool,
}
fn parse_env(value: Option<&std::ffi::OsStr>) -> Env {
    match value.and_then(|v| v.to_str()) {
        Some("0") => Env {
            extent: Some(Extent::Off),
            forced: false,
        },
        Some("all") => Env {
            extent: Some(Extent::All),
            forced: false,
        },
        Some("force") => Env {
            extent: None,
            forced: true,
        },
        _ => Env::default(),
    }
}
static ENV: OnceLock<Env> = OnceLock::new();
/// `OURS_UDP_ZEROCOPY=0` keeps UDP sends copying.
static UDP_OFF: std::sync::LazyLock<bool> =
    std::sync::LazyLock::new(|| std::env::var_os("OURS_UDP_ZEROCOPY").is_some_and(|v| v == "0"));
fn env() -> Env {
    *ENV.get_or_init(|| parse_env(std::env::var_os("OURS_ZEROCOPY").as_deref()))
}
/// Forces zerocopy on, as `OURS_ZEROCOPY=force` does, unless the variable was already read: for
/// tests over loopback, which copies. Whether it is forced now.
pub fn force() -> bool {
    ENV.get_or_init(|| Env {
        extent: None,
        forced: true,
    })
    .forced
}
/// One for the process, not one per instance, as the rest of zerocopy is: one collector of
/// completions, one registry of the buffers the kernel holds and one count in flight serve every
/// socket, `OURS_ZEROCOPY` overrides it for the process, and the relay reads it on every route.
static EXTENT: AtomicU8 = AtomicU8::new(Extent::Basic as u8);
/// Sets how far zerocopy goes from the next send on, unless `OURS_ZEROCOPY` overrides it.
pub fn set_extent(extent: Extent) {
    EXTENT.store(extent as u8, Ordering::Relaxed);
}
/// How far zerocopy goes now.
pub fn extent() -> Extent {
    env()
        .extent
        .unwrap_or_else(|| match EXTENT.load(Ordering::Relaxed) {
            0 => Extent::Off,
            2 => Extent::All,
            _ => Extent::Basic,
        })
}
/// Whether zerocopy goes [`Extent::All`] the way now.
pub fn all() -> bool {
    extent() == Extent::All
}
fn enabled() -> bool {
    extent() != Extent::Off
}
fn forced() -> bool {
    env().forced
}
const MAX_IN_FLIGHT: usize = 8;
/// Sends in flight on one TCP socket at most with [`Extent::All`]. Each holds a buffer the next
/// read cannot take; with eight, memory grew by 10–16 MiB on a TLS relay without it going faster.
pub const ALL_IN_FLIGHT: usize = 2;
type Shared = Arc<Mutex<State>>;
#[derive(Clone, Copy, Debug, Default)]
pub struct Stats {
    pub sent: u64,
    pub completed: u64,
    pub copied: bool,
    pub pending: usize,
}
struct Identity {
    next: AtomicU32,
    enabled: AtomicBool,
}
struct Entry {
    state: Weak<Mutex<State>>,
    identity: Arc<Identity>,
    /// The socket's inode, by which `/proc/self/fd` tells whether it is still open.
    inode: u64,
}
struct State {
    socket: OwnedFd,
    cookie: u64,
    /// A TCP socket's identity is retired with its state: kept for a later writer of the same
    /// socket, which goes on from the kernel's count, until new sockets need the room.
    stream: bool,
    pending: BTreeMap<u32, Pending>,
    identity: Arc<Identity>,
    listed: bool,
    stats: Stats,
}
impl Drop for State {
    fn drop(&mut self) {
        if self.stream {
            let mut registry = registry();
            let mut retired = lock(retired());
            retired.push_back(self.cookie);
            if retired.len() > MAX_IDENTITIES {
                forget_retired(&mut registry, &mut retired, 1);
            }
        }
    }
}
/// The cookies of TCP sockets whose state is gone, oldest first.
fn retired() -> &'static Mutex<VecDeque<u64>> {
    static RETIRED: OnceLock<Mutex<VecDeque<u64>>> = OnceLock::new();
    RETIRED.get_or_init(Default::default)
}
/// Drops the identities of the `count` oldest retired sockets that no sender took up again.
fn forget_retired(registry: &mut HashMap<u64, Entry>, retired: &mut VecDeque<u64>, count: usize) {
    for cookie in retired.drain(..count.min(retired.len())) {
        if registry
            .get(&cookie)
            .is_some_and(|entry| entry.state.strong_count() == 0)
        {
            registry.remove(&cookie);
        }
    }
}
impl State {
    fn drain(&mut self) {
        let State {
            socket,
            pending,
            identity,
            stats,
            ..
        } = self;
        drain(socket.as_fd(), |done| {
            if done.errno != 0 || done.origin != ORIGIN_ZEROCOPY {
                return;
            }
            if done.code == CODE_COPIED && !forced() {
                identity.enabled.store(false, Ordering::Relaxed); // Loopback and copying routes should use ordinary writes after this probe.
                stats.copied = true;
            }
            let before = pending.len();
            pending.retain(|id, _| !done.covers(*id));
            stats.completed += (before - pending.len()) as u64;
        });
    }
}
/// What `struct sock_extended_err` of linux/errqueue.h tells: for a zerocopy completion, the
/// range of send IDs from `info` to `data` and whether the kernel copied after all.
struct Completion {
    errno: u32,
    origin: u8,
    code: u8,
    info: u32,
    data: u32,
}
impl Completion {
    fn parse(bytes: &[u8]) -> Option<Completion> {
        let word = |at: usize| Some(u32::from_ne_bytes(bytes.get(at..at + 4)?.try_into().ok()?));
        Some(Completion {
            errno: word(0)?,
            origin: *bytes.get(4)?,
            code: *bytes.get(6)?,
            info: word(8)?,
            data: word(12)?,
        })
    }
    /// Whether the kernel is done with the send `id`; the IDs wrap around.
    fn covers(&self, id: u32) -> bool {
        id.wrapping_sub(self.info) <= self.data.wrapping_sub(self.info)
    }
}
/// Reads the socket's error queue empty, handing each extended error it held to `completed`.
fn drain(socket: BorrowedFd<'_>, mut completed: impl FnMut(Completion)) {
    // The extended error and the offender's address, `sockaddr_in6` at most, and a spare message.
    let mut control = ours_sys::Control::<{ cmsg::space(16 + 28) + cmsg::space(28) }>::default();
    let mut byte = [0];
    // A truncated control message still holds the extended error, which comes first.
    while let Ok(message) = ours_sys::recvmsg(
        socket,
        &mut byte,
        &mut control,
        libc::MSG_ERRQUEUE | libc::MSG_DONTWAIT,
    ) {
        for (level, kind, data) in cmsg::messages(&control.0[..message.control_len]) {
            if matches!(
                (level, kind),
                (libc::SOL_IP, libc::IP_RECVERR) | (libc::SOL_IPV6, libc::IPV6_RECVERR)
            ) && let Some(done) = Completion::parse(data)
            {
                completed(done);
            }
        }
    }
}
fn collector() -> io::Result<mpsc::Sender<Shared>> {
    static COLLECTOR: OnceLock<Result<mpsc::Sender<Shared>, String>> = OnceLock::new();
    COLLECTOR
        .get_or_init(|| {
            let (tx, rx) = mpsc::channel::<Shared>();
            std::thread::Builder::new()
                .name("udp-zerocopy".into())
                .spawn(move || {
                    let mut active: Vec<Shared> = Vec::new();
                    loop {
                        let received = if active.is_empty() {
                            rx.recv().map_err(|_| mpsc::RecvTimeoutError::Disconnected)
                        } else {
                            rx.recv_timeout(Duration::from_millis(5))
                        };
                        match received {
                            Ok(state) => active.push(state),
                            Err(mpsc::RecvTimeoutError::Disconnected) => break,
                            Err(mpsc::RecvTimeoutError::Timeout) => {}
                        }
                        active.extend(rx.try_iter());
                        active.retain(|shared| {
                            let mut state = lock(shared);
                            state.drain();
                            let pending = !state.pending.is_empty();
                            if !pending {
                                state.listed = false;
                            }
                            pending
                        });
                    }
                })
                .map_err(|e| e.to_string())?;
            Ok(tx)
        })
        .clone()
        .map_err(io::Error::other)
}
fn registry() -> std::sync::MutexGuard<'static, HashMap<u64, Entry>> {
    static REGISTRY: OnceLock<Mutex<HashMap<u64, Entry>>> = OnceLock::new();
    lock(REGISTRY.get_or_init(Default::default))
}
fn state(socket: &impl AsFd) -> io::Result<Shared> {
    let cookie = rustix::net::sockopt::socket_cookie(socket)?;
    let mut registry = registry();
    if let Some(shared) = registry
        .get(&cookie)
        .and_then(|entry| entry.state.upgrade())
    {
        return Ok(shared);
    }
    // Keep a bounded identity/counter after the last sender disappears: SO_ZEROCOPY's
    // counter belongs to the socket, which may outlive a flow (e.g. Shadowsocks replies).
    // Never evict an identity and restart its ID sequence on a still-live socket.
    if !registry.contains_key(&cookie) && registry.len() >= MAX_IDENTITIES {
        let mut retired = lock(retired());
        while registry.len() >= MAX_IDENTITIES && !retired.is_empty() {
            forget_retired(&mut registry, &mut retired, 1);
        }
        drop(retired);
        if registry.len() >= MAX_IDENTITIES {
            forget_closed(&mut registry);
        }
    }
    let identity = match registry.get(&cookie) {
        Some(entry) => Arc::clone(&entry.identity),
        // A socket that sent with zerocopy under an identity since forgotten has a count of
        // sends the kernel goes on from: completions numbered from 0 would never match.
        None if crate::int(socket, libc::SOL_SOCKET, libc::SO_ZEROCOPY)? != 0 => {
            return Err(io::ErrorKind::Unsupported.into());
        }
        None if registry.len() < MAX_IDENTITIES => Arc::new(Identity {
            next: AtomicU32::new(0),
            enabled: AtomicBool::new(true),
        }),
        None => {
            static WARNED: AtomicBool = AtomicBool::new(false);
            if !WARNED.swap(true, Ordering::Relaxed) {
                tracing::warn!(
                    "zerocopy: {MAX_IDENTITIES} sockets open with it; new sockets copy instead"
                );
            }
            return Err(io::ErrorKind::Unsupported.into());
        }
    };
    if !identity.enabled.load(Ordering::Relaxed) {
        return Err(io::ErrorKind::Unsupported.into());
    }
    crate::set_int(socket, libc::SOL_SOCKET, libc::SO_ZEROCOPY, 1)?;
    let stream = rustix::net::sockopt::socket_type(socket)
        .is_ok_and(|kind| kind == rustix::net::SocketType::STREAM);
    let shared = Arc::new(Mutex::new(State {
        socket: socket.as_fd().try_clone_to_owned()?,
        cookie,
        stream,
        pending: BTreeMap::new(),
        identity: Arc::clone(&identity),
        listed: false,
        stats: Stats::default(),
    }));
    let inode = rustix::fs::fstat(socket)?.st_ino;
    registry.insert(
        cookie,
        Entry {
            state: Arc::downgrade(&shared),
            identity,
            inode,
        },
    );
    Ok(shared)
}
/// Drops the identities of sockets no longer open in the process: a UDP socket's outlives its
/// last sender, and a cookie is never reused, so a closed one's would hold its slot for good.
/// At most once a second, as a registry full of open sockets would walk every descriptor on
/// each new one.
fn forget_closed(registry: &mut HashMap<u64, Entry>) {
    static NEXT: Mutex<Option<Instant>> = Mutex::new(None);
    let now = Instant::now();
    let mut next = lock(&NEXT);
    if next.is_some_and(|next| now < next) {
        return;
    }
    *next = Some(now + Duration::from_secs(1));
    let Ok(descriptors) = std::fs::read_dir("/proc/self/fd") else {
        return;
    };
    let open: HashSet<u64> = descriptors
        .flatten()
        .filter_map(|descriptor| std::fs::read_link(descriptor.path()).ok())
        .filter_map(|target| {
            target
                .to_str()?
                .strip_prefix("socket:[")?
                .strip_suffix(']')?
                .parse()
                .ok()
        })
        .collect();
    registry.retain(|_, entry| entry.state.strong_count() > 0 || open.contains(&entry.inode));
}
/// The socket's cookie, by which [`stats`] finds it once the socket has been handed on.
pub fn cookie(socket: &impl AsFd) -> io::Result<u64> {
    Ok(rustix::net::sockopt::socket_cookie(socket)?)
}
/// What zerocopy did on the socket with `cookie` so far, while a sender keeps it prepared.
pub fn stats(cookie: u64) -> Option<Stats> {
    let shared = registry().get(&cookie)?.state.upgrade()?;
    let mut state = lock(&shared);
    state.drain();
    Some(Stats {
        pending: state.pending.len(),
        ..state.stats
    })
}
#[derive(Default)]
pub struct Cache {
    /// The socket's state once probed: `Some(None)` where zerocopy was refused.
    state: Option<Option<Shared>>,
}
impl Cache {
    /// Probes the socket once. A known copying route stays disabled.
    pub fn prepare(&mut self, socket: &impl AsFd) -> bool {
        enabled()
            && self
                .state
                .get_or_insert_with(|| state(socket).ok())
                .as_ref()
                .is_some_and(|state| lock(state).identity.enabled.load(Ordering::Relaxed))
    }
    /// On success data belongs to completion tracking. On error ownership is restored for
    /// the ordinary copying fallback, with exactly the same datagram bytes and boundaries.
    pub fn send(
        &mut self,
        socket: &UdpSocket,
        data: &mut Option<Box<[u8]>>,
        destination: SocketAddr,
        segment_size: u16,
    ) -> io::Result<()> {
        if *UDP_OFF {
            return Err(io::ErrorKind::Unsupported.into());
        }
        let owner = Arc::new(
            data.take()
                .ok_or_else(|| io::Error::other("missing zerocopy buffer"))?,
        );
        match self.send_owned(
            socket,
            Box::new(Arc::clone(&owner)),
            Some(destination),
            Some(segment_size),
        ) {
            Ok(_) => Ok(()),
            Err(error) => {
                *data = Some(Arc::try_unwrap(owner).expect("failed send cannot retain its buffer"));
                Err(error)
            }
        }
    }
    /// Sends what `owner` holds as one `sendmsg`; the owner stays pinned across partial writes
    /// and task cancellation. Fails with `Unsupported`, sending nothing, below [`MIN_WRITE`]
    /// bytes or while the socket has as many sends in flight as it may: the caller sends the
    /// same bytes by copying then.
    pub fn send_tcp_owned(&mut self, socket: &TcpStream, owner: impl Owned) -> io::Result<usize> {
        self.send_owned(socket, Box::new(owner), None, None)
    }
    /// Sends `iov` by MSG_ZEROCOPY, leaving the kernel the same bytes in what `owner` makes,
    /// or by `writev` where zerocopy does not take them.
    pub fn send_or_writev<O: Owned>(
        &mut self,
        socket: &TcpStream,
        iov: &[IoSlice<'_>],
        owner: impl FnOnce() -> O,
    ) -> io::Result<usize> {
        let held: usize = iov.iter().map(|slice| slice.len()).sum();
        if held >= MIN_WRITE && self.prepare(socket) {
            match self.send_tcp_owned(socket, owner()) {
                Err(error)
                    if !matches!(
                        error.kind(),
                        io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
                    ) => {}
                result => return result,
            }
        }
        writev(socket.as_fd(), iov)
    }
    fn send_owned(
        &mut self,
        socket: &impl AsFd,
        owner: Box<dyn Owned>,
        destination: Option<SocketAddr>,
        segment_size: Option<u16>,
    ) -> io::Result<usize> {
        let mut iov = [IoSlice::new(&[]); MAX_SLICES];
        let count = owner.slices(&mut iov).min(MAX_SLICES);
        let iov = &iov[..count];
        let length: usize = iov.iter().map(|slice| slice.len()).sum();
        if length < MIN_WRITE || !self.prepare(socket) {
            return Err(io::ErrorKind::Unsupported.into());
        }
        let collector = collector()?;
        let shared = self
            .state
            .as_ref()
            .and_then(Option::as_ref)
            .ok_or(io::ErrorKind::Unsupported)?;
        let mut state = lock(shared);
        state.drain();
        let limit = if state.stream && all() {
            ALL_IN_FLIGHT
        } else {
            MAX_IN_FLIGHT
        };
        if !state.identity.enabled.load(Ordering::Relaxed) || state.pending.len() >= limit {
            return Err(io::ErrorKind::Unsupported.into());
        }
        let next = state.identity.next.load(Ordering::Relaxed);
        if state
            .pending
            .keys()
            .any(|id| next.wrapping_sub(*id) >= u32::MAX / 2)
        {
            return Err(io::ErrorKind::Unsupported.into());
        }
        // Account all the data offered even for a partial write; accounting shared references
        // twice is conservative and keeps cancellation memory bounded process-wide.
        let reservation = Reservation::new(length)?;
        let sent = match crate::udp::send_msg(
            &state.socket,
            iov,
            segment_size,
            destination,
            libc::MSG_ZEROCOPY,
        ) {
            Ok(sent) => sent,
            Err(error) => {
                if !matches!(
                    error.kind(),
                    io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
                ) {
                    state.identity.enabled.store(false, Ordering::Relaxed);
                }
                return Err(error);
            }
        };
        if sent == 0 {
            return Err(io::ErrorKind::WriteZero.into());
        }
        let id = state.identity.next.fetch_add(1, Ordering::Relaxed);
        state.pending.insert(
            id,
            Pending {
                _owner: owner,
                _reservation: reservation,
            },
        );
        state.stats.sent += 1;
        if !state.listed {
            state.listed = true;
            if collector.send(Arc::clone(shared)).is_err() {
                std::mem::forget(Arc::clone(shared));
            }
        }
        Ok(sent)
    }
}
/// A non-blocking `writev` on a socket's descriptor.
pub fn writev(socket: BorrowedFd<'_>, bufs: &[IoSlice<'_>]) -> io::Result<usize> {
    rustix::io::writev(socket, bufs).map_err(io::Error::from)
}
/// Write readiness that a zerocopy completion does not spoil.
///
/// A completion notice raises EPOLLERR, which tokio keeps as a final write-closed state: from
/// then on the socket's own readiness reports a full socket as writable, and a writer that polls
/// it spins until the task's budget runs out, starving whatever else the task does (the other
/// direction of a relay). Once a write finds the socket full right after it was reported
/// writable, writes wait on a registration of their own, made anew whenever a notice reaches it.
#[derive(Default)]
pub struct Writable {
    spoiled: bool,
    waiter: Option<AsyncFd<OwnedFd>>,
    state: Option<Option<Shared>>,
}
impl Writable {
    /// Runs `write`, a non-blocking write on the socket's descriptor, once `socket` takes data.
    pub fn poll_tcp<R>(
        &mut self,
        cx: &mut Context<'_>,
        socket: &TcpStream,
        mut write: impl FnMut(BorrowedFd<'_>) -> io::Result<R>,
    ) -> Poll<io::Result<R>> {
        let mut blocked = false;
        while !self.spoiled {
            ready!(socket.poll_write_ready(cx))?;
            match socket.try_io(Interest::WRITABLE, || write(socket.as_fd())) {
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                    self.spoiled = blocked;
                    blocked = true;
                }
                result => return Poll::Ready(result),
            }
        }
        self.poll_spoiled(cx, socket.as_fd(), write)
    }
    /// [`Writable::poll_tcp`] for a UDP socket.
    pub fn poll_udp<R>(
        &mut self,
        cx: &mut Context<'_>,
        socket: &UdpSocket,
        mut write: impl FnMut(BorrowedFd<'_>) -> io::Result<R>,
    ) -> Poll<io::Result<R>> {
        let mut blocked = false;
        while !self.spoiled {
            ready!(socket.poll_send_ready(cx))?;
            match socket.try_io(Interest::WRITABLE, || write(socket.as_fd())) {
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                    self.spoiled = blocked;
                    blocked = true;
                }
                result => return Poll::Ready(result),
            }
        }
        self.poll_spoiled(cx, socket.as_fd(), write)
    }
    /// Writes `bufs` to `socket` as one `writev`.
    pub fn poll_writev(
        &mut self,
        cx: &mut Context<'_>,
        socket: &TcpStream,
        bufs: &[IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        self.poll_tcp(cx, socket, |fd| writev(fd, bufs))
    }
    fn poll_spoiled<R>(
        &mut self,
        cx: &mut Context<'_>,
        socket: BorrowedFd<'_>,
        mut write: impl FnMut(BorrowedFd<'_>) -> io::Result<R>,
    ) -> Poll<io::Result<R>> {
        loop {
            let waiter = match &mut self.waiter {
                Some(waiter) => waiter,
                // As in `watch`: the replacement is unsafe, and an `OwnedFd` keeps what it asks.
                #[allow(deprecated, reason = "the replacement requires unsafe code")]
                waiter => waiter.insert(AsyncFd::with_interest(
                    socket.try_clone_to_owned()?,
                    Interest::WRITABLE,
                )?),
            };
            let mut guard = ready!(waiter.poll_write_ready(cx))?;
            // A notice spoils this registration too, and for good: a full socket must not be
            // retried on it, or the write spins.
            let closed = guard.ready().is_write_closed();
            if guard.ready().is_writable() {
                match guard.try_io(|fd| write(fd.get_ref().as_fd())) {
                    Ok(result) => return Poll::Ready(result),
                    Err(_would_block) if !closed => continue,
                    Err(_would_block) => {}
                }
            }
            drop(guard);
            // Write-closed without writable: an error of the socket itself, or a notice.
            if let Err(error) = rustix::net::sockopt::socket_error(socket)? {
                return Poll::Ready(Err(error.into()));
            }
            let state = self.state.get_or_insert_with(|| {
                let cookie = rustix::net::sockopt::socket_cookie(socket).ok()?;
                registry().get(&cookie)?.state.upgrade()
            });
            match state {
                Some(shared) => lock(shared).drain(),
                None => drain(socket, drop),
            }
            self.waiter = None;
        }
    }
}
#[cfg(test)]
mod tests {
    use super::{
        Cache, Completion, Entry, Env, Extent, Identity, MAX_IDENTITIES, cookie, lock, parse_env,
        registry,
    };
    use std::ffi::OsStr;
    use std::sync::{Arc, Mutex, Weak, atomic::AtomicBool, atomic::AtomicU32, atomic::Ordering};

    /// A notice must free the buffers of its own sends alone: one freed early is written over
    /// while the kernel still sends it.
    #[test]
    fn a_completion_covers_its_range_across_the_wrap() {
        let notice = |info: u32, data: u32| {
            let words = [0, 0, info, data];
            let mut bytes = words.map(u32::to_ne_bytes).concat();
            (bytes[4], bytes[6]) = (super::ORIGIN_ZEROCOPY, super::CODE_COPIED);
            let done = Completion::parse(&bytes).unwrap();
            assert_eq!(
                (done.errno, done.origin, done.code),
                (0, super::ORIGIN_ZEROCOPY, super::CODE_COPIED)
            );
            assert!(Completion::parse(&bytes[..15]).is_none(), "cut short");
            done
        };
        for (info, data, covered, left) in [
            (5, 5, &[5][..], &[4, 6, 0, u32::MAX][..]),
            (3, 7, &[3, 5, 7], &[2, 8]),
            (
                u32::MAX - 1,
                1,
                &[u32::MAX - 1, u32::MAX, 0, 1],
                &[u32::MAX - 2, 2, 1 << 31],
            ),
        ] {
            let done = notice(info, data);
            for id in covered {
                assert!(done.covers(*id), "{id} of {info}..={data}");
            }
            for id in left {
                assert!(!done.covers(*id), "{id} of {info}..={data}");
            }
        }
    }

    /// A full registry gives up the identities other tests rely on.
    static REGISTRY_USER: Mutex<()> = Mutex::new(());

    #[test]
    fn identities_of_closed_sockets_give_way_to_new_ones() {
        let _alone = lock(&REGISTRY_USER);
        let open = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        if !Cache::default().prepare(&open) {
            eprintln!("MSG_ZEROCOPY unavailable");
            return;
        }
        let kept = cookie(&open).unwrap();
        {
            let mut registry = registry();
            for closed in (0..MAX_IDENTITIES as u64).map(|n| u64::MAX - n) {
                registry.insert(
                    closed,
                    Entry {
                        state: Weak::new(),
                        identity: Arc::new(Identity {
                            next: AtomicU32::new(0),
                            enabled: AtomicBool::new(true),
                        }),
                        // No socket has inode 0.
                        inode: 0,
                    },
                );
            }
        }
        let fresh = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        assert!(Cache::default().prepare(&fresh), "a new socket was refused");
        let registry = registry();
        assert!(
            registry.contains_key(&kept),
            "an open socket lost its identity"
        );
        assert!(
            !registry.contains_key(&u64::MAX),
            "a closed socket kept its identity"
        );
    }

    /// A TCP socket's second writer goes on from its first one's send IDs, and one whose
    /// identity was given up copies rather than start them over.
    #[test]
    fn a_stream_keeps_its_send_ids_for_its_next_writer() {
        let _alone = lock(&REGISTRY_USER);
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let stream = std::net::TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let _peer = listener.accept().unwrap();
        let mut first = Cache::default();
        if !first.prepare(&stream) {
            eprintln!("MSG_ZEROCOPY unavailable");
            return;
        }
        let identity = Arc::clone(&lock(first.state.clone().flatten().as_ref().unwrap()).identity);
        identity.next.store(7, Ordering::Relaxed);
        drop(first);
        let mut second = Cache::default();
        assert!(second.prepare(&stream), "the next writer was refused");
        let taken = Arc::clone(&lock(second.state.clone().flatten().as_ref().unwrap()).identity);
        assert!(
            Arc::ptr_eq(&identity, &taken),
            "the next writer started over"
        );
        drop(second);
        let key = cookie(&stream).unwrap();
        registry().remove(&key);
        assert!(
            !Cache::default().prepare(&stream),
            "a writer started the socket's send IDs over"
        );
    }

    #[test]
    fn the_variable_overrides_the_extent_or_forces_zerocopy() {
        for (value, extent, forced) in [
            (None, None, false),
            (Some("0"), Some(Extent::Off), false),
            (Some("all"), Some(Extent::All), false),
            (Some("force"), None, true),
            (Some("1"), None, false),
            (Some(""), None, false),
        ] {
            assert_eq!(
                parse_env(value.map(OsStr::new)),
                Env { extent, forced },
                "OURS_ZEROCOPY={value:?}"
            );
        }
    }
}
