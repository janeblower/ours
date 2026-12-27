//! A WireGuard interface without its I/O: peers, handshakes, the sessions they derive, the index
//! table and the timers of the whitepaper's section 6, as wireguard-go runs them.

use crate::{lock, read, write};
use ours_atomic64::AtomicU64;
use std::collections::{HashMap, VecDeque};
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant, SystemTime};

use arc_swap::ArcSwapOption;

use crate::allowed_ips::AllowedIps;
use crate::cookie::{Checker, Jar, cookie_receiver};
use crate::ext::{COOKIE_LEN, INITIATION_LEN, Kind, Negotiation, RESPONSE_LEN, Wire};
use crate::noise::{self, Initiated, PeerKeys, StaticKeys};
use crate::range::Range;
use crate::session::Keypair;

pub const REKEY_AFTER_TIME: Duration = Duration::from_secs(120);
pub const REJECT_AFTER_TIME: Duration = Duration::from_secs(180);
pub const REKEY_TIMEOUT: Duration = Duration::from_secs(5);
pub const KEEPALIVE_TIMEOUT: Duration = Duration::from_secs(10);
/// Retries of an initiation before the peer is given up on until there is something to send.
pub const MAX_HANDSHAKE_ATTEMPTS: u32 = 18;
/// What amneziawg-go assumes of a peer's datagrams until it sees bigger ones.
pub const DEFAULT_WINDOW: u32 = 500;
const HANDSHAKE_INITIATION_RATE: Duration = Duration::from_millis(20);
const MAX_STAGED: usize = 128;

/// The whitepaper's timers in seconds, ranges a value is drawn from each time a timer is set, as
/// AmneziaWG 3 lets them be; the default is WireGuard's.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Timings {
    pub rekey_after: Range,
    pub rekey_timeout: Range,
    pub reject_after: Range,
    pub keepalive: Range,
    pub max_attempts: Range,
}

impl Default for Timings {
    fn default() -> Timings {
        Timings {
            rekey_after: Range::one(REKEY_AFTER_TIME.as_secs() as u32),
            rekey_timeout: Range::one(REKEY_TIMEOUT.as_secs() as u32),
            reject_after: Range::one(REJECT_AFTER_TIME.as_secs() as u32),
            keepalive: Range::one(KEEPALIVE_TIMEOUT.as_secs() as u32),
            max_attempts: Range::one(MAX_HANDSHAKE_ATTEMPTS),
        }
    }
}

fn seconds(value: u32) -> Duration {
    Duration::from_secs(value.into())
}

impl Timings {
    /// How long a session sends: the longest it may be asked to.
    fn reject_after(&self) -> Duration {
        seconds(self.reject_after.last)
    }

    /// How long an initiation is not repeated for.
    fn rekey_min(&self) -> Duration {
        seconds(self.rekey_timeout.first)
    }

    /// The age at which an initiator that still receives data starts a handshake.
    fn refresh_receiving(&self) -> Duration {
        seconds(self.reject_after.pick())
            .saturating_sub(seconds(self.keepalive.first) + seconds(self.rekey_timeout.first))
    }
}

/// A peer as configured.
#[derive(Clone, Debug, Default)]
pub struct PeerConfig {
    pub public: [u8; 32],
    pub psk: [u8; 32],
    pub endpoint: Option<SocketAddr>,
    pub allowed_ips: Vec<(IpAddr, u8)>,
    /// Seconds, drawn from the range for each interval; `None` is off.
    pub persistent_keepalive: Option<Range>,
    /// sing-box's `reserved`: written into the three reserved bytes of every message sent.
    pub reserved: Option<[u8; 3]>,
}

pub struct Peer {
    pub id: usize,
    keys: PeerKeys,
    pub reserved: Option<[u8; 3]>,
    persistent_keepalive: Option<Range>,
    /// The interval drawn for the next persistent keepalive, in seconds.
    keepalive_interval: AtomicU32,
    endpoint: Mutex<Option<SocketAddr>>,
    /// The biggest transport datagram the peer is known to take, which AmneziaWG pads within.
    window: AtomicU32,
    /// The session data is sent with; the same as `state.current`.
    current: ArcSwapOption<Keypair>,
    state: Mutex<PeerState>,
    /// Milliseconds since the device's epoch plus one; zero is "never".
    last_sent: AtomicU64,
    last_received: AtomicU64,
    /// When data was first sent with nothing authenticated received since.
    unanswered: AtomicU64,
    /// When data was first received with nothing authenticated sent since.
    unacknowledged: AtomicU64,
    last_data_sent: AtomicU64,
    last_data_received: AtomicU64,
    /// Drawn when `unanswered` and `unacknowledged` are set: seconds until they fire.
    unanswered_after: AtomicU32,
    unacknowledged_after: AtomicU32,
    /// Transport datagrams sent to and received from the peer, in bytes, as the kernel counts.
    tx_bytes: AtomicU64,
    rx_bytes: AtomicU64,
}

#[derive(Default)]
struct PeerState {
    initiated: Option<(Initiated, Instant)>,
    /// When the initiation in flight is repeated, without the jitter.
    retry_after: Duration,
    /// When the handshake attempts in progress began; `None` when none is.
    attempting_since: Option<Instant>,
    /// Repeated initiations of the attempts in progress, and how many may be.
    attempts: u32,
    max_attempts: u32,
    /// When the last attempts ran out unanswered: only data sent after it starts new ones.
    gave_up: Option<Instant>,
    previous: Option<Arc<Keypair>>,
    current: Option<Arc<Keypair>>,
    next: Option<Arc<Keypair>>,
    last_derived: Option<Instant>,
    latest_timestamp: [u8; 12],
    last_initiation_received: Option<Instant>,
    jar: Jar,
    staged: VecDeque<Vec<u8>>,
    sent_last_minute: bool,
}

impl Peer {
    pub fn endpoint(&self) -> Option<SocketAddr> {
        *lock(&self.endpoint)
    }

    pub fn public(&self) -> &[u8; 32] {
        &self.keys.public
    }

    /// The session to send data with, while it may still be used.
    pub fn sending(&self, timings: &Timings) -> Option<Arc<Keypair>> {
        self.current.load_full().filter(|keypair| {
            keypair.created.elapsed() < timings.reject_after()
                && keypair.sent() < keypair.rekey_after * 2
        })
    }

    pub fn window(&self) -> u32 {
        self.window.load(Ordering::Relaxed)
    }

    /// When the session data goes with was made: the last handshake that completed.
    pub fn handshake(&self) -> Option<Instant> {
        self.current.load().as_ref().map(|keypair| keypair.created)
    }

    #[inline]
    pub fn count_sent(&self, bytes: usize) {
        self.tx_bytes.fetch_add(bytes as u64, Ordering::Relaxed);
    }

    #[inline]
    pub fn count_received(&self, bytes: usize) {
        self.rx_bytes.fetch_add(bytes as u64, Ordering::Relaxed);
    }

    /// The bytes sent and received.
    pub fn traffic(&self) -> (u64, u64) {
        (
            self.tx_bytes.load(Ordering::Relaxed),
            self.rx_bytes.load(Ordering::Relaxed),
        )
    }

    /// Records a transport datagram of `size` bytes sent to or received from the peer.
    #[inline]
    pub fn widen(&self, size: u32) {
        if self.window.load(Ordering::Relaxed) < size {
            self.window.fetch_max(size, Ordering::Relaxed);
        }
    }

    /// Sets where the peer is; a new endpoint is assumed to take what AmneziaWG first assumes.
    pub fn set_endpoint(&self, source: SocketAddr) {
        let mut endpoint = lock(&self.endpoint);
        if *endpoint != Some(source) {
            *endpoint = Some(source);
            self.window.store(DEFAULT_WINDOW, Ordering::Relaxed);
        }
    }

    /// Writes the reserved bytes of a message about to be sent, after its MACs.
    pub fn mark(&self, message: &mut [u8]) {
        if let Some(reserved) = self.reserved {
            message[1..4].copy_from_slice(&reserved);
        }
    }

    /// Keeps a packet until a session exists; the oldest go once too many wait.
    pub fn stage(&self, packet: Vec<u8>) {
        let mut state = lock(&self.state);
        if state.staged.len() >= MAX_STAGED {
            state.staged.pop_front();
        }
        state.staged.push_back(packet);
    }

    pub fn take_staged(&self) -> VecDeque<Vec<u8>> {
        std::mem::take(&mut lock(&self.state).staged)
    }
}

enum Slot {
    Handshake(usize),
    Keypair(usize, Arc<Keypair>),
}

/// What the I/O around the device has to do.
#[derive(Debug, PartialEq, Eq)]
pub enum Action {
    /// Send these datagrams to the peer's endpoint: a handshake initiation, with what the wire
    /// sends before it.
    Initiate(usize, Vec<Vec<u8>>),
    /// Send a keepalive, or what is staged, to the peer.
    Keepalive(usize),
}

/// What handling a handshake message asks for.
#[derive(Default)]
pub struct Handled {
    /// A datagram to send back to where the message came from.
    pub reply: Option<Vec<u8>>,
    /// The peer whose session is now ready to send with: what it staged should go now, or a
    /// keepalive that confirms the session to the responder.
    pub established: Option<usize>,
    /// The peer a session was just derived with, and the AEAD it agreed on.
    pub derived: Option<(usize, &'static ring::aead::Algorithm)>,
}

pub struct Device {
    local: StaticKeys,
    checker: Checker,
    wire: Arc<dyn Wire>,
    negotiation: Arc<dyn Negotiation>,
    pub timings: Timings,
    pub peers: Vec<Arc<Peer>>,
    by_public: HashMap<[u8; 32], usize>,
    pub routes: AllowedIps<usize>,
    indices: RwLock<HashMap<u32, Slot>>,
    epoch: Instant,
}

impl Device {
    pub fn new(
        private: [u8; 32],
        peers: &[PeerConfig],
        wire: Arc<dyn Wire>,
        negotiation: Arc<dyn Negotiation>,
    ) -> Result<Device, String> {
        let local = StaticKeys::new(private);
        let checker = Checker::new(local.mac1_key, local.cookie_key);
        let mut by_public = HashMap::new();
        let mut routes = AllowedIps::default();
        let mut built = Vec::new();
        for (id, config) in peers.iter().enumerate() {
            if by_public.insert(config.public, id).is_some() {
                return Err("two peers have the same public key".to_string());
            }
            if config.public == local.public {
                return Err("a peer has this interface's own public key".to_string());
            }
            for (address, len) in &config.allowed_ips {
                routes.insert(*address, *len, id);
            }
            built.push(Arc::new(Peer {
                id,
                keys: PeerKeys::new(&local, config.public, config.psk),
                reserved: config.reserved,
                persistent_keepalive: config
                    .persistent_keepalive
                    .filter(|range| *range != Range::one(0)),
                keepalive_interval: AtomicU32::new(
                    config.persistent_keepalive.map_or(0, |range| range.pick()),
                ),
                endpoint: Mutex::new(config.endpoint),
                window: AtomicU32::new(DEFAULT_WINDOW),
                current: ArcSwapOption::empty(),
                state: Mutex::default(),
                last_sent: AtomicU64::new(0),
                last_received: AtomicU64::new(0),
                unanswered: AtomicU64::new(0),
                unacknowledged: AtomicU64::new(0),
                last_data_sent: AtomicU64::new(0),
                last_data_received: AtomicU64::new(0),
                unanswered_after: AtomicU32::new(0),
                unacknowledged_after: AtomicU32::new(0),
                tx_bytes: AtomicU64::new(0),
                rx_bytes: AtomicU64::new(0),
            }));
        }
        Ok(Device {
            local,
            checker,
            wire,
            negotiation,
            timings: Timings::default(),
            peers: built,
            by_public,
            routes,
            indices: RwLock::default(),
            epoch: Instant::now(),
        })
    }

    pub fn public(&self) -> &[u8; 32] {
        &self.local.public
    }

    /// Goes on with the sessions of the device this one is to replace, so that the peers both
    /// have, by the same keys, need no new handshake. A session is shared, not copied: one
    /// counter for its messages, whichever device seals them.
    pub fn resume(&self, previous: &Device) {
        if self.local.public != previous.local.public {
            return;
        }
        for peer in &self.peers {
            let Some(old) = previous
                .by_public
                .get(&peer.keys.public)
                .map(|id| &previous.peers[*id])
                .filter(|old| old.keys.psk == peer.keys.psk)
            else {
                continue;
            };
            if peer.endpoint().is_none()
                && let Some(endpoint) = old.endpoint()
            {
                peer.set_endpoint(endpoint);
            }
            let old = lock(&old.state);
            let mut state = lock(&peer.state);
            state.latest_timestamp = old.latest_timestamp;
            state.last_derived = old.last_derived;
            state.previous.clone_from(&old.previous);
            state.current.clone_from(&old.current);
            state.next.clone_from(&old.next);
            drop(old);
            let mut indices = write(&self.indices);
            for keypair in [&state.previous, &state.current, &state.next]
                .into_iter()
                .flatten()
            {
                indices.insert(
                    keypair.local_index,
                    Slot::Keypair(peer.id, Arc::clone(keypair)),
                );
            }
            drop(indices);
            peer.current.store(state.current.clone());
        }
    }

    /// The device with these timers instead of WireGuard's.
    pub fn with_timings(mut self, timings: Timings) -> Device {
        self.timings = timings;
        self
    }

    /// The session to send data to `peer` with, while it may still be used.
    pub fn sending(&self, peer: &Peer) -> Option<Arc<Keypair>> {
        peer.sending(&self.timings)
    }

    pub fn wire(&self) -> &Arc<dyn Wire> {
        &self.wire
    }

    fn stamp(&self, at: Instant) -> u64 {
        u64::try_from(at.saturating_duration_since(self.epoch).as_millis()).unwrap_or(u64::MAX - 1)
            + 1
    }

    fn elapsed(&self, stamp: u64, now: Instant) -> Option<Duration> {
        (stamp != 0).then(|| Duration::from_millis(self.stamp(now).saturating_sub(stamp)))
    }

    /// The peer and session a transport message is addressed to.
    pub fn transport(&self, index: u32) -> Option<(Arc<Peer>, Arc<Keypair>)> {
        match read(&self.indices).get(&index)? {
            // A session older than reject-after takes no more data, as wireguard-go's receive.
            Slot::Keypair(_, keypair)
                if keypair.created.elapsed() >= self.timings.reject_after() =>
            {
                None
            }
            Slot::Keypair(peer, keypair) => {
                Some((Arc::clone(&self.peers[*peer]), Arc::clone(keypair)))
            }
            Slot::Handshake(_) => None,
        }
    }

    fn register(&self, slot: impl FnOnce(u32) -> Slot) -> u32 {
        let mut indices = write(&self.indices);
        loop {
            let index = noise::random_index();
            if let std::collections::hash_map::Entry::Vacant(entry) = indices.entry(index) {
                entry.insert(slot(index));
                return index;
            }
        }
    }

    fn unregister(&self, index: u32) {
        write(&self.indices).remove(&index);
    }

    fn drop_keypair(&self, keypair: Option<Arc<Keypair>>) {
        if let Some(keypair) = keypair {
            self.unregister(keypair.local_index);
        }
    }

    /// A handshake initiation to `peer`, with what the wire sends before it; `None` while one is
    /// in flight and not yet due for a retry.
    #[expect(
        clippy::disallowed_methods,
        reason = "TAI64N timestamps must not step with the NTP offset"
    )]
    pub fn initiate(&self, peer: &Peer, now: Instant, retry: bool) -> Option<Vec<Vec<u8>>> {
        let mut state = lock(&peer.state);
        if let Some((_, sent)) = &state.initiated
            && now.saturating_duration_since(*sent) < self.timings.rekey_min()
            && !retry
        {
            return None;
        }
        if let Some((old, _)) = state.initiated.take() {
            self.unregister(old.local_index);
        }
        let id = peer.id;
        let index = self.register(|_| Slot::Handshake(id));
        let prefix = self.wire.prefix_len(Kind::Initiation);
        let mut datagram = vec![0u8; prefix + INITIATION_LEN];
        let message: &mut [u8; INITIATION_LEN] = (&mut datagram[prefix..])
            .try_into()
            .expect("the length of an initiation");
        let initiated = noise::initiate(
            &self.local,
            &peer.keys,
            index,
            self.wire.as_ref(),
            self.negotiation.as_ref(),
            SystemTime::now(),
            message,
        );
        state.jar.seal(message, &peer.keys.mac1_key);
        peer.mark(message);
        self.wire
            .finish(Kind::Initiation, &mut datagram, peer.window());
        state.initiated = Some((initiated, now));
        state.retry_after = seconds(self.timings.rekey_timeout.pick());
        if state.attempting_since.is_none() {
            state.attempting_since = Some(now);
            state.attempts = 0;
            state.max_attempts = self.timings.max_attempts.pick();
        }
        drop(state);
        peer.last_sent.store(self.stamp(now), Ordering::Relaxed);
        let mut datagrams = Vec::new();
        self.wire.before_initiation(&mut datagrams);
        datagrams.push(datagram);
        Some(datagrams)
    }

    /// Handles a handshake message of `kind` at `datagram[offset..]` from `source`. Under load an
    /// initiation or response without a valid MAC2 gets a cookie reply instead.
    pub fn handshake(
        &self,
        datagram: &mut [u8],
        kind: Kind,
        offset: usize,
        source: SocketAddr,
        under_load: bool,
    ) -> Handled {
        let len = match kind {
            Kind::Initiation => INITIATION_LEN,
            Kind::Response => RESPONSE_LEN,
            Kind::Cookie => COOKIE_LEN,
            Kind::Transport => return Handled::default(),
        };
        let Some(message) = datagram.get_mut(offset..offset + len) else {
            return Handled::default();
        };
        let under_load = under_load && self.wire.cookies();
        if self.wire.plain() {
            message[1..4].fill(0);
        }
        match kind {
            Kind::Cookie => {
                let Ok(reply) = <&[u8; COOKIE_LEN]>::try_from(&*message) else {
                    return Handled::default();
                };
                let receiver = cookie_receiver(reply);
                let peer = match read(&self.indices).get(&receiver) {
                    Some(Slot::Handshake(peer)) => *peer,
                    _ => return Handled::default(),
                };
                let peer = &self.peers[peer];
                lock(&peer.state).jar.consume(reply, &peer.keys.cookie_key);
                Handled::default()
            }
            Kind::Initiation | Kind::Response => {
                if !self.checker.mac1_valid(message) {
                    return Handled::default();
                }
                if under_load && !self.checker.mac2_valid(message, source) {
                    let sender = u32::from_le_bytes(message[4..8].try_into().expect("four bytes"));
                    let prefix = self.wire.prefix_len(Kind::Cookie);
                    let mut reply = vec![0u8; prefix];
                    reply.extend_from_slice(&self.checker.reply(
                        self.wire.as_ref(),
                        message,
                        sender,
                        source,
                    ));
                    self.wire.finish(Kind::Cookie, &mut reply, DEFAULT_WINDOW);
                    return Handled {
                        reply: Some(reply),
                        ..Handled::default()
                    };
                }
                if kind == Kind::Initiation {
                    self.initiation(message, source)
                } else {
                    self.response(message, source)
                }
            }
            Kind::Transport => Handled::default(),
        }
    }

    fn initiation(&self, message: &[u8], source: SocketAddr) -> Handled {
        let Ok(message) = <&[u8; INITIATION_LEN]>::try_from(message) else {
            return Handled::default();
        };
        let Some(received) = noise::receive_initiation(&self.local, message) else {
            return Handled::default();
        };
        let Some(&id) = self.by_public.get(&received.remote_static) else {
            return Handled::default();
        };
        let peer = &self.peers[id];
        let now = Instant::now();
        let mut state = lock(&peer.state);
        if received.timestamp <= state.latest_timestamp
            || state
                .last_initiation_received
                .is_some_and(|at| now.saturating_duration_since(at) < HANDSHAKE_INITIATION_RATE)
        {
            return Handled::default();
        }
        state.latest_timestamp = received.timestamp;
        state.last_initiation_received = Some(now);
        let prefix = self.wire.prefix_len(Kind::Response);
        let mut datagram = vec![0u8; prefix + RESPONSE_LEN];
        let response: &mut [u8; RESPONSE_LEN] = (&mut datagram[prefix..])
            .try_into()
            .expect("the length of a response");
        // The index is reserved first: a negotiated choice may change its low bits, and the
        // table must hold the index the peer will address.
        let reserved = self.register(|_| Slot::Handshake(id));
        let Some(session) = noise::respond(
            &received,
            &peer.keys,
            reserved,
            self.wire.as_ref(),
            self.negotiation.as_ref(),
            response,
        ) else {
            self.unregister(reserved);
            return Handled::default();
        };
        state.jar.seal(response, &peer.keys.mac1_key);
        peer.mark(response);
        let keypair = Arc::new(Keypair::new(&session));
        let derived = Some((id, session.algorithm));
        {
            let mut indices = write(&self.indices);
            indices.remove(&reserved);
            if indices.contains_key(&keypair.local_index) {
                return Handled::default();
            }
            indices.insert(keypair.local_index, Slot::Keypair(id, Arc::clone(&keypair)));
        }
        let next = state.next.replace(keypair);
        let previous = state.previous.take();
        state.last_derived = Some(now);
        drop(state);
        self.drop_keypair(next);
        self.drop_keypair(previous);
        peer.set_endpoint(source);
        self.wire
            .finish(Kind::Response, &mut datagram, peer.window());
        let stamp = self.stamp(now);
        peer.last_sent.store(stamp, Ordering::Relaxed);
        peer.last_received.store(stamp, Ordering::Relaxed);
        Handled {
            reply: Some(datagram),
            established: None,
            derived,
        }
    }

    fn response(&self, message: &[u8], source: SocketAddr) -> Handled {
        let Ok(message) = <&[u8; RESPONSE_LEN]>::try_from(message) else {
            return Handled::default();
        };
        let receiver = noise::response_receiver(message);
        let id = match read(&self.indices).get(&receiver) {
            Some(Slot::Handshake(peer)) => *peer,
            _ => return Handled::default(),
        };
        let peer = &self.peers[id];
        let mut state = lock(&peer.state);
        let Some((initiated, _)) = state
            .initiated
            .as_ref()
            .filter(|(initiated, _)| initiated.local_index == receiver)
        else {
            return Handled::default();
        };
        let Some(session) = noise::receive_response(
            initiated,
            &self.local,
            &peer.keys,
            self.negotiation.as_ref(),
            message,
        ) else {
            return Handled::default();
        };
        state.initiated = None;
        state.attempting_since = None;
        state.sent_last_minute = false;
        let keypair = Arc::new(Keypair::new(&session));
        let derived = Some((id, session.algorithm));
        write(&self.indices).insert(receiver, Slot::Keypair(id, Arc::clone(&keypair)));
        let (dropped, previous) = match state.next.take() {
            Some(next) => (state.current.take(), Some(next)),
            None => (None, state.current.take()),
        };
        let older = std::mem::replace(&mut state.previous, previous);
        state.current = Some(Arc::clone(&keypair));
        peer.current.store(Some(keypair));
        let now = Instant::now();
        state.last_derived = Some(now);
        drop(state);
        self.drop_keypair(dropped);
        self.drop_keypair(older);
        peer.set_endpoint(source);
        let stamp = self.stamp(now);
        peer.last_received.store(stamp, Ordering::Relaxed);
        peer.unanswered.store(0, Ordering::Relaxed);
        Handled {
            reply: None,
            established: Some(id),
            derived,
        }
    }

    /// Records a transport message `keypair` opened from `source` and whose counter was new:
    /// confirms a responder's session, roams the endpoint and runs the receive timers. Whether
    /// the peer's sending session changed, so what it staged can go.
    pub fn received(
        &self,
        peer: &Peer,
        keypair: &Arc<Keypair>,
        source: SocketAddr,
        data: bool,
        now: Instant,
    ) -> bool {
        let mut confirmed = false;
        if !keypair.initiator
            && !peer
                .current
                .load()
                .as_ref()
                .is_some_and(|current| Arc::ptr_eq(current, keypair))
        {
            let mut state = lock(&peer.state);
            if state
                .next
                .as_ref()
                .is_some_and(|next| Arc::ptr_eq(next, keypair))
            {
                let next = state.next.take();
                let current = state.current.take();
                let previous = std::mem::replace(&mut state.previous, current);
                state.current = next;
                peer.current.store(state.current.clone());
                state.attempting_since = None;
                drop(state);
                self.drop_keypair(previous);
                confirmed = true;
            }
        }
        peer.set_endpoint(source);
        let stamp = self.stamp(now);
        peer.last_received.store(stamp, Ordering::Relaxed);
        peer.unanswered.store(0, Ordering::Relaxed);
        if data {
            peer.last_data_received.store(stamp, Ordering::Relaxed);
            if peer
                .unacknowledged
                .compare_exchange(0, stamp, Ordering::Relaxed, Ordering::Relaxed)
                .is_ok()
            {
                peer.unacknowledged_after
                    .store(self.timings.keepalive.pick(), Ordering::Relaxed);
            }
        }
        confirmed
    }

    /// Records that a transport message went to `peer`; `data` unless it was a keepalive.
    pub fn sent(&self, peer: &Peer, data: bool, now: Instant) {
        let stamp = self.stamp(now);
        peer.last_sent.store(stamp, Ordering::Relaxed);
        peer.unacknowledged.store(0, Ordering::Relaxed);
        if data {
            peer.last_data_sent.store(stamp, Ordering::Relaxed);
            if peer
                .unanswered
                .compare_exchange(0, stamp, Ordering::Relaxed, Ordering::Relaxed)
                .is_ok()
            {
                let after = seconds(self.timings.keepalive.last)
                    + seconds(self.timings.rekey_timeout.pick())
                    + jitter();
                peer.unanswered_after.store(
                    u32::try_from(after.as_millis()).unwrap_or(u32::MAX),
                    Ordering::Relaxed,
                );
            }
        }
    }

    /// What the timers ask for at `now`; called a few times a second.
    pub fn tick(&self, now: Instant) -> Vec<Action> {
        let mut actions = Vec::new();
        for peer in &self.peers {
            let mut initiate = false;
            let mut retry = false;
            let mut keepalive = false;
            let mut zero = None;
            {
                let mut state = lock(&peer.state);
                if let Some((_, sent)) = &state.initiated
                    && now.saturating_duration_since(*sent) >= state.retry_after + jitter()
                {
                    if state.attempts >= state.max_attempts {
                        if let Some((old, _)) = state.initiated.take() {
                            self.unregister(old.local_index);
                        }
                        state.attempting_since = None;
                        state.gave_up = Some(now);
                        state.staged.clear();
                    } else {
                        state.attempts += 1;
                        initiate = true;
                        retry = true;
                    }
                }
                if let Some(current) = &state.current
                    && state.initiated.is_none()
                    && current.sent() >= current.rekey_after
                {
                    initiate = true;
                }
                if let Some(current) = &state.current
                    && current.initiator
                    && state.initiated.is_none()
                {
                    let age = now.saturating_duration_since(current.created);
                    let since = state
                        .gave_up
                        .map_or(age, |at| age.min(now.saturating_duration_since(at)));
                    let sent_since = self
                        .elapsed(peer.last_data_sent.load(Ordering::Relaxed), now)
                        .is_some_and(|ago| ago < since);
                    if sent_since && age >= seconds(self.timings.rekey_after.pick()) {
                        initiate = true;
                    }
                    let received_since = self
                        .elapsed(peer.last_data_received.load(Ordering::Relaxed), now)
                        .is_some_and(|ago| ago < seconds(self.timings.keepalive.first));
                    if received_since
                        && !state.sent_last_minute
                        && age >= self.timings.refresh_receiving()
                    {
                        state.sent_last_minute = true;
                        initiate = true;
                    }
                }
                if state.last_derived.is_some_and(|at| {
                    now.saturating_duration_since(at) >= self.timings.reject_after() * 3
                }) {
                    state.last_derived = None;
                    zero = Some([
                        state.previous.take(),
                        state.current.take(),
                        state.next.take(),
                    ]);
                    peer.current.store(None);
                }
            }
            if let Some(keypairs) = zero {
                keypairs
                    .into_iter()
                    .for_each(|keypair| self.drop_keypair(keypair));
            }
            if self
                .elapsed(peer.unanswered.load(Ordering::Relaxed), now)
                .is_some_and(|ago| {
                    ago >= Duration::from_millis(
                        peer.unanswered_after.load(Ordering::Relaxed).into(),
                    )
                })
            {
                peer.unanswered.store(0, Ordering::Relaxed);
                initiate = true;
            }
            if self
                .elapsed(peer.unacknowledged.load(Ordering::Relaxed), now)
                .is_some_and(|ago| {
                    ago >= seconds(peer.unacknowledged_after.load(Ordering::Relaxed))
                })
            {
                keepalive = true;
            }
            if let Some(range) = peer.persistent_keepalive {
                let last = peer
                    .last_sent
                    .load(Ordering::Relaxed)
                    .max(peer.last_received.load(Ordering::Relaxed));
                if self.elapsed(last, now).is_none_or(|ago| {
                    ago >= seconds(peer.keepalive_interval.load(Ordering::Relaxed))
                }) {
                    peer.keepalive_interval
                        .store(range.pick(), Ordering::Relaxed);
                    keepalive = true;
                }
            }
            if initiate
                && peer.endpoint().is_some()
                && let Some(datagrams) = self.initiate(peer, now, retry)
            {
                actions.push(Action::Initiate(peer.id, datagrams));
            } else if keepalive {
                match peer.sending(&self.timings) {
                    Some(_) => actions.push(Action::Keepalive(peer.id)),
                    None if peer.endpoint().is_some() => {
                        if let Some(datagrams) = self.initiate(peer, now, false) {
                            actions.push(Action::Initiate(peer.id, datagrams));
                        }
                    }
                    None => {}
                }
            }
        }
        actions
    }
}

/// Up to a third of a second, so that peers that lost packets together do not retry together.
fn jitter() -> Duration {
    Duration::from_millis(u64::from(
        u16::from_le_bytes(crate::crypto::random::<2>()) % 334,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ext::{Plain, Vanilla};
    use crate::session::PADDING;

    /// The keys of two devices that are each other's peer, to build either of them again.
    struct Keys {
        a: [u8; 32],
        b: [u8; 32],
        psk: [u8; 32],
    }

    impl Keys {
        fn new() -> Keys {
            Keys {
                a: crate::crypto::random(),
                b: crate::crypto::random(),
                psk: crate::crypto::random(),
            }
        }

        fn device(
            &self,
            private: [u8; 32],
            peer: [u8; 32],
            endpoint: &str,
            network: &str,
            negotiation: Arc<dyn Negotiation>,
        ) -> Device {
            let config = PeerConfig {
                public: StaticKeys::new(peer).public,
                psk: self.psk,
                endpoint: Some(endpoint.parse().unwrap()),
                allowed_ips: vec![(network.parse().unwrap(), 24)],
                ..Default::default()
            };
            Device::new(private, &[config], Arc::new(Plain), negotiation).unwrap()
        }

        fn one(&self, negotiation: Arc<dyn Negotiation>) -> Device {
            self.device(self.a, self.b, "192.0.2.2:2", "10.0.2.0", negotiation)
        }

        fn two(&self, negotiation: Arc<dyn Negotiation>) -> Device {
            self.device(self.b, self.a, "192.0.2.1:1", "10.0.1.0", negotiation)
        }
    }

    fn pair() -> (Device, Device) {
        let keys = Keys::new();
        (keys.one(Arc::new(Vanilla)), keys.two(Arc::new(Vanilla)))
    }

    fn sealed(keypair: &Keypair, payload: &[u8]) -> Vec<u8> {
        let (len, padded) = (payload.len(), payload.len().next_multiple_of(PADDING));
        let mut message = vec![0u8; 16 + padded + 16];
        message[16..16 + len].copy_from_slice(payload);
        let counter = keypair.reserve(1).unwrap();
        keypair.seal_padded(&Plain, counter, &mut message, len, padded);
        message
    }

    fn transport(
        sender: &Device,
        receiver: &Device,
        payload: &[u8],
        from: &str,
    ) -> Option<Vec<u8>> {
        let keypair = sender.sending(&sender.peers[0])?;
        let mut message = sealed(&keypair, payload);
        sender.sent(&sender.peers[0], true, Instant::now());
        let index = crate::session::receiver(&message)?;
        let (peer, keypair) = receiver.transport(index)?;
        let (counter, len) = keypair.open(&mut message)?;
        if !keypair.accept(counter) {
            return None;
        }
        receiver.received(
            &peer,
            &keypair,
            from.parse().unwrap(),
            len > 0,
            Instant::now(),
        );
        Some(message[16..16 + payload.len()].to_vec())
    }

    /// `fresh` garbled where `bytes`, a hostile case of `template`, garbles the template: cut
    /// as short, the same bytes changed, the same junk after it.
    fn transplant(template: &[u8], bytes: &[u8], fresh: &[u8]) -> Vec<u8> {
        let mut out: Vec<u8> = bytes
            .iter()
            .zip(template)
            .zip(fresh)
            .map(|((&byte, &old), &fresh)| if byte == old { fresh } else { byte })
            .collect();
        out.extend_from_slice(bytes.get(template.len()..).unwrap_or_default());
        out
    }

    /// Handshake and transport messages cut short or garbled are dropped, never a panic. MAC1 is
    /// keyed by the receiver's public key, which anyone may know: each garbled handshake message
    /// gets a valid one, so it reaches Noise, which vouches for all but the type and the sender's
    /// index.
    #[test]
    fn hostile_messages_are_dropped() {
        let (one, two) = pair();
        let (a, b): (SocketAddr, SocketAddr) = (
            "192.0.2.1:1".parse().unwrap(),
            "192.0.2.2:2".parse().unwrap(),
        );
        let allow_initiation = || {
            let mut state = lock(&two.peers[0].state);
            state.latest_timestamp = [0; 12];
            state.last_initiation_received = None;
        };
        let remac = |message: &mut [u8], mac1_key: &[u8; 32]| {
            if message.len() >= 32 {
                crate::cookie::seal_macs(message, mac1_key, None);
            }
        };
        let initiation = || {
            one.initiate(&one.peers[0], Instant::now(), true)
                .unwrap()
                .pop()
                .unwrap()
        };
        let response = || {
            allow_initiation();
            two.handshake(&mut initiation(), Kind::Initiation, 0, a, false)
                .reply
                .unwrap()
        };
        let all = [
            Kind::Initiation,
            Kind::Response,
            Kind::Cookie,
            Kind::Transport,
        ];

        let template = initiation();
        crate::hostile::hostile_inputs(&template, |bytes| {
            let fresh = initiation();
            let mut message = transplant(&template, bytes, &fresh);
            let garbled = message.len() < fresh.len() || message[8..116] != fresh[8..116];
            remac(&mut message, &one.peers[0].keys.mac1_key);
            for (kind, under_load) in all.iter().flat_map(|&kind| [(kind, false), (kind, true)]) {
                allow_initiation();
                let handled = two.handshake(&mut message.clone(), kind, 0, a, under_load);
                assert!(handled.derived.is_none() || (kind == Kind::Initiation && !garbled));
            }
        });
        let template = response();
        crate::hostile::hostile_inputs(&template, |bytes| {
            let fresh = response();
            let mut message = transplant(&template, bytes, &fresh);
            let garbled = message.len() < fresh.len()
                || message[1..4] != fresh[1..4]
                || message[8..60] != fresh[8..60];
            remac(&mut message, &two.peers[0].keys.mac1_key);
            let handled = one.handshake(&mut message, Kind::Response, 0, b, false);
            assert_eq!(handled.derived.is_none(), garbled);
        });
        let cookie = || {
            allow_initiation();
            two.handshake(&mut initiation(), Kind::Initiation, 0, a, true)
                .reply
                .unwrap()
        };
        let template = cookie();
        crate::hostile::hostile_inputs(&template, |bytes| {
            one.handshake(
                &mut transplant(&template, bytes, &cookie()),
                Kind::Cookie,
                0,
                b,
                false,
            );
        });

        assert_eq!(
            one.handshake(&mut response(), Kind::Response, 0, b, false)
                .established,
            Some(0)
        );
        let sealed = || sealed(&one.sending(&one.peers[0]).unwrap(), &[0x45; 20]);
        let template = sealed();
        crate::hostile::hostile_inputs(&template, |bytes| {
            let fresh = sealed();
            let mut message = transplant(&template, bytes, &fresh);
            let whole = message.get(4..) == Some(&fresh[4..]);
            let Some((peer, keypair)) =
                crate::session::receiver(&message).and_then(|index| two.transport(index))
            else {
                return;
            };
            let opened = keypair.open(&mut message);
            assert_eq!(opened.is_some(), whole);
            if let Some((counter, len)) = opened
                && keypair.accept(counter)
            {
                two.received(&peer, &keypair, a, len > 0, Instant::now());
            }
        });
    }

    #[test]
    fn a_handshake_then_data_both_ways() {
        let (one, two) = pair();
        let now = Instant::now();
        let mut initiation = one
            .initiate(&one.peers[0], now, false)
            .unwrap()
            .pop()
            .unwrap();
        assert!(one.initiate(&one.peers[0], now, false).is_none());
        let handled = two.handshake(
            &mut initiation,
            Kind::Initiation,
            0,
            "192.0.2.1:1".parse().unwrap(),
            false,
        );
        let mut response = handled.reply.unwrap();
        // The responder may not send before the initiator confirms the session.
        assert!(two.sending(&two.peers[0]).is_none());
        let handled = one.handshake(
            &mut response,
            Kind::Response,
            0,
            "192.0.2.2:2".parse().unwrap(),
            false,
        );
        assert_eq!(handled.established, Some(0));
        assert_eq!(
            transport(&one, &two, b"ping", "192.0.2.1:9").unwrap(),
            b"ping"
        );
        assert_eq!(
            two.peers[0].endpoint(),
            Some("192.0.2.1:9".parse().unwrap())
        );
        assert_eq!(
            transport(&two, &one, b"pong", "192.0.2.2:2").unwrap(),
            b"pong"
        );
        // A replayed initiation is refused.
        assert!(
            two.handshake(
                &mut initiation,
                Kind::Initiation,
                0,
                "192.0.2.1:1".parse().unwrap(),
                false
            )
            .reply
            .is_none()
        );
    }

    /// The device a reload builds goes on with the sessions of the one before it, unless the
    /// peer's key is another.
    #[test]
    fn a_reloaded_device_goes_on_with_its_sessions() {
        let keys = Keys::new();
        let (one, two) = (keys.one(Arc::new(Vanilla)), keys.two(Arc::new(Vanilla)));
        let (a, b) = ("192.0.2.1:1", "192.0.2.2:2");
        let mut initiation = one
            .initiate(&one.peers[0], Instant::now(), false)
            .unwrap()
            .pop()
            .unwrap();
        let mut response = two
            .handshake(
                &mut initiation,
                Kind::Initiation,
                0,
                a.parse().unwrap(),
                false,
            )
            .reply
            .unwrap();
        one.handshake(&mut response, Kind::Response, 0, b.parse().unwrap(), false);
        transport(&one, &two, b"before", a).unwrap();

        let config = |psk| PeerConfig {
            public: StaticKeys::new(keys.a).public,
            psk,
            ..Default::default()
        };
        let build = |private, peers: &[PeerConfig]| {
            let next = Device::new(private, peers, Arc::new(Plain), Arc::new(Vanilla)).unwrap();
            next.resume(&two);
            next
        };
        // Another peer is first now: the sessions are found by the peer, not by its place.
        let other = PeerConfig {
            public: StaticKeys::new(crate::crypto::random()).public,
            ..Default::default()
        };
        let next = build(keys.b, &[other, config(keys.psk)]);
        assert_eq!(transport(&one, &next, b"after", a).unwrap(), b"after");
        assert_eq!(next.peers[1].endpoint(), Some(a.parse().unwrap()));
        let sending = next.sending(&next.peers[1]).unwrap();
        assert!(Arc::ptr_eq(&sending, &two.sending(&two.peers[0]).unwrap()));
        assert!(
            next.handshake(
                &mut initiation,
                Kind::Initiation,
                0,
                a.parse().unwrap(),
                false
            )
            .reply
            .is_none(),
            "a replayed initiation"
        );
        for (private, psk, what) in [
            (keys.b, crate::crypto::random(), "another pre-shared key"),
            (crate::crypto::random(), keys.psk, "another private key"),
        ] {
            let next = build(private, &[config(psk)]);
            assert!(transport(&one, &next, b"after", a).is_none(), "{what}");
        }
    }

    #[test]
    fn a_session_past_reject_after_takes_no_data() {
        let keys = Keys::new();
        let one = keys.one(Arc::new(Vanilla));
        let two = keys.two(Arc::new(Vanilla));
        let now = Instant::now();
        let mut initiation = one
            .initiate(&one.peers[0], now, false)
            .unwrap()
            .pop()
            .unwrap();
        let mut response = two
            .handshake(
                &mut initiation,
                Kind::Initiation,
                0,
                "192.0.2.1:1".parse().unwrap(),
                false,
            )
            .reply
            .unwrap();
        one.handshake(
            &mut response,
            Kind::Response,
            0,
            "192.0.2.2:2".parse().unwrap(),
            false,
        );
        assert!(transport(&one, &two, b"ping", "192.0.2.1:1").is_some());
        // The session goes on in a device that lets one live for no time at all.
        let two = two.with_timings(Timings {
            reject_after: Range::one(0),
            ..Timings::default()
        });
        assert!(
            transport(&one, &two, b"late", "192.0.2.1:1").is_none(),
            "a session past reject-after opened data"
        );
    }

    /// An initiator whose rekey goes unanswered stops after its attempts, as wireguard-go
    /// does, and does not start over each tick until it has data to send again.
    #[test]
    fn unanswered_rekeys_stop_after_the_attempts() {
        let (one, two) = pair();
        let start = Instant::now();
        let mut initiation = one
            .initiate(&one.peers[0], start, false)
            .unwrap()
            .pop()
            .unwrap();
        let from_one = "192.0.2.1:1".parse().unwrap();
        let mut response = two
            .handshake(&mut initiation, Kind::Initiation, 0, from_one, false)
            .reply
            .unwrap();
        let from_two = "192.0.2.2:2".parse().unwrap();
        one.handshake(&mut response, Kind::Response, 0, from_two, false);
        // The data must follow the handshake by more than the timers' millisecond.
        std::thread::sleep(Duration::from_millis(20));
        transport(&one, &two, b"ping", "192.0.2.1:1").unwrap();
        let initiations = (121..600)
            .flat_map(|second| one.tick(start + Duration::from_secs(second)))
            .filter(|action| matches!(action, Action::Initiate(..)))
            .count();
        assert!(
            initiations <= MAX_HANDSHAKE_ATTEMPTS as usize + 2,
            "{initiations} initiations to a peer that never answers"
        );
        assert!(
            initiations > MAX_HANDSHAKE_ATTEMPTS as usize,
            "gave up after {initiations} initiations"
        );
    }

    /// `one` and `two` after a handshake `one` began and data from it, all just now.
    fn connected(one: &Device, two: &Device) {
        let (a, b) = ("192.0.2.1:1", "192.0.2.2:2");
        let mut initiation = one
            .initiate(&one.peers[0], Instant::now(), true)
            .unwrap()
            .pop()
            .unwrap();
        let mut response = two
            .handshake(
                &mut initiation,
                Kind::Initiation,
                0,
                a.parse().unwrap(),
                false,
            )
            .reply
            .unwrap();
        one.handshake(&mut response, Kind::Response, 0, b.parse().unwrap(), false);
        transport(one, two, b"ping", a).unwrap();
    }

    /// The whitepaper's passive keepalive, section 6.5: whoever got data and sent nothing back
    /// says so after ten seconds, once; the persistent one goes on.
    #[test]
    fn a_quiet_receiver_sends_a_keepalive() {
        let keys = Keys::new();
        let (one, two) = (keys.one(Arc::new(Vanilla)), keys.two(Arc::new(Vanilla)));
        connected(&one, &two);
        let start = Instant::now();
        let at = |seconds| start + Duration::from_secs(seconds);
        assert_eq!(two.tick(at(5)), []);
        assert_eq!(two.tick(at(11)), [Action::Keepalive(0)]);
        two.sent(&two.peers[0], false, at(11));
        assert_eq!(two.tick(at(30)), []);

        let config = PeerConfig {
            public: StaticKeys::new(keys.a).public,
            psk: keys.psk,
            endpoint: two.peers[0].endpoint(),
            persistent_keepalive: Some(Range::one(25)),
            ..Default::default()
        };
        let two = Device::new(keys.b, &[config], Arc::new(Plain), Arc::new(Vanilla)).unwrap();
        std::thread::sleep(HANDSHAKE_INITIATION_RATE);
        connected(&one, &two);
        let start = Instant::now();
        let at = |seconds| start + Duration::from_secs(seconds);
        two.sent(&two.peers[0], false, at(0));
        assert!(two.tick(at(10)).is_empty());
        for round in 1..4 {
            assert!(two.tick(at(26 * round - 2)).is_empty(), "round {round}");
            let due = two.tick(at(26 * round));
            assert_eq!(due, [Action::Keepalive(0)], "round {round}");
            two.sent(&two.peers[0], false, at(26 * round));
        }
    }

    /// Keys nobody renewed are gone three times the reject-after later (section 6.3), and the
    /// indices their messages came under with them.
    #[test]
    fn a_dead_session_is_wiped() {
        let (one, two) = pair();
        connected(&one, &two);
        let at = |seconds| Instant::now() + Duration::from_secs(seconds);
        two.tick(at(530));
        assert!(two.peers[0].handshake().is_some());
        assert!(!read(&two.indices).is_empty());
        two.tick(at(541));
        assert!(two.peers[0].handshake().is_none());
        assert!(
            !read(&two.indices)
                .values()
                .any(|slot| matches!(slot, Slot::Keypair(..)))
        );
        assert!(transport(&one, &two, b"late", "192.0.2.1:1").is_none());
    }

    #[test]
    fn packets_staged_past_the_limit_push_out_the_oldest() {
        let (one, _) = pair();
        for index in 0..=MAX_STAGED {
            one.peers[0].stage(vec![index as u8]);
        }
        let staged = one.peers[0].take_staged();
        assert_eq!(staged.len(), MAX_STAGED);
        assert_eq!(
            (&staged[0][..], staged.back()),
            (&[1][..], Some(&vec![128]))
        );
        assert!(one.peers[0].take_staged().is_empty());
    }

    #[test]
    fn under_load_an_initiation_gets_a_cookie_first() {
        let (one, two) = pair();
        let source: SocketAddr = "192.0.2.1:1".parse().unwrap();
        let mut initiation = one
            .initiate(&one.peers[0], Instant::now(), false)
            .unwrap()
            .pop()
            .unwrap();
        let mut cookie = two
            .handshake(&mut initiation, Kind::Initiation, 0, source, true)
            .reply
            .unwrap();
        assert_eq!(cookie.len(), COOKIE_LEN);
        one.handshake(
            &mut cookie,
            Kind::Cookie,
            0,
            "192.0.2.2:2".parse().unwrap(),
            false,
        );
        let mut again = one
            .initiate(&one.peers[0], Instant::now(), true)
            .unwrap()
            .pop()
            .unwrap();
        let reply = two
            .handshake(&mut again, Kind::Initiation, 0, source, true)
            .reply
            .unwrap();
        assert_eq!(reply.len(), RESPONSE_LEN);
    }

    #[test]
    fn a_new_handshake_rotates_sessions_without_loss() {
        let (one, two) = pair();
        let a: SocketAddr = "192.0.2.1:1".parse().unwrap();
        let b: SocketAddr = "192.0.2.2:2".parse().unwrap();
        for _ in 0..3 {
            let mut initiation = one
                .initiate(&one.peers[0], Instant::now(), true)
                .unwrap()
                .pop()
                .unwrap();
            std::thread::sleep(HANDSHAKE_INITIATION_RATE);
            let mut response = two
                .handshake(&mut initiation, Kind::Initiation, 0, a, false)
                .reply
                .unwrap();
            // The old session still carries the responder's data until the new one is confirmed.
            if two.sending(&two.peers[0]).is_some() {
                assert_eq!(
                    transport(&two, &one, b"old", "192.0.2.2:2").unwrap(),
                    b"old"
                );
            }
            one.handshake(&mut response, Kind::Response, 0, b, false);
            assert_eq!(
                transport(&one, &two, b"new", "192.0.2.1:1").unwrap(),
                b"new"
            );
            assert_eq!(
                transport(&two, &one, b"back", "192.0.2.2:2").unwrap(),
                b"back"
            );
        }
        assert!(read(&one.indices).len() <= 3);
    }

    #[cfg(feature = "ciphers")]
    mod ciphers {
        use ring::aead::{AES_128_GCM, AES_256_GCM, Algorithm, CHACHA20_POLY1305};

        use super::*;
        use crate::ciphers::{Cipher, Ciphers};
        use crate::session::AES_REKEY_AFTER_MESSAGES;

        fn offer(list: &[Cipher]) -> Arc<dyn Negotiation> {
            Arc::new(Ciphers::new(list).unwrap())
        }

        fn initiation(initiator: &Device) -> Vec<u8> {
            initiator
                .initiate(&initiator.peers[0], Instant::now(), true)
                .unwrap()
                .pop()
                .unwrap()
        }

        /// The response to `initiation`, and the AEAD the responder derived.
        fn respond(responder: &Device, mut initiation: Vec<u8>) -> (Vec<u8>, &'static Algorithm) {
            let handled = responder.handshake(
                &mut initiation,
                Kind::Initiation,
                0,
                "192.0.2.9:9".parse().unwrap(),
                false,
            );
            (handled.reply.expect("accepted"), handled.derived.unwrap().1)
        }

        fn finish(initiator: &Device, mut response: Vec<u8>) -> &'static Algorithm {
            let handled = initiator.handshake(
                &mut response,
                Kind::Response,
                0,
                "192.0.2.9:9".parse().unwrap(),
                false,
            );
            assert_eq!(handled.established, Some(0));
            handled.derived.unwrap().1
        }

        /// A full handshake and data both ways: the AEAD both sides agreed on.
        fn shake(initiator: &Device, responder: &Device) -> &'static Algorithm {
            let (response, theirs) = respond(responder, initiation(initiator));
            let ours = finish(initiator, response);
            assert_eq!(ours, theirs);
            assert_eq!(
                transport(initiator, responder, b"there", "192.0.2.9:9").unwrap(),
                b"there"
            );
            assert_eq!(
                transport(responder, initiator, b"back", "192.0.2.9:9").unwrap(),
                b"back"
            );
            ours
        }

        /// Each session takes its initiator's preference, so two handshakes that cross carry
        /// different ciphers, and data flows over either.
        #[test]
        fn crossed_handshakes_each_keep_their_cipher() {
            let keys = Keys::new();
            let one = keys.one(offer(&[Cipher::AesGcm256, Cipher::AesGcm128]));
            let two = keys.two(offer(&[
                Cipher::AesGcm128,
                Cipher::AesGcm256,
                Cipher::ChaCha20Poly1305,
            ]));
            let (from_one, from_two) = (initiation(&one), initiation(&two));
            let (to_one, by_two) = respond(&two, from_one);
            let (to_two, by_one) = respond(&one, from_two);
            assert_eq!(finish(&one, to_one), by_two);
            assert_eq!(finish(&two, to_two), by_one);
            assert_eq!((by_two, by_one), (&AES_256_GCM, &AES_128_GCM));
            for _ in 0..2 {
                assert_eq!(transport(&one, &two, b"a", "192.0.2.9:9").unwrap(), b"a");
                assert_eq!(transport(&two, &one, b"b", "192.0.2.9:9").unwrap(), b"b");
            }
        }

        /// A new list takes effect at the next handshake. The list lives in the timestamp's low
        /// bits, so a shorter one lowers them; initiations a whitening interval apart still rise.
        /// Data sealed under the old cipher before the rekey still opens after it.
        #[test]
        fn a_rekey_changes_the_cipher_without_loss() {
            let keys = Keys::new();
            let mut one = keys.one(offer(&[
                Cipher::AesGcm128,
                Cipher::AesGcm256,
                Cipher::ChaCha20Poly1305,
            ]));
            let two = keys.two(offer(&[
                Cipher::ChaCha20Poly1305,
                Cipher::AesGcm256,
                Cipher::AesGcm128,
            ]));
            assert_eq!(shake(&one, &two), &AES_128_GCM);
            for (list, expected) in [
                (&[Cipher::ChaCha20Poly1305][..], &CHACHA20_POLY1305),
                (
                    &[Cipher::AesGcm256, Cipher::ChaCha20Poly1305][..],
                    &AES_256_GCM,
                ),
            ] {
                let old = one.sending(&one.peers[0]).unwrap();
                let mut in_flight = sealed(&old, b"old");
                std::thread::sleep(HANDSHAKE_INITIATION_RATE);
                one.negotiation = offer(list);
                assert_eq!(shake(&one, &two), expected);
                let (_, keypair) = two.transport(old.remote_index).unwrap();
                let (counter, _) = keypair.open(&mut in_flight).unwrap();
                assert!(keypair.accept(counter));
                assert_eq!(&in_flight[16..19], b"old");
            }
        }

        /// A reload builds the device anew: the peer that kept its state still takes its
        /// initiations and answers with what the new list asks for.
        #[test]
        fn a_reloaded_peer_renegotiates() {
            let keys = Keys::new();
            let one = keys.one(offer(&[Cipher::AesGcm256, Cipher::ChaCha20Poly1305]));
            let two = keys.two(offer(&[Cipher::ChaCha20Poly1305, Cipher::AesGcm256]));
            assert_eq!(shake(&one, &two), &AES_256_GCM);
            std::thread::sleep(HANDSHAKE_INITIATION_RATE);
            let one = keys.one(offer(&[Cipher::ChaCha20Poly1305]));
            assert_eq!(shake(&one, &two), &CHACHA20_POLY1305);
            std::thread::sleep(HANDSHAKE_INITIATION_RATE);
            let two = keys.two(offer(&[Cipher::AesGcm128, Cipher::ChaCha20Poly1305]));
            let one = keys.one(offer(&[Cipher::AesGcm128]));
            assert_eq!(shake(&one, &two), &AES_128_GCM);
        }

        /// Whichever side sent an AES-GCM session's limit asks for a new one, as wireguard-go
        /// does, and stops sending at twice the limit.
        #[test]
        fn an_aes_session_rekeys_after_its_messages_on_either_side() {
            let keys = Keys::new();
            let one = keys.one(offer(&[Cipher::AesGcm256, Cipher::ChaCha20Poly1305]));
            let two = keys.two(offer(&[Cipher::AesGcm256, Cipher::ChaCha20Poly1305]));
            assert_eq!(shake(&one, &two), &AES_256_GCM);
            let now = Instant::now();
            let keypair = two.sending(&two.peers[0]).unwrap();
            assert!(!keypair.initiator);
            assert_eq!(keypair.rekey_after, AES_REKEY_AFTER_MESSAGES);
            assert!(two.tick(now).is_empty());
            keypair.reserve(AES_REKEY_AFTER_MESSAGES).unwrap();
            assert!(matches!(two.tick(now)[..], [Action::Initiate(0, _)]));
            keypair.reserve(AES_REKEY_AFTER_MESSAGES).unwrap();
            assert!(two.sending(&two.peers[0]).is_none());
        }
    }
}
