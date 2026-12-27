//! Packet flows out of a socket that receives from many clients.
//!
//! An inbound such as tproxy reads every client's packets from one socket. The first packet from a
//! source opens a flow, which is routed like a connection, and later packets join it until it ends.
//! `udp_mapping` decides whether the destination is part of the flow's identity, `udp_filtering`
//! decides which remotes may answer into it, and `udp_nat_max` bounds the table: a new flow takes
//! the place of the one that has been idle the longest.

use ours_api::lock;
use std::collections::{BTreeSet, HashMap, HashSet};
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, Weak};
use std::task::{Context, Poll};

use ours_api::options::UDPNATBehavior;
use tokio::sync::mpsc::error::TrySendError;
use tokio::sync::{OwnedSemaphorePermit, Semaphore, mpsc};

use ours_api::session::Destination;
use ours_api::stream::PacketConn;
use ours_bufpool::Buf;

/// Packets a flow keeps waiting before it drops more. The receiving task takes in up to 128
/// packets, tokio's cooperative budget, before the flow's task on the same shard gets to run.
const QUEUE: usize = 256;
const FLOW_BYTES: usize = 256 * 1024;
const TOTAL_BYTES: usize = 8 * 1024 * 1024;
const MAX_PEERS: usize = 256;

struct QueuedPacket {
    packet: Buf,
    destination: Destination,
    _total: OwnedSemaphorePermit,
    _flow: OwnedSemaphorePermit,
}

/// Admission drops and evictions since this inbound was constructed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UdpNatStats {
    pub dropped: usize,
    pub evicted: usize,
    pub queued_bytes: usize,
}

/// Flows one inbound keeps when `udp_nat_max` is unset.
pub const DEFAULT_UDP_NAT_MAX: usize = ours_api::options::UDP_NAT_MAX as usize;

/// How `UdpNat` keys flows and filters replies, from the inbound's `udp_mapping` and
/// `udp_filtering`.
#[derive(Clone, Copy, Debug)]
pub struct UdpNatConfig {
    pub mapping: UDPNATBehavior,
    pub filtering: UDPNATBehavior,
    /// Flows kept at once; `0` selects [`DEFAULT_UDP_NAT_MAX`].
    pub max_flows: usize,
}

impl Default for UdpNatConfig {
    fn default() -> Self {
        Self {
            mapping: UDPNATBehavior::EndpointIndependent,
            filtering: UDPNATBehavior::EndpointIndependent,
            max_flows: DEFAULT_UDP_NAT_MAX,
        }
    }
}

/// Sends replies to the client of one flow on behalf of the remote addresses.
pub trait ReplySender: Send {
    fn enable_batching(&mut self) {}
    fn poll_ready(&mut self, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
    fn poll_flush(&mut self, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
    fn send_reply(&mut self, packet: Buf, from: &Destination, to: SocketAddr) -> io::Result<()>;
}

/// Replies that leave from the socket the client's datagrams came to, as the client expects.
pub struct SocketReplies {
    socket: Arc<tokio::net::UdpSocket>,
    sender: ours_net_sys::batch::Sender,
}

impl SocketReplies {
    pub fn new(socket: Arc<tokio::net::UdpSocket>) -> Self {
        SocketReplies {
            socket,
            sender: Default::default(),
        }
    }
}

impl ReplySender for SocketReplies {
    fn enable_batching(&mut self) {
        self.sender.enable_batching();
    }

    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.sender.poll_ready(&self.socket, cx)
    }

    fn poll_flush(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.sender.poll_flush(&self.socket, cx)
    }

    fn send_reply(&mut self, packet: Buf, _from: &Destination, to: SocketAddr) -> io::Result<()> {
        self.sender.send(&self.socket, packet, to)
    }
}

pub struct UdpNat {
    config: UdpNatConfig,
    flows: Mutex<Flows>,
    next_id: AtomicUsize,
    bytes: Arc<Semaphore>,
    dropped: AtomicUsize,
    evicted: AtomicUsize,
}

#[derive(Default)]
struct Flows {
    entries: HashMap<FlowKey, Flow>,
    /// Last packet stamped on the flows; ordering arrivals without a clock.
    tick: u64,
    order: BTreeSet<(u64, FlowKey)>,
}

impl Flows {
    fn tick(&mut self) -> u64 {
        self.tick = self.tick.wrapping_add(1);
        self.tick
    }

    /// Drops the flow that has waited longest for a packet. Its channel closes, which ends the
    /// relay task that owns it. The index bounds admission cost under source-address churn.
    fn evict_oldest(&mut self) {
        if let Some((_, key)) = self.order.pop_first() {
            self.entries.remove(&key);
        }
    }
}

struct Flow {
    id: usize,
    packets: mpsc::Sender<QueuedPacket>,
    bytes: Arc<Semaphore>,
    last_seen: u64,
    /// Destinations the client has sent to, as the reply filter sees them.
    peers: HashSet<Peer>,
}

#[cfg(target_pointer_width = "64")]
const _: () = assert!(size_of::<Flow>() == 80);

impl UdpNat {
    pub fn new(mut config: UdpNatConfig) -> Arc<Self> {
        if config.max_flows == 0 {
            config.max_flows = DEFAULT_UDP_NAT_MAX;
        }
        Arc::new(Self {
            config,
            flows: Mutex::new(Flows::default()),
            next_id: AtomicUsize::new(0),
            bytes: Arc::new(Semaphore::new(TOTAL_BYTES)),
            dropped: AtomicUsize::new(0),
            evicted: AtomicUsize::new(0),
        })
    }

    /// Hands a packet from `source` to its flow. When there is none, returns a new one, which the
    /// caller dispatches; `reply` makes its way back to the client.
    pub fn push(
        self: &Arc<Self>,
        source: SocketAddr,
        destination: Destination,
        packet: Buf,
        reply: impl FnOnce() -> Box<dyn ReplySender>,
    ) -> Option<Box<dyn PacketConn>> {
        let key = FlowKey::new(self.config.mapping, source, &destination);
        let mut flows = self.lock();
        let tick = flows.tick();
        let charge = packet.capacity().max(1) as u32;
        let Ok(total) = Arc::clone(&self.bytes).try_acquire_many_owned(charge) else {
            self.dropped.fetch_add(1, Ordering::Relaxed);
            return None;
        };
        let peer = Peer::new(self.config.filtering, &destination);
        let mut item = (packet, destination, total);
        if let Some(flow) = flows.entries.get_mut(&key) {
            if peer.is_some_and(|peer| flow.peers.len() >= MAX_PEERS && !flow.peers.contains(&peer))
            {
                self.dropped.fetch_add(1, Ordering::Relaxed);
                return None;
            }
            let Ok(bytes) = Arc::clone(&flow.bytes).try_acquire_many_owned(charge) else {
                self.dropped.fetch_add(1, Ordering::Relaxed);
                return None;
            };
            let queued = QueuedPacket {
                packet: item.0,
                destination: item.1,
                _total: item.2,
                _flow: bytes,
            };
            match flow.packets.try_send(queued) {
                Ok(()) => {
                    if let Some(peer) = peer {
                        flow.peers.insert(peer);
                    }
                    let old = std::mem::replace(&mut flow.last_seen, tick);
                    flows.order.remove(&(old, key.clone()));
                    flows.order.insert((tick, key));
                    return None;
                }
                Err(TrySendError::Full(_)) => {
                    self.dropped.fetch_add(1, Ordering::Relaxed);
                    return None;
                }
                Err(TrySendError::Closed(returned)) => {
                    item = (returned.packet, returned.destination, returned._total)
                }
            }
        }
        // A closed flow below is replaced in place, so only a genuinely new key grows the table.
        if flows.entries.len() >= self.config.max_flows && !flows.entries.contains_key(&key) {
            flows.evict_oldest();
            self.evicted.fetch_add(1, Ordering::Relaxed);
        }
        let (sender, receiver) = mpsc::channel(QUEUE);
        let bytes = Arc::new(Semaphore::new(FLOW_BYTES));
        let Ok(permit) = Arc::clone(&bytes).try_acquire_many_owned(charge) else {
            self.dropped.fetch_add(1, Ordering::Relaxed);
            return None;
        };
        let peers = peer.into_iter().collect();
        let _ = sender.try_send(QueuedPacket {
            packet: item.0,
            destination: item.1,
            _total: item.2,
            _flow: permit,
        });
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        if let Some(old) = flows.entries.insert(
            key.clone(),
            Flow {
                id,
                packets: sender,
                bytes,
                last_seen: tick,
                peers,
            },
        ) {
            flows.order.remove(&(old.last_seen, key.clone()));
        }
        flows.order.insert((tick, key.clone()));
        Some(Box::new(NatConn {
            nat: Arc::downgrade(self),
            id,
            key,
            packets: receiver,
            reply: reply(),
        }))
    }

    /// Flows open now.
    pub fn len(&self) -> usize {
        self.lock().entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    pub fn stats(&self) -> UdpNatStats {
        UdpNatStats {
            dropped: self.dropped.load(Ordering::Relaxed),
            evicted: self.evicted.load(Ordering::Relaxed),
            queued_bytes: TOTAL_BYTES - self.bytes.available_permits(),
        }
    }

    /// Whether a reply that `from` would send into the flow may reach the client. Only a remote the
    /// client has sent to passes: by address, or by address and port, as `udp_filtering` says.
    fn allows(&self, key: &FlowKey, id: usize, from: &Destination) -> bool {
        if self.config.filtering == UDPNATBehavior::EndpointIndependent {
            return true;
        }
        // A domain has no address a reply could be matched against, so it is let through.
        let Some(peer) = Peer::new(self.config.filtering, from) else {
            return true;
        };
        self.lock()
            .entries
            .get(key)
            .is_some_and(|flow| flow.id == id && flow.peers.contains(&peer))
    }

    // The map only ever holds whole entries, so a panic while it is held leaves it usable.
    fn lock(&self) -> MutexGuard<'_, Flows> {
        lock(&self.flows)
    }
}

/// What identifies a flow: its source and, when `udp_mapping` says so, its destination.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
struct FlowKey {
    source: SocketAddr,
    destination: Option<DestinationKey>,
}

#[cfg(target_pointer_width = "64")]
const _: () = assert!(size_of::<FlowKey>() == 56);

impl FlowKey {
    fn new(mapping: UDPNATBehavior, source: SocketAddr, destination: &Destination) -> Self {
        let with_port = mapping == UDPNATBehavior::AddressAndPortDependent;
        let destination = match (mapping, destination) {
            (UDPNATBehavior::EndpointIndependent, _) => None,
            (_, Destination::Socket(addr)) if with_port => {
                Some(DestinationKey::AddressAndPort(addr.ip(), addr.port()))
            }
            (_, Destination::Socket(addr)) => Some(DestinationKey::Address(addr.ip())),
            (_, Destination::Domain(domain, port)) if with_port => {
                Some(DestinationKey::DomainAndPort(Arc::clone(domain), *port))
            }
            (_, Destination::Domain(domain, _)) => Some(DestinationKey::Domain(Arc::clone(domain))),
        };
        Self {
            source,
            destination,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
enum DestinationKey {
    Address(IpAddr),
    AddressAndPort(IpAddr, u16),
    Domain(Arc<str>),
    DomainAndPort(Arc<str>, u16),
}

/// One address a flow accepts replies from, normalized to what `udp_filtering` compares.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
enum Peer {
    Address(IpAddr),
    AddressAndPort(SocketAddr),
}

#[cfg(target_pointer_width = "64")]
const _: () = assert!(size_of::<Peer>() == 32);

impl Peer {
    /// The filter entry for a destination the client sends to. `None` means the destination adds
    /// nothing to filter on: filtering is off, or a domain has no address to match against.
    fn new(filtering: UDPNATBehavior, destination: &Destination) -> Option<Self> {
        match (filtering, destination) {
            (UDPNATBehavior::EndpointIndependent, _) | (_, Destination::Domain(..)) => None,
            (UDPNATBehavior::AddressDependent, Destination::Socket(addr)) => {
                Some(Self::Address(addr.ip()))
            }
            (UDPNATBehavior::AddressAndPortDependent, Destination::Socket(addr)) => {
                Some(Self::AddressAndPort(*addr))
            }
        }
    }
}

struct NatConn {
    nat: Weak<UdpNat>,
    id: usize,
    key: FlowKey,
    packets: mpsc::Receiver<QueuedPacket>,
    reply: Box<dyn ReplySender>,
}

impl PacketConn for NatConn {
    fn enable_batching(&mut self) {
        self.reply.enable_batching();
    }
    fn poll_recv(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<(Buf, Destination)>> {
        self.packets.poll_recv(cx).map(|packet| {
            packet
                .map(|packet| (packet.packet, packet.destination))
                .ok_or_else(|| io::ErrorKind::BrokenPipe.into())
        })
    }

    fn poll_send_ready(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.reply.poll_ready(cx)
    }

    fn poll_flush(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.reply.poll_flush(cx)
    }

    fn send(&mut self, packet: Buf, destination: &Destination) -> io::Result<()> {
        let allowed = self
            .nat
            .upgrade()
            .is_some_and(|nat| nat.allows(&self.key, self.id, destination));
        if !allowed {
            return Ok(());
        }
        self.reply.send_reply(packet, destination, self.key.source)
    }
}

impl Drop for NatConn {
    fn drop(&mut self) {
        let Some(nat) = self.nat.upgrade() else {
            return;
        };
        let mut flows = nat.lock();
        // A newer flow may already have taken the key.
        if flows
            .entries
            .get(&self.key)
            .is_some_and(|flow| flow.id == self.id)
            && let Some(flow) = flows.entries.remove(&self.key)
        {
            flows.order.remove(&(flow.last_seen, self.key.clone()));
        }
    }
}

/// A packet flow another inbound handed over (`Inbound::inject_packet`), read as a socket only
/// one client sends to. Replies go back through the same flow.
pub struct Injected(Arc<Mutex<Box<dyn PacketConn>>>);

impl Injected {
    pub fn new(conn: Box<dyn PacketConn>) -> Injected {
        Injected(Arc::new(Mutex::new(conn)))
    }

    /// Hands each datagram and the address the client sent it to to `push`, until the flow
    /// ends or nothing comes for `idle` while `nat` has no flow left.
    pub async fn serve(
        &self,
        nat: &UdpNat,
        idle: std::time::Duration,
        mut push: impl FnMut(Buf, Destination),
    ) {
        loop {
            let next = std::future::poll_fn(|cx| lock(&self.0).poll_recv(cx));
            match tokio::time::timeout(idle, next).await {
                Ok(Ok((packet, to))) => push(packet, to),
                Ok(Err(_)) => return,
                Err(_) if nat.is_empty() => return,
                Err(_) => {}
            }
        }
    }

    /// Where replies to the client go: back through the flow as if they came from `local`, the
    /// address the client sent to.
    pub fn replies(&self, local: Destination) -> InjectedReplies {
        InjectedReplies {
            conn: Arc::clone(&self.0),
            local,
        }
    }
}

/// The replies of a flow made of an [`Injected`] one.
pub struct InjectedReplies {
    conn: Arc<Mutex<Box<dyn PacketConn>>>,
    local: Destination,
}

impl ReplySender for InjectedReplies {
    fn enable_batching(&mut self) {
        lock(&self.conn).enable_batching();
    }

    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        lock(&self.conn).poll_send_ready(cx)
    }

    fn poll_flush(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        lock(&self.conn).poll_flush(cx)
    }

    fn send_reply(&mut self, packet: Buf, _from: &Destination, _to: SocketAddr) -> io::Result<()> {
        lock(&self.conn).send(packet, &self.local)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::future::poll_fn;

    type Sent = Vec<(Vec<u8>, Destination, SocketAddr)>;

    struct Replies(Arc<Mutex<Sent>>);

    impl ReplySender for Replies {
        fn send_reply(
            &mut self,
            packet: Buf,
            from: &Destination,
            to: SocketAddr,
        ) -> io::Result<()> {
            lock(&self.0).push((packet.to_vec(), from.clone(), to));
            Ok(())
        }
    }

    fn packet(bytes: &[u8]) -> Buf {
        let mut buf = Buf::new(64, 8);
        buf.extend_from_slice(bytes).unwrap();
        buf
    }

    fn destination(addr: &str) -> Destination {
        addr.parse::<SocketAddr>().unwrap().into()
    }

    fn replies(sent: &Arc<Mutex<Sent>>) -> impl Fn() -> Box<dyn ReplySender> + Copy + '_ {
        move || Box::new(Replies(Arc::clone(sent))) as Box<dyn ReplySender>
    }

    #[tokio::test]
    async fn a_flood_is_bounded_and_another_flow_keeps_receiving() {
        let nat = UdpNat::new(UdpNatConfig::default());
        let sent = Arc::new(Mutex::new(Vec::new()));
        let remote = destination("203.0.113.1:53");
        let flood = "10.0.0.1:1".parse().unwrap();
        let mut held = None;
        for _ in 0..1000 {
            let mut packet = Buf::new(65536, 0);
            packet.extend_from_slice(&[0; 1200]).unwrap();
            if let Some(flow) = nat.push(flood, remote.clone(), packet, replies(&sent)) {
                held = Some(flow);
            }
        }
        assert_eq!(
            nat.stats().queued_bytes,
            FLOW_BYTES,
            "charge storage, not payload length"
        );
        assert_eq!(nat.stats().dropped, 996);
        let mut useful = nat
            .push(
                "10.0.0.2:2".parse().unwrap(),
                remote,
                packet(b"useful"),
                replies(&sent),
            )
            .unwrap();
        assert_eq!(
            &*poll_fn(|cx| useful.poll_recv(cx)).await.unwrap().0,
            b"useful"
        );
        drop(held);
        drop(useful);
        assert_eq!(nat.stats().queued_bytes, 0);
        assert!(nat.is_empty());
        assert!(nat.lock().order.is_empty());
    }

    #[test]
    fn all_flow_queues_have_a_global_storage_bound() {
        let nat = UdpNat::new(UdpNatConfig {
            filtering: UDPNATBehavior::AddressAndPortDependent,
            ..UdpNatConfig::default()
        });
        let sent = Arc::new(Mutex::new(Vec::new()));
        let mut held = Vec::new();
        for source in 1..=64 {
            for _ in 0..8 {
                if let Some(flow) = nat.push(
                    SocketAddr::from(([10, 0, 0, 1], source)),
                    destination("203.0.113.1:53"),
                    Buf::new(65536, 0),
                    replies(&sent),
                ) {
                    held.push(flow);
                }
            }
        }
        assert_eq!(nat.stats().queued_bytes, TOTAL_BYTES);
        assert!(nat.stats().dropped > 0);
        drop(held);
        assert_eq!(nat.stats().queued_bytes, 0);
    }

    #[tokio::test]
    async fn filtering_remembers_only_admitted_peers_and_bounds_their_number() {
        let nat = UdpNat::new(UdpNatConfig {
            filtering: UDPNATBehavior::AddressAndPortDependent,
            ..UdpNatConfig::default()
        });
        let source = "10.0.0.1:1".parse().unwrap();
        let sent = Arc::new(Mutex::new(Vec::new()));
        let first: Destination = SocketAddr::from(([203, 0, 113, 1], 1)).into();
        let mut flow = nat
            .push(source, first.clone(), packet(b"first"), replies(&sent))
            .unwrap();
        let _ = poll_fn(|cx| flow.poll_recv(cx)).await.unwrap();
        for port in 2..=MAX_PEERS as u16 {
            assert!(
                nat.push(
                    source,
                    SocketAddr::from(([203, 0, 113, 1], port)).into(),
                    packet(b"next"),
                    replies(&sent)
                )
                .is_none()
            );
            let _ = poll_fn(|cx| flow.poll_recv(cx)).await.unwrap();
        }
        let rejected: Destination =
            SocketAddr::from(([203, 0, 113, 1], MAX_PEERS as u16 + 1)).into();
        nat.push(source, rejected.clone(), packet(b"drop"), replies(&sent));
        assert_eq!(nat.stats().dropped, 1);
        assert_eq!(
            nat.lock().entries.values().next().unwrap().peers.len(),
            MAX_PEERS
        );
        flow.send(packet(b"foreign"), &rejected).unwrap();
        assert!(lock(&sent).is_empty());
        nat.push(source, first.clone(), packet(b"known"), replies(&sent));
        assert_eq!(
            &*poll_fn(|cx| flow.poll_recv(cx)).await.unwrap().0,
            b"known"
        );
        flow.send(packet(b"allowed"), &first).unwrap();
        assert_eq!(lock(&sent).len(), 1);
    }

    #[tokio::test]
    async fn packets_from_one_source_share_a_flow_until_it_ends() {
        let nat = UdpNat::new(UdpNatConfig::default());
        let client: SocketAddr = "10.0.0.2:5000".parse().unwrap();
        let remote = destination("203.0.113.1:53");
        let sent = Arc::new(Mutex::new(Vec::new()));
        let reply = replies(&sent);

        let mut flow = nat
            .push(client, remote.clone(), packet(b"one"), reply)
            .expect("first packet opens a flow");
        assert!(
            nat.push(client, remote.clone(), packet(b"two"), reply)
                .is_none()
        );
        for want in [&b"one"[..], b"two"] {
            let (got, destination) = poll_fn(|cx| flow.poll_recv(cx)).await.unwrap();
            assert_eq!((&*got, &destination), (want, &remote));
        }

        flow.send(packet(b"answer"), &remote).unwrap();
        assert_eq!(*lock(&sent), [(b"answer".to_vec(), remote.clone(), client)]);

        drop(flow);
        assert!(nat.is_empty());
        assert!(nat.push(client, remote, packet(b"three"), reply).is_some());
    }

    #[tokio::test]
    async fn a_new_flow_evicts_the_one_idle_the_longest() {
        let nat = UdpNat::new(UdpNatConfig {
            max_flows: 2,
            ..UdpNatConfig::default()
        });
        let remote = destination("203.0.113.1:53");
        let sent = Arc::new(Mutex::new(Vec::new()));
        let reply = replies(&sent);
        let clients: Vec<SocketAddr> = ["10.0.0.2:5000", "10.0.0.3:5000", "10.0.0.4:5000"]
            .map(|addr| addr.parse().unwrap())
            .into();

        let _first = nat
            .push(clients[0], remote.clone(), packet(b"one"), reply)
            .expect("first packet opens a flow");
        let mut second = nat
            .push(clients[1], remote.clone(), packet(b"two"), reply)
            .expect("second packet opens a flow");
        // The first flow is the older one, but the second has now been idle for longer.
        assert!(
            nat.push(clients[0], remote.clone(), packet(b"more"), reply)
                .is_none()
        );
        let _third = nat
            .push(clients[2], remote.clone(), packet(b"three"), reply)
            .expect("third packet evicts the second");
        assert_eq!((nat.len(), nat.stats().evicted), (2, 1));
        assert!(
            nat.push(clients[0], remote.clone(), packet(b"again"), reply)
                .is_none(),
            "the first flow goes on"
        );
        // The evicted flow's first packet stays queued; once drained, its channel is closed, which
        // ends its relay.
        let (_, destination) = poll_fn(|cx| second.poll_recv(cx)).await.unwrap();
        assert_eq!(destination, remote);
        assert!(poll_fn(|cx| second.poll_recv(cx)).await.is_err());
    }

    /// The relay of an evicted flow ends after a new flow of the same client has taken its key.
    #[tokio::test]
    async fn an_evicted_flow_ending_late_leaves_the_flow_that_took_its_key() {
        let nat = UdpNat::new(UdpNatConfig {
            filtering: UDPNATBehavior::AddressAndPortDependent,
            max_flows: 1,
            ..UdpNatConfig::default()
        });
        let (client, other) = (
            "10.0.0.2:5000".parse().unwrap(),
            "10.0.0.3:5000".parse().unwrap(),
        );
        let remote = destination("203.0.113.1:53");
        let sent = Arc::new(Mutex::new(Vec::new()));
        let reply = replies(&sent);

        let mut evicted = nat
            .push(client, remote.clone(), packet(b"one"), reply)
            .unwrap();
        let _other = nat
            .push(other, remote.clone(), packet(b"two"), reply)
            .unwrap();
        let mut current = nat
            .push(client, remote.clone(), packet(b"three"), reply)
            .expect("the client's flow was evicted, so this opens another");
        evicted.send(packet(b"stale"), &remote).unwrap();
        assert!(lock(&sent).is_empty(), "an evicted flow still answers");
        drop(evicted);
        assert_eq!(nat.len(), 1);
        assert!(
            nat.push(client, remote.clone(), packet(b"four"), reply)
                .is_none(),
            "the current flow lost its key"
        );
        for want in [&b"three"[..], b"four"] {
            let (got, _) = poll_fn(|cx| current.poll_recv(cx)).await.unwrap();
            assert_eq!(&*got, want);
        }
    }

    #[tokio::test]
    async fn address_dependent_mapping_keys_flows_by_destination_address() {
        let nat = UdpNat::new(UdpNatConfig {
            mapping: UDPNATBehavior::AddressDependent,
            ..UdpNatConfig::default()
        });
        let client: SocketAddr = "10.0.0.2:5000".parse().unwrap();
        let first = destination("203.0.113.1:53");
        let same_address = destination("203.0.113.1:80");
        let second = destination("203.0.113.2:53");
        let sent = Arc::new(Mutex::new(Vec::new()));
        let reply = replies(&sent);

        let one = nat
            .push(client, first, packet(b"one"), reply)
            .expect("first destination opens a flow");
        assert!(
            nat.push(client, same_address, packet(b"two"), reply)
                .is_none()
        );
        let two = nat
            .push(client, second, packet(b"three"), reply)
            .expect("another destination opens another flow");
        assert_eq!(nat.len(), 2);

        drop((one, two));
        assert!(nat.is_empty());
    }

    #[tokio::test]
    async fn address_dependent_filtering_takes_any_port_of_the_address() {
        let nat = UdpNat::new(UdpNatConfig {
            filtering: UDPNATBehavior::AddressDependent,
            ..UdpNatConfig::default()
        });
        let client: SocketAddr = "10.0.0.2:5000".parse().unwrap();
        let remote = destination("203.0.113.1:53");
        let same_address = destination("203.0.113.1:443");
        let foreign = destination("198.51.100.7:53");
        let sent = Arc::new(Mutex::new(Vec::new()));
        let reply = replies(&sent);

        let mut flow = nat
            .push(client, remote.clone(), packet(b"query"), reply)
            .expect("first packet opens a flow");
        flow.send(packet(b"answer"), &remote).unwrap();
        // The client has sent to this address, so another of its ports may answer too.
        flow.send(packet(b"other port"), &same_address).unwrap();
        flow.send(packet(b"spoofed"), &foreign).unwrap();
        assert_eq!(
            *lock(&sent),
            [
                (b"answer".to_vec(), remote, client),
                (b"other port".to_vec(), same_address, client)
            ]
        );
    }

    #[tokio::test]
    async fn filtering_drops_a_reply_from_another_address() {
        let nat = UdpNat::new(UdpNatConfig {
            filtering: UDPNATBehavior::AddressAndPortDependent,
            ..UdpNatConfig::default()
        });
        let client: SocketAddr = "10.0.0.2:5000".parse().unwrap();
        let remote = destination("203.0.113.1:53");
        let foreign = destination("198.51.100.7:53");
        let sent = Arc::new(Mutex::new(Vec::new()));
        let reply = replies(&sent);

        let mut flow = nat
            .push(client, remote.clone(), packet(b"query"), reply)
            .expect("first packet opens a flow");
        flow.send(packet(b"answer"), &remote).unwrap();
        flow.send(packet(b"spoofed"), &foreign).unwrap();
        assert_eq!(*lock(&sent), [(b"answer".to_vec(), remote, client)]);
    }

    /// A flow another inbound handed over is served as long as one of the flows it opened runs,
    /// however quiet, and answered from the address its client sent to.
    #[tokio::test(start_paused = true)]
    async fn an_injected_flow_ends_once_idle_with_no_flow_left() {
        let idle = std::time::Duration::from_secs(10);
        let nat = UdpNat::new(UdpNatConfig::default());
        let (conn, mut client) = ours_testkit::datagrams();
        let injected = Injected::new(conn);
        let local = destination("203.0.113.1:53");
        client.send(b"query", local.clone());
        let (opened, mut flows) = mpsc::unbounded_channel();
        let serving = ours_api::task::spawn({
            let nat = Arc::clone(&nat);
            async move {
                let source = "10.0.0.2:5000".parse().unwrap();
                let push = |packet, to: Destination| {
                    let reply = || Box::new(injected.replies(to.clone())) as Box<dyn ReplySender>;
                    if let Some(flow) = nat.push(source, to.clone(), packet, reply) {
                        opened.send(flow).unwrap();
                    }
                };
                injected.serve(&nat, idle, push).await;
            }
        });
        let mut flow = flows.recv().await.unwrap();
        let (query, to) = poll_fn(|cx| flow.poll_recv(cx)).await.unwrap();
        assert_eq!((&*query, &to), (&b"query"[..], &local));
        flow.send(packet(b"answer"), &destination("198.51.100.7:1"))
            .unwrap();
        assert_eq!(client.recv().await, (b"answer".to_vec(), local));

        tokio::time::sleep(idle * 3).await;
        assert!(!serving.is_finished(), "a flow still runs");
        drop(flow);
        tokio::time::sleep(idle * 2).await;
        assert!(serving.is_finished(), "served with no flow left");
    }
}
