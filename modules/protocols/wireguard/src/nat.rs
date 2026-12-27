//! What peers open through the endpoint reaches the routing as sing-box's system stack has it
//! reach it: a TCP or UDP packet from a peer to an address that is not the endpoint's own is
//! rewritten to the endpoint's listener, its source port to one the table hands out; the
//! listener reads the original addresses back from the table, and the replies are rewritten back
//! on their way to the peer. Nothing in the kernel is configured for it.

use ours_api::fnv::Fnv;
use ours_api::lock;
use std::collections::HashMap;
use std::hash::BuildHasherDefault;
use std::net::{IpAddr, SocketAddr};
use std::sync::Mutex;
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::{Duration, Instant};

use ours_wireguard::offload::{fold, sum};

pub const TCP: u8 = 6;
pub const UDP: u8 = 17;
/// IPv6's Fragment header.
const FRAGMENT: u8 = 44;
/// How long the rewrite of a datagram's first piece waits for the rest, as the kernel waits to
/// reassemble one (`ipfrag_time`).
const FRAGMENT_TIME: Duration = Duration::from_secs(30);
const FRAGMENTS_MAX: usize = 4096;
const FIRST_PORT: u16 = 1024;
/// The ports of one protocol.
const PORTS: u32 = u16::MAX as u32 - FIRST_PORT as u32 + 1;
/// The ports of one protocol a single source address may hold: a peer walking its source ports
/// or destinations takes a quarter, and the other peers keep the rest.
const PORTS_PER_SOURCE: u32 = PORTS / 4;
/// How long a closed TCP flow keeps its port for the packets still on their way, as in
/// sing-tun; open ones idle out with the UDP timeout, as there.
const CLOSING: Duration = Duration::from_secs(10);
const FIN: u8 = 0x01;
const SYN: u8 = 0x02;
const RST: u8 = 0x04;
const ACK: u8 = 0x10;

/// The original ends of a flow the listener took.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Flow {
    pub source: SocketAddr,
    pub destination: SocketAddr,
}

struct Entry {
    flow: Flow,
    used: Instant,
    fin_forward: bool,
    fin_reverse: bool,
    closed: bool,
}

impl Entry {
    fn new(flow: Flow, now: Instant) -> Entry {
        Entry {
            flow,
            used: now,
            fin_forward: false,
            fin_reverse: false,
            closed: false,
        }
    }

    /// Notes a TCP packet with `flags` on the flow, `reverse` when the listener sent it. False
    /// for a new connection's SYN on the ends of a closed one, which then needs a port of its own.
    fn observe(&mut self, flags: u8, reverse: bool, now: Instant) -> bool {
        if self.closed && !reverse && flags & (SYN | ACK) == SYN {
            return false;
        }
        if flags & RST != 0 {
            self.closed = true;
        } else if flags & FIN != 0 {
            if reverse {
                self.fin_reverse = true;
            } else {
                self.fin_forward = true;
            }
            self.closed = self.fin_forward && self.fin_reverse;
        }
        self.used = now;
        true
    }
}

/// The TCP flags of a parsed packet; none for UDP.
fn tcp_flags(packet: &[u8], parsed: &Parsed) -> u8 {
    if parsed.protocol == TCP {
        packet[parsed.transport + 13]
    } else {
        0
    }
}

/// The pieces of one datagram: its identification, protocol and ends as it was sent.
type Datagram = (u32, u8, IpAddr, IpAddr);

#[derive(Default)]
struct Table {
    ports: HashMap<(u8, u16), Entry, BuildHasherDefault<Fnv>>,
    /// Its keys, as those of `held` and `fragments`, are the peer's to pick: hashed without a
    /// secret, they could be made to collide.
    flows: HashMap<(u8, SocketAddr, SocketAddr), u16>,
    /// The ports each protocol has given out, all and by source address.
    held: HashMap<(u8, Option<IpAddr>), u32>,
    next: u16,
    /// The ends a datagram's first piece was rewritten to, for the pieces after it.
    fragments: HashMap<Datagram, (IpAddr, IpAddr, Instant)>,
}

impl Table {
    fn count(&self, protocol: u8, source: Option<IpAddr>) -> u32 {
        self.held.get(&(protocol, source)).copied().unwrap_or(0)
    }

    /// Takes back a port `source` held.
    fn release(&mut self, protocol: u8, source: IpAddr) {
        for source in [None, Some(source)] {
            if let Some(count) = self.held.get_mut(&(protocol, source)) {
                *count -= 1;
                if *count == 0 {
                    self.held.remove(&(protocol, source));
                }
            }
        }
    }
}

/// The listener of one address family: the endpoint's address and the ports of its sockets.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Listener {
    pub address: Option<IpAddr>,
    pub tcp: u16,
    pub udp: u16,
}

pub struct Nat {
    /// The listener's address of each family: the endpoint's first one.
    addresses: [Option<IpAddr>; 2],
    /// Its TCP port above its UDP port, by family; zero until it listens.
    ports: [AtomicU32; 2],
    /// The endpoint's own addresses: packets to them are not rewritten.
    own: Vec<IpAddr>,
    table: Mutex<Table>,
    udp_idle: Duration,
}

/// The parts of a TCP or UDP packet a rewrite touches.
struct Parsed {
    v6: bool,
    transport: usize,
    protocol: u8,
}

fn parse(packet: &[u8]) -> Option<Parsed> {
    let (v6, transport, protocol) = match packet.first()? >> 4 {
        4 if packet.len() >= 20 => {
            // Fragments other than the first carry no ports.
            if u16::from_be_bytes([packet[6], packet[7]]) & 0x1fff != 0 {
                return None;
            }
            let header = usize::from(packet[0] & 0x0f) * 4;
            if header < 20 {
                return None;
            }
            (false, header, packet[9])
        }
        6 if packet.len() >= 48 && packet[6] == FRAGMENT => {
            if u16::from_be_bytes([packet[42], packet[43]]) >> 3 != 0 {
                return None;
            }
            (true, 48, packet[40])
        }
        6 if packet.len() >= 40 => (true, 40, packet[6]),
        _ => return None,
    };
    let needed = transport + if protocol == TCP { 18 } else { 8 };
    (matches!(protocol, TCP | UDP) && packet.len() >= needed).then_some(Parsed {
        v6,
        transport,
        protocol,
    })
}

/// The identification and protocol of the datagram `packet` is a piece of, and whether it is the
/// first piece; none for a whole datagram.
fn fragment(packet: &[u8]) -> Option<(u32, u8, bool)> {
    match packet.first()? >> 4 {
        4 if packet.len() >= 20 => {
            let flags = u16::from_be_bytes([packet[6], packet[7]]);
            let id = u32::from(u16::from_be_bytes([packet[4], packet[5]]));
            (flags & 0x3fff != 0).then_some((id, packet[9], flags & 0x1fff == 0))
        }
        6 if packet.len() >= 48 && packet[6] == FRAGMENT => {
            let id = u32::from_be_bytes(packet[44..48].try_into().expect("4 bytes"));
            let first = u16::from_be_bytes([packet[42], packet[43]]) >> 3 == 0;
            Some((id, packet[40], first))
        }
        _ => None,
    }
}

/// Puts `source` and `destination` into the IP header of a piece that carries no ports.
fn readdress(packet: &mut [u8], source: IpAddr, destination: IpAddr) {
    let v6 = packet[0] >> 4 == 6;
    let (at, len) = if v6 { (8, 16) } else { (12, 4) };
    for (field, address) in [(at, source), (at + len, destination)] {
        let (bytes, n) = octets(address);
        let new = &bytes[..n.min(len)];
        if !v6 {
            let old: [u8; 4] = packet[field..field + 4].try_into().expect("4 bytes");
            adjust(packet, 10, &old, new);
        }
        packet[field..field + len].copy_from_slice(new);
    }
}

fn addresses(packet: &[u8], v6: bool) -> (IpAddr, IpAddr) {
    if v6 {
        let source: [u8; 16] = packet[8..24].try_into().expect("16 bytes");
        let destination: [u8; 16] = packet[24..40].try_into().expect("16 bytes");
        (source.into(), destination.into())
    } else {
        let source: [u8; 4] = packet[12..16].try_into().expect("4 bytes");
        let destination: [u8; 4] = packet[16..20].try_into().expect("4 bytes");
        (source.into(), destination.into())
    }
}

fn port(packet: &[u8], at: usize) -> u16 {
    u16::from_be_bytes([packet[at], packet[at + 1]])
}

/// RFC 1624: the checksum at `field` after the bytes `old` became `new`.
fn adjust(packet: &mut [u8], field: usize, old: &[u8], new: &[u8]) {
    let checksum = port(packet, field);
    let sum_old = sum(old, 0);
    let sum_new = sum(new, 0);
    let mut total = u64::from(!checksum) + u64::from(!fold(sum_old)) + sum_new;
    total = u64::from(fold(total));
    packet[field..field + 2].copy_from_slice(&(!(total as u16)).to_be_bytes());
}

fn octets(address: IpAddr) -> ([u8; 16], usize) {
    match address {
        IpAddr::V4(v4) => {
            let mut out = [0; 16];
            out[..4].copy_from_slice(&v4.octets());
            (out, 4)
        }
        IpAddr::V6(v6) => (v6.octets(), 16),
    }
}

/// Rewrites an address (`source` or not) and a port of a parsed packet, with its checksums.
fn rewrite(packet: &mut [u8], parsed: &Parsed, source: bool, address: IpAddr, new_port: u16) {
    let (address_at, address_len) = match (parsed.v6, source) {
        (true, true) => (8, 16),
        (true, false) => (24, 16),
        (false, true) => (12, 4),
        (false, false) => (16, 4),
    };
    let port_at = parsed.transport + if source { 0 } else { 2 };
    let checksum_at = parsed.transport + if parsed.protocol == TCP { 16 } else { 6 };
    let (new_bytes, new_len) = octets(address);
    let new_address = &new_bytes[..new_len.min(address_len)];
    let mut old_bytes = [0u8; 16];
    old_bytes[..address_len].copy_from_slice(&packet[address_at..address_at + address_len]);
    let old_address = &old_bytes[..address_len];
    let old_port = [packet[port_at], packet[port_at + 1]];
    let skip_transport = parsed.protocol == UDP && !parsed.v6 && port(packet, checksum_at) == 0;
    if !skip_transport {
        adjust(packet, checksum_at, old_address, new_address);
        adjust(packet, checksum_at, &old_port, &new_port.to_be_bytes());
        // Zero says a datagram has no checksum, which IPv6 drops: RFC 768 sends its other form.
        if parsed.protocol == UDP && port(packet, checksum_at) == 0 {
            packet[checksum_at..checksum_at + 2].fill(0xff);
        }
    }
    if !parsed.v6 {
        adjust(packet, 10, old_address, new_address);
    }
    packet[address_at..address_at + address_len].copy_from_slice(new_address);
    packet[port_at..port_at + 2].copy_from_slice(&new_port.to_be_bytes());
}

impl Nat {
    pub fn new(own: Vec<IpAddr>, udp_idle: Duration) -> Nat {
        let first = |v6: bool| own.iter().copied().find(|address| address.is_ipv6() == v6);
        Nat {
            addresses: [first(false), first(true)],
            ports: Default::default(),
            own,
            table: Mutex::default(),
            udp_idle,
        }
    }

    /// The listener's address of a family, which `listen` gives the ports of.
    pub fn address(&self, v6: bool) -> Option<IpAddr> {
        self.addresses[usize::from(v6)]
    }

    pub fn listen(&self, v6: bool, tcp: u16, udp: u16) {
        self.ports[usize::from(v6)]
            .store((u32::from(tcp) << 16) | u32::from(udp), Ordering::Relaxed);
    }

    fn listener(&self, v6: bool) -> Listener {
        let ports = self.ports[usize::from(v6)].load(Ordering::Relaxed);
        Listener {
            address: self.address(v6),
            tcp: (ports >> 16) as u16,
            udp: ports as u16,
        }
    }

    fn table(&self) -> std::sync::MutexGuard<'_, Table> {
        lock(&self.table)
    }

    /// Rewrites a packet a peer sent to a foreign address to the listener. False drops it: a
    /// packet that can be neither delivered as it is nor rewritten.
    pub fn inbound(&self, packet: &mut [u8], now: Instant) -> bool {
        let Some(parsed) = parse(packet) else {
            return ours_wireguard::offload::destination(packet)
                .is_some_and(|destination| self.own.contains(&destination))
                || self.follow(packet);
        };
        let (source_ip, destination_ip) = addresses(packet, parsed.v6);
        if self.own.contains(&destination_ip) {
            return true;
        }
        let listener = self.listener(parsed.v6);
        let (Some(address), listen_port) = (
            listener.address,
            if parsed.protocol == TCP {
                listener.tcp
            } else {
                listener.udp
            },
        ) else {
            return false;
        };
        if listen_port == 0 {
            return false;
        }
        let source = SocketAddr::new(source_ip, port(packet, parsed.transport));
        let destination = SocketAddr::new(destination_ip, port(packet, parsed.transport + 2));
        let flags = tcp_flags(packet, &parsed);
        let Some(nat_port) = self.port(
            parsed.protocol,
            Flow {
                source,
                destination,
            },
            flags,
            now,
        ) else {
            return false;
        };
        rewrite(packet, &parsed, true, source_ip, nat_port);
        rewrite(packet, &parsed, false, address, listen_port);
        self.remember(
            packet,
            (source_ip, destination_ip),
            (source_ip, address),
            now,
        );
        true
    }

    /// Keeps the rewrite of a datagram's first piece, `from` the ends it had `to` the ones it got.
    fn remember(&self, packet: &[u8], from: (IpAddr, IpAddr), to: (IpAddr, IpAddr), now: Instant) {
        let Some((id, protocol, true)) = fragment(packet) else {
            return;
        };
        let mut table = self.table();
        if table.fragments.len() >= FRAGMENTS_MAX {
            table
                .fragments
                .retain(|_, (.., at)| now.saturating_duration_since(*at) < FRAGMENT_TIME);
            if table.fragments.len() >= FRAGMENTS_MAX {
                return;
            }
        }
        table
            .fragments
            .insert((id, protocol, from.0, from.1), (to.0, to.1, now));
    }

    /// Rewrites a piece after the first of a datagram whose first piece was rewritten; false
    /// when none was.
    fn follow(&self, packet: &mut [u8]) -> bool {
        let Some((id, protocol, false)) = fragment(packet) else {
            return false;
        };
        let (source, destination) = addresses(packet, packet[0] >> 4 == 6);
        let Some(&(new_source, new_destination, _)) =
            self.table()
                .fragments
                .get(&(id, protocol, source, destination))
        else {
            return false;
        };
        readdress(packet, new_source, new_destination);
        true
    }

    fn port(&self, protocol: u8, flow: Flow, flags: u8, now: Instant) -> Option<u16> {
        let mut table = self.table();
        let table = &mut *table;
        if let Some(&port) = table.flows.get(&(protocol, flow.source, flow.destination)) {
            if table
                .ports
                .get_mut(&(protocol, port))
                .is_some_and(|entry| entry.observe(flags, false, now))
            {
                return Some(port);
            }
            if let Some(entry) = table.ports.remove(&(protocol, port)) {
                table.release(protocol, entry.flow.source.ip());
            }
        }
        if table.count(protocol, None) >= PORTS
            || table.count(protocol, Some(flow.source.ip())) >= PORTS_PER_SOURCE
        {
            table
                .flows
                .remove(&(protocol, flow.source, flow.destination));
            return None;
        }
        let start = table.next.max(FIRST_PORT);
        let mut candidate = start;
        loop {
            if !table.ports.contains_key(&(protocol, candidate)) {
                break;
            }
            candidate = if candidate == u16::MAX {
                FIRST_PORT
            } else {
                candidate + 1
            };
            if candidate == start {
                table
                    .flows
                    .remove(&(protocol, flow.source, flow.destination));
                return None;
            }
        }
        table.next = if candidate == u16::MAX {
            FIRST_PORT
        } else {
            candidate + 1
        };
        table
            .ports
            .insert((protocol, candidate), Entry::new(flow, now));
        for source in [None, Some(flow.source.ip())] {
            *table.held.entry((protocol, source)).or_default() += 1;
        }
        table
            .flows
            .insert((protocol, flow.source, flow.destination), candidate);
        Some(candidate)
    }

    /// Rewrites a reply of the listener back to the flow it answers; leaves other packets as
    /// they are.
    pub fn outbound(&self, packet: &mut [u8], now: Instant) {
        let Some(parsed) = parse(packet) else {
            self.follow(packet);
            return;
        };
        let listener = self.listener(parsed.v6);
        let listen_port = if parsed.protocol == TCP {
            listener.tcp
        } else {
            listener.udp
        };
        if listen_port == 0 || port(packet, parsed.transport) != listen_port {
            return;
        }
        let (source_ip, destination_ip) = addresses(packet, parsed.v6);
        if listener.address != Some(source_ip) {
            return;
        }
        let nat_port = port(packet, parsed.transport + 2);
        let flags = tcp_flags(packet, &parsed);
        let flow = {
            let mut table = self.table();
            let Some(entry) = table.ports.get_mut(&(parsed.protocol, nat_port)) else {
                return;
            };
            if parsed.protocol == TCP {
                entry.observe(flags, true, now);
            }
            entry.flow
        };
        rewrite(
            packet,
            &parsed,
            true,
            flow.destination.ip(),
            flow.destination.port(),
        );
        rewrite(packet, &parsed, false, flow.source.ip(), flow.source.port());
        self.remember(
            packet,
            (source_ip, destination_ip),
            (flow.destination.ip(), flow.source.ip()),
            now,
        );
    }

    /// The flow the listener sees as coming from `peer` (the peer's address and a port of the
    /// table).
    pub fn flow(&self, protocol: u8, peer: SocketAddr) -> Option<Flow> {
        self.table()
            .ports
            .get(&(protocol, peer.port()))
            .map(|entry| entry.flow)
            .filter(|flow| flow.source.ip() == peer.ip())
    }

    /// Forgets flows idle for longer than their protocol keeps them.
    pub fn expire(&self, now: Instant) {
        let mut table = self.table();
        let udp_idle = self.udp_idle;
        let mut gone = Vec::new();
        table.ports.retain(|(protocol, _), entry| {
            let idle = if *protocol == TCP && entry.closed {
                CLOSING
            } else {
                udp_idle
            };
            let keep = now.saturating_duration_since(entry.used) < idle;
            if !keep {
                gone.push((*protocol, entry.flow));
            }
            keep
        });
        for (protocol, flow) in gone {
            table
                .flows
                .remove(&(protocol, flow.source, flow.destination));
            table.release(protocol, flow.source.ip());
        }
        table
            .fragments
            .retain(|_, (.., at)| now.saturating_duration_since(*at) < FRAGMENT_TIME);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ours_wireguard::offload::pseudo;

    fn udp4(
        source: [u8; 4],
        source_port: u16,
        destination: [u8; 4],
        destination_port: u16,
    ) -> Vec<u8> {
        let mut packet = vec![0u8; 28 + 5];
        packet[0] = 0x45;
        let len = packet.len() as u16;
        packet[2..4].copy_from_slice(&len.to_be_bytes());
        packet[8] = 64;
        packet[9] = UDP;
        packet[12..16].copy_from_slice(&source);
        packet[16..20].copy_from_slice(&destination);
        packet[20..22].copy_from_slice(&source_port.to_be_bytes());
        packet[22..24].copy_from_slice(&destination_port.to_be_bytes());
        packet[24..26].copy_from_slice(&13u16.to_be_bytes());
        packet[28..].copy_from_slice(b"hello");
        let ip = !fold(sum(&packet[..20], 0));
        packet[10..12].copy_from_slice(&ip.to_be_bytes());
        let udp = !fold(sum(&packet[20..], pseudo(&source, &destination, UDP, 13)));
        packet[26..28].copy_from_slice(&udp.to_be_bytes());
        packet
    }

    #[test]
    fn what_a_peer_picks_is_hashed_with_a_secret() {
        use std::hash::BuildHasher;
        let source = IpAddr::from([10, 8, 0, 2]);
        let end = SocketAddr::new(source, 5000);
        let hashes = || {
            let table = Table::default();
            [
                table.flows.hasher().hash_one((UDP, end, end)),
                table.held.hasher().hash_one((UDP, Some(source))),
                table.fragments.hasher().hash_one((1, UDP, source, source)),
            ]
        };
        let (one, other) = (hashes(), hashes());
        assert!(one.iter().zip(&other).all(|(one, other)| one != other));
    }

    /// One source walking its ports takes its share of the table, not all of it, and is refused
    /// past it without a walk over the table.
    #[test]
    fn a_source_holds_no_more_than_its_share_of_ports() {
        let nat = Nat::new(vec!["10.0.0.1".parse().unwrap()], Duration::from_secs(60));
        nat.listen(false, 7000, 7001);
        let now = Instant::now();
        let mut taken = 0;
        for index in 0..PORTS_PER_SOURCE + 10 {
            let (port, host) = ((index % 60000) as u16 + 1, (index / 60000) as u8 + 1);
            let mut packet = udp4([10, 0, 0, 2], port, [1, 1, 1, host], 53);
            taken += u32::from(nat.inbound(&mut packet, now));
        }
        assert_eq!(taken, PORTS_PER_SOURCE);
        let mut other = udp4([10, 0, 0, 3], 5555, [1, 1, 1, 1], 53);
        assert!(nat.inbound(&mut other, now), "another peer found no port");
        nat.expire(now + Duration::from_secs(61));
        let mut again = udp4([10, 0, 0, 2], 5555, [1, 1, 1, 1], 53);
        assert!(
            nat.inbound(&mut again, now + Duration::from_secs(61)),
            "expired ports came back"
        );
    }

    /// A peer's decrypted packet, truncated or garbled, is dropped or rewritten within itself.
    #[test]
    fn hostile_packets_stay_within_themselves() {
        let nat = Nat::new(
            vec!["10.0.0.1".parse().unwrap(), "fd00::1".parse().unwrap()],
            Duration::from_secs(60),
        );
        nat.listen(false, 7000, 7001);
        nat.listen(true, 7000, 7001);
        let mut v6 = vec![0u8; 48];
        v6[0] = 0x60;
        v6[4..6].copy_from_slice(&8u16.to_be_bytes());
        v6[6] = UDP;
        v6[8..24].copy_from_slice(&"fd00::2".parse::<std::net::Ipv6Addr>().unwrap().octets());
        v6[24..40].copy_from_slice(
            &"2001:db8::1"
                .parse::<std::net::Ipv6Addr>()
                .unwrap()
                .octets(),
        );
        let packets = [
            udp4([10, 0, 0, 2], 5555, [1, 1, 1, 1], 53),
            tcp4(peer(5555), "1.1.1.1:443".parse().unwrap(), SYN),
            v6,
        ];
        for packet in packets {
            ours_testkit::hostile_inputs(&packet, |bytes| {
                let mut bytes = bytes.to_vec();
                nat.inbound(&mut bytes, Instant::now());
                nat.outbound(&mut bytes, Instant::now());
            });
        }
    }

    /// An IPv4 header must be 20 bytes at least: one that says less puts its "ports" inside the
    /// IP header, and rewriting them would garble it.
    #[test]
    fn an_ipv4_header_too_short_is_dropped() {
        let nat = Nat::new(vec!["10.0.0.1".parse().unwrap()], Duration::from_secs(60));
        nat.listen(false, 7000, 7001);
        let mut packet = udp4([10, 0, 0, 2], 5555, [1, 1, 1, 1], 53);
        packet[0] = 0x41;
        let before = packet.clone();
        assert!(
            !nat.inbound(&mut packet, Instant::now()),
            "a header of 4 bytes was taken"
        );
        assert_eq!(packet, before);
    }

    fn valid(packet: &[u8]) -> bool {
        fold(sum(&packet[..20], 0)) == 0xffff
            && fold(sum(
                &packet[20..],
                pseudo(&packet[12..16], &packet[16..20], UDP, packet.len() - 20),
            )) == 0xffff
    }

    #[test]
    fn a_flow_is_rewritten_to_the_listener_and_back() {
        let nat = Nat::new(vec!["10.0.0.1".parse().unwrap()], Duration::from_secs(60));
        nat.listen(false, 7000, 7001);
        let now = Instant::now();
        let mut packet = udp4([10, 0, 0, 2], 5555, [1, 1, 1, 1], 53);
        assert!(nat.inbound(&mut packet, now));
        assert!(valid(&packet));
        assert_eq!(&packet[16..20], &[10, 0, 0, 1]);
        assert_eq!(port(&packet, 22), 7001);
        let nat_port = port(&packet, 20);
        let flow = nat
            .flow(UDP, SocketAddr::new("10.0.0.2".parse().unwrap(), nat_port))
            .unwrap();
        assert_eq!(flow.destination, "1.1.1.1:53".parse().unwrap());
        assert_eq!(flow.source, "10.0.0.2:5555".parse().unwrap());

        let mut reply = udp4([10, 0, 0, 1], 7001, [10, 0, 0, 2], nat_port);
        nat.outbound(&mut reply, now);
        assert!(valid(&reply));
        assert_eq!(&reply[12..16], &[1, 1, 1, 1]);
        assert_eq!(port(&reply, 20), 53);
        assert_eq!(port(&reply, 22), 5555);

        // To the endpoint's own address a packet goes as it is.
        let mut own = udp4([10, 0, 0, 2], 5555, [10, 0, 0, 1], 80);
        let before = own.clone();
        assert!(nat.inbound(&mut own, now));
        assert_eq!(own, before);
        nat.expire(now + Duration::from_secs(61));
        assert!(
            nat.flow(UDP, SocketAddr::new("10.0.0.2".parse().unwrap(), nat_port))
                .is_none()
        );
    }

    /// Over every value the checksum can come to: a rewritten one is right and never the zero
    /// that says there is none.
    #[test]
    fn a_rewritten_udp_checksum_is_never_zero() {
        let nat = Nat::new(vec!["fd00::1".parse().unwrap()], Duration::from_secs(60));
        nat.listen(true, 7000, 7001);
        let now = Instant::now();
        let ip = |text: &str| text.parse::<std::net::Ipv6Addr>().unwrap().octets();
        let (from, to) = (ip("fd00::2"), ip("2001:db8::1"));
        let mut packet = vec![0u8; 50];
        packet[0] = 0x60;
        packet[4..6].copy_from_slice(&10u16.to_be_bytes());
        packet[6] = UDP;
        packet[8..24].copy_from_slice(&from);
        packet[24..40].copy_from_slice(&to);
        packet[40..42].copy_from_slice(&5555u16.to_be_bytes());
        packet[42..44].copy_from_slice(&53u16.to_be_bytes());
        packet[44..46].copy_from_slice(&10u16.to_be_bytes());
        for word in 0..=u16::MAX {
            let mut packet = packet.clone();
            packet[48..].copy_from_slice(&word.to_be_bytes());
            let checksum = !fold(sum(&packet[40..], pseudo(&from, &to, UDP, 10)));
            let checksum = if checksum == 0 { 0xffff } else { checksum };
            packet[46..48].copy_from_slice(&checksum.to_be_bytes());
            assert!(nat.inbound(&mut packet, now));
            assert_ne!(port(&packet, 46), 0, "payload {word:#06x}");
            let pseudo = pseudo(&packet[8..24], &packet[24..40], UDP, 10);
            assert_eq!(fold(sum(&packet[40..], pseudo)), 0xffff);
        }
    }

    fn tcp4(source: SocketAddr, destination: SocketAddr, flags: u8) -> Vec<u8> {
        let (IpAddr::V4(from), IpAddr::V4(to)) = (source.ip(), destination.ip()) else {
            panic!("IPv4")
        };
        let mut packet = vec![0u8; 40];
        packet[0] = 0x45;
        packet[2..4].copy_from_slice(&40u16.to_be_bytes());
        packet[8] = 64;
        packet[9] = TCP;
        packet[12..16].copy_from_slice(&from.octets());
        packet[16..20].copy_from_slice(&to.octets());
        packet[20..22].copy_from_slice(&source.port().to_be_bytes());
        packet[22..24].copy_from_slice(&destination.port().to_be_bytes());
        packet[32] = 0x50;
        packet[33] = flags;
        packet
    }

    /// A NAT listening on 10.0.0.1:7000 and the port a peer's SYN to 1.1.1.1:443 from `source`
    /// was given.
    fn connected(nat: &Nat, source: SocketAddr, now: Instant) -> u16 {
        let mut syn = tcp4(source, "1.1.1.1:443".parse().unwrap(), SYN);
        assert!(nat.inbound(&mut syn, now));
        port(&syn, 20)
    }

    fn from_listener(nat: &Nat, port: u16, flags: u8) {
        nat.outbound(
            &mut tcp4(
                "10.0.0.1:7000".parse().unwrap(),
                SocketAddr::new("10.0.0.2".parse().unwrap(), port),
                flags,
            ),
            Instant::now(),
        );
    }

    fn peer(port: u16) -> SocketAddr {
        SocketAddr::new("10.0.0.2".parse().unwrap(), port)
    }

    /// An IPv4 UDP datagram carrying `payload`, identified by `id`.
    fn udp4_with(source: SocketAddr, destination: SocketAddr, payload: &[u8], id: u16) -> Vec<u8> {
        let (IpAddr::V4(from), IpAddr::V4(to)) = (source.ip(), destination.ip()) else {
            panic!("IPv4")
        };
        let udp_len = 8 + payload.len();
        let mut packet = vec![0u8; 20 + udp_len];
        packet[0] = 0x45;
        packet[4..6].copy_from_slice(&id.to_be_bytes());
        packet[8] = 64;
        packet[9] = UDP;
        packet[12..16].copy_from_slice(&from.octets());
        packet[16..20].copy_from_slice(&to.octets());
        packet[20..22].copy_from_slice(&source.port().to_be_bytes());
        packet[22..24].copy_from_slice(&destination.port().to_be_bytes());
        packet[24..26].copy_from_slice(&(udp_len as u16).to_be_bytes());
        packet[28..].copy_from_slice(payload);
        let udp = !fold(sum(
            &packet[20..],
            pseudo(&from.octets(), &to.octets(), UDP, udp_len),
        ));
        packet[26..28].copy_from_slice(&udp.to_be_bytes());
        header4(&mut packet, 0);
        packet
    }

    /// Sets the fragment field and the length of an IPv4 header and seals its checksum.
    fn header4(packet: &mut [u8], fragment: u16) {
        let len = packet.len() as u16;
        packet[2..4].copy_from_slice(&len.to_be_bytes());
        packet[6..8].copy_from_slice(&fragment.to_be_bytes());
        packet[10..12].fill(0);
        let ip = !fold(sum(&packet[..20], 0));
        packet[10..12].copy_from_slice(&ip.to_be_bytes());
    }

    /// The two pieces of an IPv4 datagram cut after `at` bytes of its payload, as the kernel
    /// cuts one larger than the MTU.
    fn split4(packet: &[u8], at: usize) -> (Vec<u8>, Vec<u8>) {
        let mut first = packet[..20 + at].to_vec();
        header4(&mut first, 0x2000);
        let mut rest = packet[..20].to_vec();
        rest.extend_from_slice(&packet[20 + at..]);
        header4(&mut rest, (at / 8) as u16);
        (first, rest)
    }

    /// The datagram two pieces make again.
    fn join4(first: &[u8], rest: &[u8]) -> Vec<u8> {
        assert_eq!(
            fold(sum(&first[..20], 0)),
            0xffff,
            "first piece's IP checksum"
        );
        assert_eq!(
            fold(sum(&rest[..20], 0)),
            0xffff,
            "later piece's IP checksum"
        );
        assert_eq!(
            first[12..20],
            rest[12..20],
            "pieces of one datagram to different ends"
        );
        let mut joined = first.to_vec();
        joined.extend_from_slice(&rest[20..]);
        header4(&mut joined, 0);
        joined
    }

    /// A datagram larger than the tunnel's MTU comes in pieces, of which only the first carries
    /// the ports: the others take the addresses its rewrite gave it, both ways.
    #[test]
    fn fragments_follow_the_first_piece_both_ways() {
        let nat = Nat::new(vec!["10.0.0.1".parse().unwrap()], Duration::from_secs(60));
        nat.listen(false, 7000, 7001);
        let now = Instant::now();
        let payload: Vec<u8> = (0..1400u32).map(|i| i as u8).collect();
        let datagram = udp4_with(peer(5555), "1.1.1.1:53".parse().unwrap(), &payload, 0x1234);
        let (mut first, mut rest) = split4(&datagram, 1200);
        assert!(
            !nat.inbound(&mut rest.clone(), now),
            "a later piece went through before its first"
        );
        assert!(nat.inbound(&mut first, now));
        assert!(nat.inbound(&mut rest, now));
        let joined = join4(&first, &rest);
        assert!(valid(&joined));
        assert_eq!(&joined[16..20], &[10, 0, 0, 1]);
        assert_eq!(&joined[28..], &payload[..]);
        let nat_port = port(&joined, 20);

        let reply = udp4_with(
            "10.0.0.1:7001".parse().unwrap(),
            peer(nat_port),
            &payload,
            0x4321,
        );
        let (mut first, mut rest) = split4(&reply, 1200);
        nat.outbound(&mut first, now);
        nat.outbound(&mut rest, now);
        let joined = join4(&first, &rest);
        assert!(valid(&joined));
        assert_eq!(&joined[12..16], &[1, 1, 1, 1]);
        assert_eq!((port(&joined, 20), port(&joined, 22)), (53, 5555));

        nat.expire(now + FRAGMENT_TIME);
        assert!(
            !nat.inbound(&mut split4(&datagram, 1200).1, now),
            "a later piece outlived its first's rewrite"
        );
    }

    /// IPv6 puts a Fragment header before the ports of a first piece and none after it.
    #[test]
    fn ipv6_fragments_follow_the_first_piece() {
        let nat = Nat::new(vec!["fd00::1".parse().unwrap()], Duration::from_secs(60));
        nat.listen(true, 7000, 7001);
        let now = Instant::now();
        let piece = |offset: u16, more: bool, body: &[u8]| {
            let mut packet = vec![0u8; 48];
            packet[0] = 0x60;
            packet[4..6].copy_from_slice(&((8 + body.len()) as u16).to_be_bytes());
            packet[6] = FRAGMENT;
            packet[7] = 64;
            packet[8..24]
                .copy_from_slice(&"fd00::2".parse::<std::net::Ipv6Addr>().unwrap().octets());
            packet[24..40].copy_from_slice(
                &"2001:db8::1"
                    .parse::<std::net::Ipv6Addr>()
                    .unwrap()
                    .octets(),
            );
            packet[40] = UDP;
            packet[42..44].copy_from_slice(&((offset << 3) | u16::from(more)).to_be_bytes());
            packet[44..48].copy_from_slice(&7u32.to_be_bytes());
            packet.extend_from_slice(body);
            packet
        };
        let mut udp = vec![0u8; 16];
        udp[..2].copy_from_slice(&5555u16.to_be_bytes());
        udp[2..4].copy_from_slice(&53u16.to_be_bytes());
        udp[4..6].copy_from_slice(&24u16.to_be_bytes());
        let mut first = piece(0, true, &udp);
        let mut rest = piece(2, false, &[9; 8]);
        assert!(nat.inbound(&mut first, now));
        assert!(nat.inbound(&mut rest, now));
        let listener = "fd00::1".parse::<std::net::Ipv6Addr>().unwrap().octets();
        assert_eq!(first[24..40], listener);
        assert_eq!(rest[24..40], listener);
        assert_eq!(port(&first, 50), 7001);
    }

    #[test]
    fn closed_tcp_flows_give_their_ports_back_soon_and_open_ones_keep_them() {
        let nat = Nat::new(vec!["10.0.0.1".parse().unwrap()], Duration::from_secs(300));
        nat.listen(false, 7000, 7001);
        let now = Instant::now();
        let target: SocketAddr = "1.1.1.1:443".parse().unwrap();
        let (reset, finished, open) = (
            "10.0.0.2:5000".parse().unwrap(),
            "10.0.0.2:5001".parse().unwrap(),
            "10.0.0.2:5002".parse().unwrap(),
        );
        let reset_port = connected(&nat, reset, now);
        from_listener(&nat, reset_port, SYN | ACK);
        assert!(nat.inbound(&mut tcp4(reset, target, RST), now));
        let finished_port = connected(&nat, finished, now);
        from_listener(&nat, finished_port, FIN | ACK);
        assert!(nat.inbound(&mut tcp4(finished, target, FIN | ACK), now));
        let open_port = connected(&nat, open, now);
        nat.expire(now + Duration::from_secs(11));
        assert!(
            nat.flow(TCP, peer(reset_port)).is_none(),
            "a reset flow still holds its port"
        );
        assert!(
            nat.flow(TCP, peer(finished_port)).is_none(),
            "a finished flow still holds its port"
        );
        assert!(
            nat.flow(TCP, peer(open_port)).is_some(),
            "an open flow lost its port"
        );
        nat.expire(now + Duration::from_secs(301));
        assert!(
            nat.flow(TCP, peer(open_port)).is_none(),
            "an idle flow outlived the UDP timeout"
        );
    }
}
