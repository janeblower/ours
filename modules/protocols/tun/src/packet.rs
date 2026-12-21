//! IPv4 and IPv6 packets as the device hands them over: the parts the stack reads, address and
//! port rewrites with their checksums (RFC 1624), and the packets it writes itself.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

pub const TCP: u8 = 6;
pub const UDP: u8 = 17;
pub const ICMP: u8 = 1;
pub const ICMPV6: u8 = 58;

/// The one's complement sum of `data` in 16-bit words, on top of `initial`.
pub fn sum(data: &[u8], initial: u64) -> u64 {
    let mut total = initial;
    let (pairs, rest) = data.as_chunks::<2>();
    for pair in pairs {
        total += u64::from(u16::from_be_bytes(*pair));
    }
    if let [last] = rest {
        total += u64::from(u16::from_be_bytes([*last, 0]));
    }
    total
}

pub fn fold(mut total: u64) -> u16 {
    while total > 0xffff {
        total = (total & 0xffff) + (total >> 16);
    }
    total as u16
}

/// The sum of the pseudo-header of a TCP or UDP checksum.
fn pseudo(source: &[u8], destination: &[u8], protocol: u8, len: usize) -> u64 {
    let mut total = sum(source, 0);
    total = sum(destination, total);
    total + u64::from(protocol) + len as u64
}

/// What the stack reads of a packet.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Parsed {
    pub v6: bool,
    /// Where the transport header starts.
    pub transport: usize,
    pub protocol: u8,
    /// The packet's own length, which the buffer may exceed.
    pub len: usize,
    /// An IPv4 fragment: only whole packets carry ports.
    pub fragment: bool,
}

pub fn parse(packet: &[u8]) -> Option<Parsed> {
    match packet.first()? >> 4 {
        4 => {
            if packet.len() < 20 {
                return None;
            }
            let header = usize::from(packet[0] & 0x0f) * 4;
            let len = usize::from(u16::from_be_bytes([packet[2], packet[3]]));
            if header < 20 || len < header || len > packet.len() {
                return None;
            }
            let flags = u16::from_be_bytes([packet[6], packet[7]]);
            Some(Parsed {
                v6: false,
                transport: header,
                protocol: packet[9],
                len,
                fragment: flags & 0x3fff != 0,
            })
        }
        6 => {
            if packet.len() < 40 {
                return None;
            }
            let len = 40 + usize::from(u16::from_be_bytes([packet[4], packet[5]]));
            (len <= packet.len()).then_some(Parsed {
                v6: true,
                transport: 40,
                protocol: packet[6],
                len,
                fragment: false,
            })
        }
        _ => None,
    }
}

pub fn source(packet: &[u8], v6: bool) -> IpAddr {
    if v6 {
        IpAddr::V6(Ipv6Addr::from(
            <[u8; 16]>::try_from(&packet[8..24]).expect("16 bytes"),
        ))
    } else {
        IpAddr::V4(Ipv4Addr::from(
            <[u8; 4]>::try_from(&packet[12..16]).expect("4 bytes"),
        ))
    }
}

pub fn destination(packet: &[u8], v6: bool) -> IpAddr {
    if v6 {
        IpAddr::V6(Ipv6Addr::from(
            <[u8; 16]>::try_from(&packet[24..40]).expect("16 bytes"),
        ))
    } else {
        IpAddr::V4(Ipv4Addr::from(
            <[u8; 4]>::try_from(&packet[16..20]).expect("4 bytes"),
        ))
    }
}

pub fn port(packet: &[u8], at: usize) -> u16 {
    u16::from_be_bytes([packet[at], packet[at + 1]])
}

/// The flags of the TCP header at `at`.
pub fn tcp_flags(packet: &[u8], at: usize) -> u8 {
    packet[at + 13]
}

/// The checksum at `field` after the bytes `old` became `new`.
fn adjust(packet: &mut [u8], field: usize, old: &[u8], new: &[u8]) {
    let checksum = port(packet, field);
    let total = u64::from(!checksum) + u64::from(!fold(sum(old, 0))) + sum(new, 0);
    packet[field..field + 2].copy_from_slice(&(!fold(total)).to_be_bytes());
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

/// Rewrites the source (`source`) or the destination address of a TCP or UDP packet of the
/// address's family, and with `new_port` its port, keeping the checksums right.
pub fn rewrite(
    packet: &mut [u8],
    parsed: &Parsed,
    source: bool,
    address: IpAddr,
    new_port: Option<u16>,
) {
    let (address_at, address_len) = match (parsed.v6, source) {
        (true, true) => (8, 16),
        (true, false) => (24, 16),
        (false, true) => (12, 4),
        (false, false) => (16, 4),
    };
    let checksum_at = parsed.transport + if parsed.protocol == TCP { 16 } else { 6 };
    let (new_bytes, new_len) = octets(address);
    let new_address = &new_bytes[..new_len.min(address_len)];
    let mut old_bytes = [0u8; 16];
    old_bytes[..address_len].copy_from_slice(&packet[address_at..address_at + address_len]);
    let old_address = &old_bytes[..address_len];
    // A UDP checksum of zero over IPv4 means none was computed.
    let transport_sum = !(parsed.protocol == UDP && !parsed.v6 && port(packet, checksum_at) == 0);
    if transport_sum {
        adjust(packet, checksum_at, old_address, new_address);
    }
    if !parsed.v6 {
        adjust(packet, 10, old_address, new_address);
    }
    packet[address_at..address_at + address_len].copy_from_slice(new_address);
    if let Some(new_port) = new_port {
        let port_at = parsed.transport + if source { 0 } else { 2 };
        let old_port = [packet[port_at], packet[port_at + 1]];
        if transport_sum {
            adjust(packet, checksum_at, &old_port, &new_port.to_be_bytes());
        }
        packet[port_at..port_at + 2].copy_from_slice(&new_port.to_be_bytes());
    }
}

/// Turns an ICMP or ICMPv6 echo request into its reply in place, as sing-tun's system stack
/// answers them. False leaves anything else alone.
pub fn echo_reply(packet: &mut [u8], parsed: &Parsed) -> bool {
    let at = parsed.transport;
    if parsed.fragment || parsed.len < at + 8 {
        return false;
    }
    let (request, reply) = if parsed.v6 { (128, 129) } else { (8, 0) };
    if packet[at] != request || packet[at + 1] != 0 {
        return false;
    }
    packet[at] = reply;
    let (address_at, address_len) = if parsed.v6 { (8, 16) } else { (12, 4) };
    let mut source = [0u8; 16];
    source[..address_len].copy_from_slice(&packet[address_at..address_at + address_len]);
    packet.copy_within(
        address_at + address_len..address_at + 2 * address_len,
        address_at,
    );
    packet[address_at + address_len..address_at + 2 * address_len]
        .copy_from_slice(&source[..address_len]);
    packet[at + 2..at + 4].copy_from_slice(&[0, 0]);
    let message = &packet[at..parsed.len];
    let total = if parsed.v6 {
        sum(
            message,
            pseudo(&packet[8..24], &packet[24..40], ICMPV6, message.len()),
        )
    } else {
        sum(message, 0)
    };
    let checksum = !fold(total);
    packet[at + 2..at + 4].copy_from_slice(&checksum.to_be_bytes());
    true
}

/// The IP and UDP headers of a datagram from `source` to `destination` carrying `payload`; none
/// for a payload no IP datagram holds. An IPv4 one may be fragmented on the way: a reply the
/// host forwards to a LAN of a smaller MTU is cut there rather than dropped.
pub fn udp_headers(source: SocketAddr, destination: SocketAddr, payload: &[u8]) -> Option<Vec<u8>> {
    static ID: std::sync::atomic::AtomicU16 = std::sync::atomic::AtomicU16::new(0);
    let udp_len = 8 + payload.len();
    let header_len = if source.is_ipv4() && destination.is_ipv4() {
        20
    } else {
        0
    };
    if header_len + udp_len > usize::from(u16::MAX) {
        return None;
    }
    let mut udp = Vec::with_capacity(8);
    udp.extend_from_slice(&source.port().to_be_bytes());
    udp.extend_from_slice(&destination.port().to_be_bytes());
    udp.extend_from_slice(&(udp_len as u16).to_be_bytes());
    udp.extend_from_slice(&[0, 0]);
    let (mut header, total) = match (source.ip(), destination.ip()) {
        (IpAddr::V4(from), IpAddr::V4(to)) => {
            let mut header = vec![0x45, 0, 0, 0, 0, 0, 0, 0, 64, UDP, 0, 0];
            header[2..4].copy_from_slice(&((20 + udp_len) as u16).to_be_bytes());
            let id = ID.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            header[4..6].copy_from_slice(&id.to_be_bytes());
            header.extend_from_slice(&from.octets());
            header.extend_from_slice(&to.octets());
            let checksum = !fold(sum(&header, 0));
            header[10..12].copy_from_slice(&checksum.to_be_bytes());
            let total = pseudo(&from.octets(), &to.octets(), UDP, udp_len);
            (header, total)
        }
        (from, to) => {
            let (from, to) = (v6(from), v6(to));
            let mut header = vec![0x60, 0, 0, 0];
            header.extend_from_slice(&(udp_len as u16).to_be_bytes());
            header.extend_from_slice(&[UDP, 64]);
            header.extend_from_slice(&from.octets());
            header.extend_from_slice(&to.octets());
            let total = pseudo(&from.octets(), &to.octets(), UDP, udp_len);
            (header, total)
        }
    };
    let mut checksum = !fold(sum(payload, sum(&udp, total)));
    if checksum == 0 {
        checksum = 0xffff;
    }
    udp[6..8].copy_from_slice(&checksum.to_be_bytes());
    header.extend_from_slice(&udp);
    Some(header)
}

fn v6(address: IpAddr) -> Ipv6Addr {
    match address {
        IpAddr::V4(v4) => v4.to_ipv6_mapped(),
        IpAddr::V6(v6) => v6,
    }
}

/// Go's `netip.Addr.IsGlobalUnicast`: what the stack takes to be a destination.
pub fn is_global_unicast(address: IpAddr) -> bool {
    match address {
        IpAddr::V4(v4) => {
            !(v4.is_unspecified()
                || v4.is_loopback()
                || v4.is_multicast()
                || v4.is_link_local()
                || v4.is_broadcast())
        }
        IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                return is_global_unicast(IpAddr::V4(v4));
            }
            !(v6.is_unspecified()
                || v6.is_loopback()
                || v6.is_multicast()
                || v6.is_unicast_link_local())
        }
    }
}

#[cfg(test)]
pub mod tests {
    use super::*;

    pub fn tcp4(source: SocketAddr, destination: SocketAddr) -> Vec<u8> {
        let (IpAddr::V4(from), IpAddr::V4(to)) = (source.ip(), destination.ip()) else {
            panic!("IPv4")
        };
        let mut packet = vec![0u8; 40 + 3];
        packet[0] = 0x45;
        let len = packet.len() as u16;
        packet[2..4].copy_from_slice(&len.to_be_bytes());
        packet[8] = 64;
        packet[9] = TCP;
        packet[12..16].copy_from_slice(&from.octets());
        packet[16..20].copy_from_slice(&to.octets());
        packet[20..22].copy_from_slice(&source.port().to_be_bytes());
        packet[22..24].copy_from_slice(&destination.port().to_be_bytes());
        packet[32] = 0x50;
        packet[33] = 0x02;
        packet[40..].copy_from_slice(b"abc");
        let ip = !fold(sum(&packet[..20], 0));
        packet[10..12].copy_from_slice(&ip.to_be_bytes());
        let tcp = !fold(sum(
            &packet[20..],
            pseudo(&from.octets(), &to.octets(), TCP, 23),
        ));
        packet[36..38].copy_from_slice(&tcp.to_be_bytes());
        packet
    }

    pub fn valid(packet: &[u8]) -> bool {
        let parsed = parse(packet).unwrap();
        let (address, len) = if parsed.v6 { (8, 16) } else { (12, 4) };
        let transport = &packet[parsed.transport..parsed.len];
        let pseudo_sum = pseudo(
            &packet[address..address + len],
            &packet[address + len..address + 2 * len],
            parsed.protocol,
            transport.len(),
        );
        let header = parsed.v6 || fold(sum(&packet[..parsed.transport], 0)) == 0xffff;
        let transport_ok = match parsed.protocol {
            ICMP => fold(sum(transport, 0)) == 0xffff,
            _ => fold(sum(transport, pseudo_sum)) == 0xffff,
        };
        header && transport_ok
    }

    #[test]
    fn a_rewrite_keeps_the_checksums() {
        let mut packet = tcp4(
            "10.0.0.2:5555".parse().unwrap(),
            "1.1.1.1:443".parse().unwrap(),
        );
        let parsed = parse(&packet).unwrap();
        rewrite(
            &mut packet,
            &parsed,
            true,
            "172.19.0.2".parse().unwrap(),
            Some(1024),
        );
        rewrite(
            &mut packet,
            &parsed,
            false,
            "172.19.0.1".parse().unwrap(),
            Some(7000),
        );
        assert!(valid(&packet));
        assert_eq!(
            (source(&packet, false), port(&packet, 20)),
            ("172.19.0.2".parse().unwrap(), 1024)
        );
        assert_eq!(
            (destination(&packet, false), port(&packet, 22)),
            ("172.19.0.1".parse().unwrap(), 7000)
        );
    }

    #[test]
    fn a_udp_reply_may_be_fragmented_and_never_overflows() {
        let (from, to): (SocketAddr, SocketAddr) = (
            "1.1.1.1:53".parse().unwrap(),
            "10.0.0.2:5555".parse().unwrap(),
        );
        let first = udp_headers(from, to, b"x").unwrap();
        let second = udp_headers(from, to, b"x").unwrap();
        assert_eq!(first[6] & 0x40, 0, "DF");
        assert_ne!(first[4..6], second[4..6], "the same identification twice");
        assert!(udp_headers(from, to, &vec![0; 65507]).is_some());
        assert!(udp_headers(from, to, &vec![0; 65508]).is_none());
        let (from, to): (SocketAddr, SocketAddr) = (
            "[2001:db8::1]:53".parse().unwrap(),
            "[fd00::2]:5555".parse().unwrap(),
        );
        assert!(udp_headers(from, to, &vec![0; 65527]).is_some());
        assert!(udp_headers(from, to, &vec![0; 65528]).is_none());
    }

    #[test]
    fn a_udp_datagram_is_written_whole() {
        for (from, to) in [
            ("1.1.1.1:53", "10.0.0.2:5555"),
            ("[2001:db8::1]:53", "[fd00::2]:5555"),
        ] {
            let (from, to): (SocketAddr, SocketAddr) = (from.parse().unwrap(), to.parse().unwrap());
            let mut packet = udp_headers(from, to, b"hello").unwrap();
            packet.extend_from_slice(b"hello");
            let parsed = parse(&packet).unwrap();
            assert_eq!(
                (parsed.protocol, parsed.len),
                (UDP, packet.len()),
                "{from} -> {to}"
            );
            assert!(valid(&packet), "{from} -> {to}");
            assert_eq!(
                SocketAddr::new(source(&packet, parsed.v6), port(&packet, parsed.transport)),
                from
            );
            assert_eq!(
                SocketAddr::new(
                    destination(&packet, parsed.v6),
                    port(&packet, parsed.transport + 2)
                ),
                to
            );
        }
    }

    #[test]
    fn an_echo_request_is_answered() {
        let mut packet = vec![
            0x45, 0, 0, 28, 0, 0, 0, 0, 64, ICMP, 0, 0, 10, 0, 0, 2, 8, 8, 8, 8, 8, 0, 0, 0, 0, 1,
            0, 1,
        ];
        let ip = !fold(sum(&packet[..20], 0));
        packet[10..12].copy_from_slice(&ip.to_be_bytes());
        let parsed = parse(&packet).unwrap();
        assert!(echo_reply(&mut packet, &parsed));
        assert_eq!(packet[20], 0);
        assert_eq!(
            (source(&packet, false), destination(&packet, false)),
            ("8.8.8.8".parse().unwrap(), "10.0.0.2".parse().unwrap())
        );
        assert!(valid(&packet));
        assert!(!echo_reply(&mut packet, &parsed), "a reply is not answered");
    }

    #[test]
    fn only_global_unicast_destinations_are_taken() {
        for (address, taken) in [
            ("1.1.1.1", true),
            ("192.168.1.1", true),
            ("127.0.0.1", false),
            ("224.0.0.1", false),
            ("255.255.255.255", false),
            ("169.254.1.1", false),
            ("fe80::1", false),
            ("ff02::1", false),
            ("2001:db8::1", true),
        ] {
            assert_eq!(
                is_global_unicast(address.parse().unwrap()),
                taken,
                "{address}"
            );
        }
    }
}
