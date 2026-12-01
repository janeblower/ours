//! Configuring a kernel WireGuard interface over generic netlink, as `wg set` and `wg show` do:
//! the `wireguard` family of the kernel's own module, and the `amneziawg` family of
//! amnezia-vpn/amneziawg-linux-kernel-module, which keeps WireGuard's numbers and adds the
//! AmneziaWG parameters after them.
//!
//! The numbers are the uapi's: `include/uapi/linux/wireguard.h` of Linux, and `src/uapi/
//! wireguard.h` of amneziawg-linux-kernel-module at 63ed35de3d3f (3.1.20261113-02), whose
//! `src/netlink.c` gives the attribute types.

use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6};

use crate::genl::{self, Family, NLA_TYPE_MASK};
use crate::netlink::OwnedMessage;
use crate::request::{Attributes, Message, NLM_F_ACK};

const WG_CMD_GET_DEVICE: u8 = 0;
const WG_CMD_SET_DEVICE: u8 = 1;

const WGDEVICE_F_REPLACE_PEERS: u32 = 1;
const WGDEVICE_A_IFINDEX: u16 = 1;
const WGDEVICE_A_PRIVATE_KEY: u16 = 3;
const WGDEVICE_A_PUBLIC_KEY: u16 = 4;
const WGDEVICE_A_FLAGS: u16 = 5;
const WGDEVICE_A_LISTEN_PORT: u16 = 6;
const WGDEVICE_A_FWMARK: u16 = 7;
const WGDEVICE_A_PEERS: u16 = 8;
// amneziawg only.
const WGDEVICE_A_JC: u16 = 9;
const WGDEVICE_A_JMIN: u16 = 10;
const WGDEVICE_A_JMAX: u16 = 11;
const WGDEVICE_A_S1: u16 = 12;
const WGDEVICE_A_S2: u16 = 13;
const WGDEVICE_A_H1: u16 = 14;
const WGDEVICE_A_H2: u16 = 15;
const WGDEVICE_A_H3: u16 = 16;
const WGDEVICE_A_H4: u16 = 17;
const WGDEVICE_A_S3: u16 = 19;
const WGDEVICE_A_S4: u16 = 20;
const WGDEVICE_A_I1: u16 = 21;
const WGDEVICE_A_HEADER_PROTECTION_KEY: u16 = 26;
const WGDEVICE_A_CONTENT_PADDING_ADDITION: u16 = 27;
const WGDEVICE_A_REKEY_AFTER_TIME: u16 = 28;
const WGDEVICE_A_REKEY_TIMEOUT: u16 = 29;
const WGDEVICE_A_REJECT_AFTER_TIME: u16 = 30;
const WGDEVICE_A_KEEPALIVE_TIMEOUT: u16 = 31;
const WGDEVICE_A_MAX_HANDSHAKE_ATTEMPTS: u16 = 32;
const WGDEVICE_A_RANDOM_TRAILERS: u16 = 33;
const WGDEVICE_A_DISABLE_COOKIES: u16 = 34;

pub const WGPEER_F_REMOVE_ME: u32 = 1;
pub const WGPEER_F_REPLACE_ALLOWEDIPS: u32 = 2;
const WGPEER_A_PUBLIC_KEY: u16 = 1;
const WGPEER_A_PRESHARED_KEY: u16 = 2;
const WGPEER_A_FLAGS: u16 = 3;
const WGPEER_A_ENDPOINT: u16 = 4;
const WGPEER_A_PERSISTENT_KEEPALIVE_INTERVAL: u16 = 5;
const WGPEER_A_LAST_HANDSHAKE_TIME: u16 = 6;
const WGPEER_A_RX_BYTES: u16 = 7;
const WGPEER_A_TX_BYTES: u16 = 8;
const WGPEER_A_ALLOWEDIPS: u16 = 9;

const WGALLOWEDIP_A_FAMILY: u16 = 1;
const WGALLOWEDIP_A_IPADDR: u16 = 2;
const WGALLOWEDIP_A_CIDR_MASK: u16 = 3;

const AF_INET: u16 = 2;
const AF_INET6: u16 = 10;

/// Which module drives the interface: the name of its link kind and of its genl family.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Kind {
    WireGuard,
    AmneziaWg,
}

impl Kind {
    pub fn name(self) -> &'static str {
        match self {
            Kind::WireGuard => "wireguard",
            Kind::AmneziaWg => "amneziawg",
        }
    }

    pub fn of(name: &str) -> Option<Kind> {
        [Kind::WireGuard, Kind::AmneziaWg]
            .into_iter()
            .find(|kind| kind.name() == name)
    }

    /// The module's family, `None` if it is not loaded and cannot be.
    pub fn family(self) -> io::Result<Option<Family>> {
        genl::family(self.name())
    }
}

/// The AmneziaWG parameters, as amneziawg's `SET_DEVICE` takes them; what is `None` stays as
/// the interface has it.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Awg {
    pub jc: Option<u16>,
    pub jmin: Option<u16>,
    pub jmax: Option<u16>,
    pub s1: Option<u16>,
    pub s2: Option<u16>,
    pub s3: Option<u16>,
    pub s4: Option<u16>,
    /// H1-H4: message type ranges, first to last.
    pub h: [Option<(u32, u32)>; 4],
    /// I1-I5: the signature packets' specifications.
    pub i: [Option<String>; 5],
    pub header_protection_key: Option<[u8; 32]>,
    pub content_padding_addition: Option<(u16, u16)>,
    pub rekey_after_time: Option<(u16, u16)>,
    pub rekey_timeout: Option<(u16, u16)>,
    pub reject_after_time: Option<(u16, u16)>,
    pub keepalive_timeout: Option<(u16, u16)>,
    pub max_handshake_attempts: Option<(u16, u16)>,
    pub random_trailers: Option<u8>,
    pub disable_cookies: Option<u8>,
}

/// What a `SET_DEVICE` changes; what is `None` stays.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Device {
    pub private_key: Option<[u8; 32]>,
    pub listen_port: Option<u16>,
    pub fwmark: Option<u32>,
    /// Removes the peers the message does not name.
    pub replace_peers: bool,
    pub peers: Vec<Peer>,
    pub awg: Option<Awg>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Peer {
    pub public_key: [u8; 32],
    /// `WGPEER_F_*`.
    pub flags: u32,
    /// All zeros removes the key.
    pub preshared_key: Option<[u8; 32]>,
    pub endpoint: Option<SocketAddr>,
    /// Seconds, first to last: amneziawg draws each interval from the range, wireguard takes
    /// the first.
    pub persistent_keepalive: Option<(u16, u16)>,
    pub allowed_ips: Vec<(IpAddr, u8)>,
}

/// A peer as `GET_DEVICE` reports it.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PeerState {
    pub public_key: [u8; 32],
    pub endpoint: Option<SocketAddr>,
    pub persistent_keepalive: u16,
    /// Seconds and nanoseconds since the epoch; zero before the first handshake.
    pub last_handshake: (i64, i64),
    pub rx_bytes: u64,
    pub tx_bytes: u64,
    pub allowed_ips: Vec<(IpAddr, u8)>,
}

/// An interface as `GET_DEVICE` reports it.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DeviceState {
    pub public_key: Option<[u8; 32]>,
    pub listen_port: u16,
    pub fwmark: u32,
    pub peers: Vec<PeerState>,
}

/// `struct sockaddr_in` or `struct sockaddr_in6`.
fn sockaddr(address: SocketAddr) -> Vec<u8> {
    let mut bytes = Vec::with_capacity(28);
    match address {
        SocketAddr::V4(v4) => {
            bytes.extend_from_slice(&AF_INET.to_ne_bytes());
            bytes.extend_from_slice(&v4.port().to_be_bytes());
            bytes.extend_from_slice(&v4.ip().octets());
            bytes.extend_from_slice(&[0; 8]);
        }
        SocketAddr::V6(v6) => {
            bytes.extend_from_slice(&AF_INET6.to_ne_bytes());
            bytes.extend_from_slice(&v6.port().to_be_bytes());
            bytes.extend_from_slice(&v6.flowinfo().to_be_bytes());
            bytes.extend_from_slice(&v6.ip().octets());
            bytes.extend_from_slice(&v6.scope_id().to_ne_bytes());
        }
    }
    bytes
}

fn parse_sockaddr(bytes: &[u8]) -> Option<SocketAddr> {
    let family = u16::from_ne_bytes(bytes.get(..2)?.try_into().ok()?);
    let port = u16::from_be_bytes(bytes.get(2..4)?.try_into().ok()?);
    match family {
        AF_INET => {
            let octets: [u8; 4] = bytes.get(4..8)?.try_into().ok()?;
            Some(SocketAddrV4::new(Ipv4Addr::from(octets), port).into())
        }
        AF_INET6 => {
            let flowinfo = u32::from_be_bytes(bytes.get(4..8)?.try_into().ok()?);
            let octets: [u8; 16] = bytes.get(8..24)?.try_into().ok()?;
            let scope = u32::from_ne_bytes(bytes.get(24..28)?.try_into().ok()?);
            Some(SocketAddrV6::new(Ipv6Addr::from(octets), port, flowinfo, scope).into())
        }
        _ => None,
    }
}

fn u16_range((first, last): (u16, u16)) -> u32 {
    (u32::from(last) << 16) | u32::from(first)
}

fn write_awg(attributes: &mut Attributes, awg: &Awg) {
    let u16s = [
        (WGDEVICE_A_JC, awg.jc),
        (WGDEVICE_A_JMIN, awg.jmin),
        (WGDEVICE_A_JMAX, awg.jmax),
        (WGDEVICE_A_S1, awg.s1),
        (WGDEVICE_A_S2, awg.s2),
        (WGDEVICE_A_S3, awg.s3),
        (WGDEVICE_A_S4, awg.s4),
    ];
    for (kind, value) in u16s {
        if let Some(value) = value {
            attributes.bytes(kind, &value.to_ne_bytes());
        }
    }
    for (kind, range) in [WGDEVICE_A_H1, WGDEVICE_A_H2, WGDEVICE_A_H3, WGDEVICE_A_H4]
        .into_iter()
        .zip(awg.h)
    {
        if let Some((first, last)) = range {
            attributes.bytes(
                kind,
                &((u64::from(last) << 32) | u64::from(first)).to_ne_bytes(),
            );
        }
    }
    for (offset, spec) in (0u16..).zip(&awg.i) {
        if let Some(spec) = spec {
            attributes.string(WGDEVICE_A_I1 + offset, spec);
        }
    }
    if let Some(key) = &awg.header_protection_key {
        attributes.bytes(WGDEVICE_A_HEADER_PROTECTION_KEY, key);
    }
    let ranges = [
        (
            WGDEVICE_A_CONTENT_PADDING_ADDITION,
            awg.content_padding_addition,
        ),
        (WGDEVICE_A_REKEY_AFTER_TIME, awg.rekey_after_time),
        (WGDEVICE_A_REKEY_TIMEOUT, awg.rekey_timeout),
        (WGDEVICE_A_REJECT_AFTER_TIME, awg.reject_after_time),
        (WGDEVICE_A_KEEPALIVE_TIMEOUT, awg.keepalive_timeout),
        (
            WGDEVICE_A_MAX_HANDSHAKE_ATTEMPTS,
            awg.max_handshake_attempts,
        ),
    ];
    for (kind, range) in ranges {
        if let Some(range) = range {
            attributes.u32(kind, u16_range(range));
        }
    }
    for (kind, value) in [
        (WGDEVICE_A_RANDOM_TRAILERS, awg.random_trailers),
        (WGDEVICE_A_DISABLE_COOKIES, awg.disable_cookies),
    ] {
        if let Some(value) = value {
            attributes.bytes(kind, &[value]);
        }
    }
}

fn write_peer(attributes: &mut Attributes, kind: Kind, peer: &Peer) {
    attributes.bytes(WGPEER_A_PUBLIC_KEY, &peer.public_key);
    if peer.flags != 0 {
        attributes.u32(WGPEER_A_FLAGS, peer.flags);
    }
    if let Some(key) = &peer.preshared_key {
        attributes.bytes(WGPEER_A_PRESHARED_KEY, key);
    }
    if let Some(endpoint) = peer.endpoint {
        attributes.bytes(WGPEER_A_ENDPOINT, &sockaddr(endpoint));
    }
    // amneziawg takes the interval as a range, first to last.
    match (peer.persistent_keepalive, kind) {
        (Some((interval, _)), Kind::WireGuard) => {
            attributes.bytes(
                WGPEER_A_PERSISTENT_KEEPALIVE_INTERVAL,
                &interval.to_ne_bytes(),
            );
        }
        (Some(range), Kind::AmneziaWg) => {
            attributes.u32(WGPEER_A_PERSISTENT_KEEPALIVE_INTERVAL, u16_range(range));
        }
        (None, _) => {}
    }
    if !peer.allowed_ips.is_empty() || peer.flags & WGPEER_F_REPLACE_ALLOWEDIPS != 0 {
        attributes.nest(WGPEER_A_ALLOWEDIPS, |list| {
            for (address, prefix) in &peer.allowed_ips {
                list.nest(0, |entry| {
                    let (family, octets) = match address {
                        IpAddr::V4(v4) => (AF_INET, v4.octets().to_vec()),
                        IpAddr::V6(v6) => (AF_INET6, v6.octets().to_vec()),
                    };
                    entry
                        .bytes(WGALLOWEDIP_A_FAMILY, &family.to_ne_bytes())
                        .bytes(WGALLOWEDIP_A_IPADDR, &octets)
                        .bytes(WGALLOWEDIP_A_CIDR_MASK, &[*prefix]);
                });
            }
        });
    }
}

/// The `SET_DEVICE` request for interface `index`. AWG parameters need the amneziawg family.
pub fn set_message(family: Family, kind: Kind, index: u32, device: &Device) -> io::Result<Message> {
    let mut attributes = genl::header(WG_CMD_SET_DEVICE, family.version);
    attributes.u32(WGDEVICE_A_IFINDEX, index);
    if device.replace_peers {
        attributes.u32(WGDEVICE_A_FLAGS, WGDEVICE_F_REPLACE_PEERS);
    }
    if let Some(key) = &device.private_key {
        attributes.bytes(WGDEVICE_A_PRIVATE_KEY, key);
    }
    if let Some(port) = device.listen_port {
        attributes.bytes(WGDEVICE_A_LISTEN_PORT, &port.to_ne_bytes());
    }
    if let Some(mark) = device.fwmark {
        attributes.u32(WGDEVICE_A_FWMARK, mark);
    }
    if let Some(awg) = &device.awg {
        if kind != Kind::AmneziaWg {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "AmneziaWG parameters need the amneziawg module",
            ));
        }
        write_awg(&mut attributes, awg);
    }
    if !device.peers.is_empty() {
        attributes.nest(WGDEVICE_A_PEERS, |list| {
            for peer in &device.peers {
                list.nest(0, |attributes| write_peer(attributes, kind, peer));
            }
        });
    }
    Ok(Message {
        kind: family.id,
        flags: NLM_F_ACK,
        payload: attributes.into_bytes(),
    })
}

/// Applies `device` to interface `index`.
pub fn set(family: Family, kind: Kind, index: u32, device: &Device) -> io::Result<()> {
    genl::open()?.transact(&[set_message(family, kind, index, device)?])
}

fn get_request(family: Family, index: u32) -> Vec<u8> {
    let mut attributes = genl::header(WG_CMD_GET_DEVICE, family.version);
    attributes.u32(WGDEVICE_A_IFINDEX, index);
    attributes.into_bytes()
}

/// The interface `index` as the kernel has it.
pub fn get(family: Family, index: u32) -> io::Result<DeviceState> {
    let replies = genl::open()?.dump(family.id, &get_request(family, index))?;
    Ok(parse_device(&replies))
}

fn attributes_of(payload: &[u8]) -> impl Iterator<Item = (u16, &[u8])> {
    crate::netlink::attributes(payload)
        .into_iter()
        .map(|(kind, value)| (kind & NLA_TYPE_MASK, value))
}

fn array<const N: usize>(value: &[u8]) -> Option<[u8; N]> {
    value.try_into().ok()
}

fn parse_allowed_ip(payload: &[u8]) -> Option<(IpAddr, u8)> {
    let (mut address, mut prefix) = (None, None);
    for (kind, value) in attributes_of(payload) {
        match kind {
            WGALLOWEDIP_A_IPADDR => {
                address = match value.len() {
                    4 => Some(IpAddr::V4(Ipv4Addr::from(array::<4>(value)?))),
                    16 => Some(IpAddr::V6(Ipv6Addr::from(array::<16>(value)?))),
                    _ => None,
                }
            }
            WGALLOWEDIP_A_CIDR_MASK => prefix = value.first().copied(),
            _ => {}
        }
    }
    Some((address?, prefix?))
}

fn parse_peer(payload: &[u8]) -> Option<PeerState> {
    let mut peer = PeerState::default();
    let mut keyed = false;
    for (kind, value) in attributes_of(payload) {
        match kind {
            WGPEER_A_PUBLIC_KEY => {
                peer.public_key = array(value)?;
                keyed = true;
            }
            WGPEER_A_ENDPOINT => peer.endpoint = parse_sockaddr(value),
            WGPEER_A_PERSISTENT_KEEPALIVE_INTERVAL => {
                peer.persistent_keepalive = match value.len() {
                    2 => u16::from_ne_bytes(array(value)?),
                    _ => u16::try_from(crate::netlink::native_u32(value.get(..4)?) & 0xffff)
                        .unwrap_or(0),
                }
            }
            WGPEER_A_LAST_HANDSHAKE_TIME if value.len() == 16 => {
                peer.last_handshake = (
                    i64::from_ne_bytes(array(&value[..8])?),
                    i64::from_ne_bytes(array(&value[8..])?),
                );
            }
            WGPEER_A_RX_BYTES => peer.rx_bytes = u64::from_ne_bytes(array(value)?),
            WGPEER_A_TX_BYTES => peer.tx_bytes = u64::from_ne_bytes(array(value)?),
            WGPEER_A_ALLOWEDIPS => peer
                .allowed_ips
                .extend(attributes_of(value).filter_map(|(_, entry)| parse_allowed_ip(entry))),
            _ => {}
        }
    }
    keyed.then_some(peer)
}

/// The messages of a `GET_DEVICE` dump, merged: a peer whose allowed IPs do not fit one message
/// goes on in the next under the same key.
pub fn parse_device(replies: &[OwnedMessage]) -> DeviceState {
    let mut device = DeviceState::default();
    for reply in replies {
        let Some(payload) = reply.payload.get(4..) else {
            continue;
        };
        for (kind, value) in attributes_of(payload) {
            match kind {
                WGDEVICE_A_PUBLIC_KEY => device.public_key = array(value),
                WGDEVICE_A_LISTEN_PORT if value.len() >= 2 => {
                    device.listen_port = u16::from_ne_bytes([value[0], value[1]])
                }
                WGDEVICE_A_FWMARK if value.len() >= 4 => {
                    device.fwmark = crate::netlink::native_u32(value)
                }
                WGDEVICE_A_PEERS => {
                    for peer in attributes_of(value).filter_map(|(_, peer)| parse_peer(peer)) {
                        match device.peers.last_mut() {
                            Some(last) if last.public_key == peer.public_key => {
                                last.allowed_ips.extend(peer.allowed_ips)
                            }
                            _ => device.peers.push(peer),
                        }
                    }
                }
                _ => {}
            }
        }
    }
    device
}

#[cfg(test)]
mod tests {
    use super::*;

    const FAMILY: Family = Family {
        id: 0x1d,
        version: 1,
    };

    fn ne16(value: u16) -> [u8; 2] {
        value.to_ne_bytes()
    }

    fn ne32(value: u32) -> [u8; 4] {
        value.to_ne_bytes()
    }

    fn nla(len: usize, kind: u16) -> [u8; 4] {
        let mut header = [0; 4];
        header[..2].copy_from_slice(&ne16(u16::try_from(len).unwrap()));
        header[2..].copy_from_slice(&ne16(kind));
        header
    }

    fn nested(len: usize, kind: u16) -> [u8; 4] {
        nla(len, crate::request::NLA_F_NESTED | kind)
    }

    #[test]
    fn a_device_is_written_as_wg_writes_it() {
        let device = Device {
            private_key: Some([7; 32]),
            listen_port: Some(51820),
            fwmark: Some(0x10),
            replace_peers: true,
            peers: vec![Peer {
                public_key: [9; 32],
                flags: WGPEER_F_REPLACE_ALLOWEDIPS,
                preshared_key: None,
                endpoint: Some("192.0.2.2:51820".parse().unwrap()),
                persistent_keepalive: Some((25, 25)),
                allowed_ips: vec![("10.0.0.0".parse().unwrap(), 24)],
            }],
            awg: None,
        };
        let message = set_message(FAMILY, Kind::WireGuard, 5, &device).unwrap();
        assert_eq!(message.kind, 0x1d);
        assert_eq!(message.flags, NLM_F_ACK);
        let mut want = vec![1, 1, 0, 0];
        want.extend(nla(8, 1)); // ifindex
        want.extend(ne32(5));
        want.extend(nla(8, 5)); // flags: replace peers
        want.extend(ne32(1));
        want.extend(nla(36, 3)); // private key
        want.extend([7; 32]);
        want.extend(nla(6, 6)); // listen port, padded
        want.extend(ne16(51820));
        want.extend([0, 0]);
        want.extend(nla(8, 7)); // fwmark
        want.extend(ne32(0x10));
        let mut peer = nla(36, 1).to_vec();
        peer.extend([9; 32]);
        peer.extend(nla(8, 3)); // flags: replace allowed IPs
        peer.extend(ne32(2));
        peer.extend(nla(20, 4)); // sockaddr_in
        peer.extend(ne16(2));
        peer.extend([0xca, 0x6c, 192, 0, 2, 2, 0, 0, 0, 0, 0, 0, 0, 0]);
        peer.extend(nla(6, 5)); // keepalive
        peer.extend(ne16(25));
        peer.extend([0, 0]);
        let mut entry = nla(6, 1).to_vec();
        entry.extend(ne16(2));
        entry.extend([0, 0]);
        entry.extend(nla(8, 2));
        entry.extend([10, 0, 0, 0]);
        entry.extend(nla(5, 3));
        entry.extend([24, 0, 0, 0]);
        let mut list = nested(4 + entry.len(), 0).to_vec();
        list.extend(entry);
        peer.extend(nested(4 + list.len(), 9));
        peer.extend(list);
        let mut peers = nested(4 + peer.len(), 0).to_vec();
        peers.extend(peer);
        want.extend(nested(4 + peers.len(), 8));
        want.extend(peers);
        assert_eq!(message.payload, want);
    }

    #[test]
    fn an_ipv6_endpoint_is_a_sockaddr_in6() {
        let address: SocketAddr = "[2001:db8::1]:443".parse().unwrap();
        let bytes = sockaddr(address);
        assert_eq!(bytes.len(), 28);
        assert_eq!(&bytes[..4], &[ne16(10)[0], ne16(10)[1], 0x01, 0xbb]);
        assert_eq!(parse_sockaddr(&bytes), Some(address));
    }

    #[test]
    fn awg_parameters_take_amneziawg_numbers() {
        let awg = Awg {
            jc: Some(4),
            jmin: Some(40),
            jmax: Some(70),
            s1: Some(15),
            s3: Some(18),
            h: [Some((5, 5)), None, None, Some((100, 200))],
            i: [Some("<b 0xc0ffee>".into()), None, None, None, None],
            rekey_after_time: Some((120, 130)),
            random_trailers: Some(1),
            ..Awg::default()
        };
        let device = Device {
            awg: Some(awg),
            ..Device::default()
        };
        assert!(set_message(FAMILY, Kind::WireGuard, 1, &device).is_err());
        let payload = set_message(FAMILY, Kind::AmneziaWg, 1, &device)
            .unwrap()
            .payload;
        let mut want = vec![1, 1, 0, 0];
        want.extend(nla(8, 1));
        want.extend(ne32(1));
        // Jc, Jmin, Jmax, S1, S3
        for (kind, value) in [(9, 4), (10, 40), (11, 70), (12, 15), (19, 18)] {
            want.extend(nla(6, kind));
            want.extend(ne16(value));
            want.extend([0, 0]);
        }
        want.extend(nla(12, 14)); // H1 5-5
        want.extend(((5u64 << 32) | 5).to_ne_bytes());
        want.extend(nla(12, 17)); // H4 100-200
        want.extend(((200u64 << 32) | 100).to_ne_bytes());
        want.extend(nla(17, 21)); // I1
        want.extend(b"<b 0xc0ffee>\0\0\0\0");
        want.extend(nla(8, 28)); // rekey after time 120-130
        want.extend(ne32((130 << 16) | 120));
        want.extend(nla(5, 33)); // random trailers
        want.extend([1, 0, 0, 0]);
        assert_eq!(payload, want);
    }

    #[test]
    fn a_removed_peer_carries_only_its_key_and_flag() {
        let device = Device {
            peers: vec![Peer {
                public_key: [3; 32],
                flags: WGPEER_F_REMOVE_ME,
                ..Peer::default()
            }],
            ..Device::default()
        };
        let payload = set_message(FAMILY, Kind::WireGuard, 2, &device)
            .unwrap()
            .payload;
        let mut want = vec![1, 1, 0, 0];
        want.extend(nla(8, 1));
        want.extend(ne32(2));
        want.extend(nested(52, 8));
        want.extend(nested(48, 0));
        want.extend(nla(36, 1));
        want.extend([3; 32]);
        want.extend(nla(8, 3));
        want.extend(ne32(1));
        assert_eq!(payload, want);
    }

    #[test]
    fn a_dump_is_merged_by_peer() {
        let peer = |allowed: &str, port: u16| {
            let mut attributes = Attributes::new();
            attributes.bytes(WGPEER_A_PUBLIC_KEY, &[9; 32]).bytes(
                WGPEER_A_ENDPOINT,
                &sockaddr(SocketAddr::new("192.0.2.2".parse().unwrap(), port)),
            );
            attributes
                .bytes(WGPEER_A_RX_BYTES, &10u64.to_ne_bytes())
                .bytes(WGPEER_A_LAST_HANDSHAKE_TIME, &[[1u8; 8], [0u8; 8]].concat());
            attributes.nest(WGPEER_A_ALLOWEDIPS, |list| {
                list.nest(0, |entry| {
                    entry
                        .bytes(WGALLOWEDIP_A_FAMILY, &AF_INET.to_ne_bytes())
                        .bytes(
                            WGALLOWEDIP_A_IPADDR,
                            &allowed.parse::<Ipv4Addr>().unwrap().octets(),
                        )
                        .bytes(WGALLOWEDIP_A_CIDR_MASK, &[24]);
                });
            });
            attributes.into_bytes()
        };
        let message = |first: bool, allowed: &str| {
            let mut attributes = genl::header(WG_CMD_GET_DEVICE, 1);
            if first {
                attributes
                    .bytes(WGDEVICE_A_LISTEN_PORT, &ne16(51820))
                    .u32(WGDEVICE_A_FWMARK, 3)
                    .bytes(WGDEVICE_A_PUBLIC_KEY, &[4; 32]);
            }
            let peer = peer(allowed, 51820);
            attributes.nest(WGDEVICE_A_PEERS, |list| {
                list.bytes(crate::request::NLA_F_NESTED, &peer);
            });
            OwnedMessage {
                kind: FAMILY.id,
                payload: attributes.into_bytes(),
            }
        };
        let device = parse_device(&[message(true, "10.0.0.0"), message(false, "10.1.0.0")]);
        assert_eq!(
            (device.listen_port, device.fwmark, device.public_key),
            (51820, 3, Some([4; 32]))
        );
        assert_eq!(device.peers.len(), 1);
        let peer = &device.peers[0];
        assert_eq!(peer.endpoint, Some("192.0.2.2:51820".parse().unwrap()));
        assert_eq!(
            peer.allowed_ips,
            vec![
                ("10.0.0.0".parse().unwrap(), 24),
                ("10.1.0.0".parse().unwrap(), 24)
            ]
        );
        assert_eq!(peer.last_handshake.0, i64::from_ne_bytes([1; 8]));
        assert_eq!(peer.rx_bytes, 10);
    }

    #[test]
    fn amneziawg_takes_the_keepalive_as_a_range() {
        let peer = Peer {
            public_key: [1; 32],
            persistent_keepalive: Some((25, 25)),
            ..Peer::default()
        };
        let device = Device {
            peers: vec![peer],
            ..Device::default()
        };
        let wireguard = set_message(FAMILY, Kind::WireGuard, 1, &device)
            .unwrap()
            .payload;
        let amneziawg = set_message(FAMILY, Kind::AmneziaWg, 1, &device)
            .unwrap()
            .payload;
        let mut fixed = nla(6, 5).to_vec();
        fixed.extend(ne16(25));
        fixed.extend([0, 0]);
        let mut range = nla(8, 5).to_vec();
        range.extend(ne16(25));
        range.extend(ne16(25));
        assert!(wireguard.ends_with(&fixed));
        assert!(amneziawg.ends_with(&range));
    }

    #[test]
    fn a_get_asks_for_one_interface() {
        assert_eq!(
            get_request(FAMILY, 7),
            [[0, 1, 0, 0], nla(8, 1), ne32(7)].concat()
        );
    }
}
