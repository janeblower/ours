//! rtnetlink messages: the link, route and neighbour tables, and the parsers their replies go
//! through.
//!
//! Only dumps are made here, never changes, so a socket here needs no privileges beyond what any
//! process has; [`crate::request`] writes. The message layouts are the kernel's (`rtnetlink(7)`, `netlink(7)`) and are
//! parsed with bounds checks, since a short or malformed reply must not panic a router.

use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::os::fd::OwnedFd;
use std::time::Duration;

use rustix::io::Errno;
use rustix::net::netlink::SocketAddrNetlink;
use rustix::net::sockopt::{Timeout, set_socket_timeout};
use rustix::net::{AddressFamily, RecvFlags, SendFlags, SocketFlags, SocketType, bind, recv, send};

pub(crate) const NLMSG_ERROR: u16 = 2;
pub(crate) const NLMSG_DONE: u16 = 3;
pub const NLM_F_REQUEST: u16 = 1;
pub(crate) const RTPROT_BOOT: u8 = 3;
pub(crate) const RTM_DELROUTE: u16 = 25;
pub(crate) const RTA_TABLE: u16 = 15;
pub(crate) const NLM_F_DUMP: u16 = 0x300;

pub const RTM_NEWLINK: u16 = 16;
pub const RTM_GETLINK: u16 = 18;
pub const RTM_NEWADDR: u16 = 20;
pub const RTM_GETADDR: u16 = 22;
pub const RTM_NEWROUTE: u16 = 24;
pub const RTM_GETROUTE: u16 = 26;
pub const RTM_NEWNEIGH: u16 = 28;
pub const RTM_GETNEIGH: u16 = 30;

pub(crate) const IFLA_IFNAME: u16 = 3;
pub(crate) const RTA_DST: u16 = 1;
pub(crate) const RTA_OIF: u16 = 4;
pub(crate) const RTA_PRIORITY: u16 = 6;
const NDA_DST: u16 = 1;
const NDA_LLADDR: u16 = 2;
pub(crate) const IFA_ADDRESS: u16 = 1;
pub(crate) const IFA_LOCAL: u16 = 2;

const RT_TABLE_MAIN: u8 = 254;
pub const AF_INET: u8 = 2;
pub const AF_INET6: u8 = 10;
/// `ndm_state`: the neighbour is being resolved, so it has no address yet.
const NUD_INCOMPLETE: u16 = 0x20;
const NUD_FAILED: u16 = 0x40;

/// How long a dump may wait for its reply before the socket reports an error.
const SOCKET_TIMEOUT: Duration = Duration::from_secs(1);
const READ_CHUNK: usize = 32 * 1024;

/// A received netlink message, its payload borrowed from the read buffer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Message<'a> {
    pub kind: u16,
    pub flags: u16,
    pub seq: u32,
    pub payload: &'a [u8],
}

impl<'a> Message<'a> {
    fn parse(buffer: &'a [u8], seq: u32) -> io::Result<Message<'a>> {
        if buffer.len() < 16 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "truncated netlink message header",
            ));
        }
        Ok(Message {
            kind: native_u16(&buffer[4..6]),
            flags: native_u16(&buffer[6..8]),
            seq,
            payload: &buffer[16..],
        })
    }
}

fn native_u16(bytes: &[u8]) -> u16 {
    u16::from_ne_bytes([bytes[0], bytes[1]])
}

pub(crate) fn native_u32(bytes: &[u8]) -> u32 {
    u32::from_ne_bytes([bytes[0], bytes[1], bytes[2], bytes[3]])
}

fn native_i32(bytes: &[u8]) -> i32 {
    i32::from_ne_bytes([bytes[0], bytes[1], bytes[2], bytes[3]])
}

/// A whole buffer of messages, up to the one that ends the reply; a short one is an error.
pub fn messages(mut buffer: &[u8]) -> io::Result<Vec<Message<'_>>> {
    let mut messages = Vec::new();
    while !buffer.is_empty() {
        if buffer.len() < 16 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "truncated netlink message header",
            ));
        }
        let length = usize::try_from(native_u32(&buffer[0..4]))
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "netlink message length"))?;
        if length < 16 || length > buffer.len() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("netlink message of {length} bytes"),
            ));
        }
        messages.push(Message {
            kind: native_u16(&buffer[4..6]),
            flags: native_u16(&buffer[6..8]),
            seq: native_u32(&buffer[8..12]),
            payload: &buffer[16..length],
        });
        // Messages are padded to four bytes, and the padding is not part of the length.
        let aligned = length.next_multiple_of(4);
        if aligned > buffer.len() {
            break;
        }
        buffer = &buffer[aligned..];
    }
    Ok(messages)
}

/// The attributes of a message payload, each with its kind; a short attribute ends the list, as
/// the kernel pads its own and nothing after a malformed one can be trusted.
pub fn attributes(payload: &[u8]) -> Vec<(u16, &[u8])> {
    let mut attributes = Vec::new();
    let mut offset = 0;
    while offset + 4 <= payload.len() {
        let length = usize::from(native_u16(&payload[offset..]));
        let kind = native_u16(&payload[offset + 2..]);
        if length < 4 || offset + length > payload.len() {
            break;
        }
        attributes.push((kind, &payload[offset + 4..offset + length]));
        offset += length.next_multiple_of(4);
    }
    attributes
}

/// A network interface as the link table describes it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Link {
    pub index: u32,
    pub name: String,
    pub up: bool,
}

pub(crate) const IFF_UP: u32 = 1;
const IFF_LOOPBACK: u32 = 0x8;
const IFF_MULTICAST: u32 = 0x1000;

/// `ifinfomsg` followed by `IFLA_*`; `None` without a name, which nothing can be done with.
pub fn parse_link(payload: &[u8]) -> Option<Link> {
    if payload.len() < 16 {
        return None;
    }
    let index = u32::try_from(native_i32(&payload[4..8])).ok()?;
    let flags = native_u32(&payload[8..12]);
    let name = attributes(&payload[16..])
        .into_iter()
        .find(|(kind, _)| *kind == IFLA_IFNAME)
        .and_then(|(_, value)| std::str::from_utf8(value).ok())
        .map(|name| name.trim_end_matches('\0').to_string())?;
    Some(Link {
        index,
        name,
        up: flags & IFF_UP != 0,
    })
}

/// A routing table entry.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Route {
    pub family: u8,
    pub destination_length: u8,
    /// From `RTA_TABLE`: the header has room for tables below 256 only.
    pub table: u32,
    pub interface_index: Option<u32>,
    pub priority: Option<u32>,
    pub gateway: Option<IpAddr>,
    /// Whether traffic for this entry goes through a gateway, as opposed to a link-local or
    /// device route.
    pub has_destination: bool,
}

/// `rtmsg` followed by `RTA_*`.
pub fn parse_route(payload: &[u8]) -> Option<Route> {
    if payload.len() < 12 {
        return None;
    }
    let mut route = Route {
        family: payload[0],
        destination_length: payload[1],
        table: u32::from(payload[4]),
        interface_index: None,
        priority: None,
        gateway: None,
        has_destination: false,
    };
    for (kind, value) in attributes(&payload[12..]) {
        match kind {
            RTA_DST => route.has_destination = true,
            RTA_OIF if value.len() >= 4 => route.interface_index = Some(native_u32(value)),
            RTA_PRIORITY if value.len() >= 4 => route.priority = Some(native_u32(value)),
            RTA_TABLE if value.len() >= 4 => route.table = native_u32(value),
            _ => {}
        }
    }
    Some(route)
}

/// A neighbour table entry.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Neighbour {
    pub address: IpAddr,
    pub state: u16,
    pub mac: Option<[u8; 6]>,
}

/// `ndmsg` followed by `NDA_*`.
pub fn parse_neighbour(payload: &[u8]) -> Option<Neighbour> {
    if payload.len() < 12 {
        return None;
    }
    let family = payload[0];
    let state = native_u16(&payload[8..10]);
    let mut address = None;
    let mut mac = None;
    for (kind, value) in attributes(&payload[12..]) {
        match kind {
            NDA_DST => address = parse_neighbour_address(family, value),
            NDA_LLADDR if value.len() == 6 => {
                let mut bytes = [0; 6];
                bytes.copy_from_slice(value);
                mac = Some(bytes);
            }
            _ => {}
        }
    }
    Some(Neighbour {
        address: address?,
        state,
        mac,
    })
}

fn parse_neighbour_address(family: u8, value: &[u8]) -> Option<IpAddr> {
    match (family, value.len()) {
        (AF_INET, 4) => Some(IpAddr::V4(Ipv4Addr::new(
            value[0], value[1], value[2], value[3],
        ))),
        (AF_INET6, 16) => {
            let mut bytes = [0; 16];
            bytes.copy_from_slice(value);
            let address = Ipv6Addr::from(bytes);
            // A v4-mapped address is the IPv4 one the kernel reports for dual-stack neighbours.
            Some(
                address
                    .to_ipv4_mapped()
                    .map_or(IpAddr::V6(address), IpAddr::V4),
            )
        }
        _ => None,
    }
}

fn route_socket() -> io::Result<OwnedFd> {
    let socket = rustix::net::socket_with(
        AddressFamily::NETLINK,
        SocketType::DGRAM,
        SocketFlags::CLOEXEC,
        crate::request::ROUTE,
    )?;
    set_socket_timeout(&socket, Timeout::Recv, Some(SOCKET_TIMEOUT))?;
    set_socket_timeout(&socket, Timeout::Send, Some(SOCKET_TIMEOUT))?;
    bind(&socket, &SocketAddrNetlink::new(0, 0))?;
    Ok(socket)
}

pub(crate) fn pack_message(kind: u16, flags: u16, seq: u32, payload: &[u8]) -> io::Result<Vec<u8>> {
    let length = 16usize
        .checked_add(payload.len())
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "netlink message too long"))?;
    let length = u32::try_from(length)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "netlink message too long"))?;
    let mut message = Vec::with_capacity(usize::try_from(length).unwrap_or(0));
    message.extend_from_slice(&length.to_ne_bytes());
    message.extend_from_slice(&kind.to_ne_bytes());
    message.extend_from_slice(&flags.to_ne_bytes());
    message.extend_from_slice(&seq.to_ne_bytes());
    message.extend_from_slice(&0u32.to_ne_bytes());
    message.extend_from_slice(payload);
    Ok(message)
}

pub(crate) fn errno_of(payload: &[u8]) -> Option<i32> {
    (payload.len() >= 4).then(|| native_i32(&payload[0..4]))
}

/// Sends a dump request and returns every message of its reply; an `NLMSG_ERROR` with a
/// non-zero code becomes the error, so an unavailable table is not read as an empty one.
pub fn dump(kind: u16, payload: &[u8]) -> io::Result<Vec<OwnedMessage>> {
    let socket = route_socket()?;
    let request = pack_message(kind, NLM_F_REQUEST | NLM_F_DUMP, 1, payload)?;
    send(&socket, &request, SendFlags::empty())?;
    let mut reply = Vec::new();
    let mut read = 0;
    let mut collected = Vec::new();
    let mut chunk = vec![0u8; READ_CHUNK];
    loop {
        // Only whole messages are read: the tail of a chunk may be the start of the next one.
        while reply.len() - read >= 16 {
            let length = usize::try_from(native_u32(&reply[read..read + 4])).unwrap_or(0);
            if length < 16 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("netlink message of {length} bytes"),
                ));
            }
            let aligned = length.next_multiple_of(4);
            if reply.len() - read < aligned {
                break;
            }
            let header = Message::parse(
                &reply[read..read + length],
                native_u32(&reply[read + 8..read + 12]),
            )?;
            match header.kind {
                NLMSG_ERROR => {
                    let errno = errno_of(header.payload).unwrap_or(0);
                    if errno != 0 {
                        return Err(io::Error::from_raw_os_error(-errno));
                    }
                }
                NLMSG_DONE => return Ok(collected),
                _ => collected.push(OwnedMessage::from(header)),
            }
            read += aligned;
        }
        reply.drain(..read);
        read = 0;
        let length = match recv(&socket, &mut chunk, RecvFlags::empty()) {
            Ok((length, _)) => length,
            Err(Errno::INTR) => continue,
            Err(error) => return Err(error.into()),
        };
        reply.extend_from_slice(&chunk[..length]);
    }
}

/// A message whose payload is its own, so a reply can outlive the buffer it was read in.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OwnedMessage {
    pub kind: u16,
    pub payload: Vec<u8>,
}

impl<'a> From<Message<'a>> for OwnedMessage {
    fn from(message: Message<'a>) -> OwnedMessage {
        OwnedMessage {
            kind: message.kind,
            payload: message.payload.to_vec(),
        }
    }
}

/// A `rtmsg` asking for every route of both families.
fn route_request() -> Vec<u8> {
    // family, dst_len, src_len, tos, table, protocol, scope, type; then flags.
    vec![0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]
}

/// Every link, route or neighbour of the host, as the kernel reports them.
pub fn links() -> io::Result<Vec<Link>> {
    Ok(dump(RTM_GETLINK, &[0u8; 16])?
        .into_iter()
        .filter(|message| message.kind == RTM_NEWLINK)
        .filter_map(|message| parse_link(&message.payload))
        .collect())
}

pub fn routes() -> io::Result<Vec<Route>> {
    Ok(dump(RTM_GETROUTE, &route_request())?
        .into_iter()
        .filter(|message| message.kind == RTM_NEWROUTE)
        .filter_map(|message| parse_route(&message.payload))
        .collect())
}

pub fn neighbours() -> io::Result<Vec<Neighbour>> {
    Ok(dump(RTM_GETNEIGH, &[0u8; 12])?
        .into_iter()
        .filter(|message| message.kind == RTM_NEWNEIGH)
        .filter_map(|message| parse_neighbour(&message.payload))
        .filter(|neighbour| {
            neighbour.state & (NUD_INCOMPLETE | NUD_FAILED) == 0 && neighbour.mac.is_some()
        })
        .collect())
}

fn parse_prefix_address(family: u8, value: &[u8]) -> Option<IpAddr> {
    match (family, value.len()) {
        (AF_INET, 4) => Some(IpAddr::V4(Ipv4Addr::new(
            value[0], value[1], value[2], value[3],
        ))),
        (AF_INET6, 16) => {
            let mut bytes = [0; 16];
            bytes.copy_from_slice(value);
            Some(IpAddr::V6(Ipv6Addr::from(bytes)))
        }
        _ => None,
    }
}

/// An address configured on an interface. `IFA_LOCAL` is taken over `IFA_ADDRESS` when both are
/// there: on a point-to-point link they differ, and the local one is what the host answers from.
pub fn parse_interface_address(payload: &[u8]) -> Option<(u32, IpAddr)> {
    if payload.len() < 8 {
        return None;
    }
    let family = payload[0];
    let index = u32::try_from(native_i32(&payload[4..8])).ok()?;
    let mut address = None;
    let mut local = None;
    for (kind, value) in attributes(&payload[8..]) {
        match kind {
            IFA_ADDRESS => address = parse_prefix_address(family, value),
            IFA_LOCAL => local = parse_prefix_address(family, value),
            _ => {}
        }
    }
    Some((index, local.or(address)?))
}

/// Every address the host has with its prefix length and the index of its interface.
pub fn indexed_prefixes() -> io::Result<Vec<(u32, IpAddr, u8)>> {
    Ok(dump(RTM_GETADDR, &[0u8; 8])?
        .into_iter()
        .filter(|message| message.kind == RTM_NEWADDR)
        .filter_map(|message| {
            let (index, address) = parse_interface_address(&message.payload)?;
            Some((index, address, *message.payload.get(1)?))
        })
        .collect())
}

/// Every address the host has, of every interface.
pub fn all_addresses() -> io::Result<Vec<IpAddr>> {
    Ok(indexed_addresses()?
        .into_iter()
        .map(|(_, address)| address)
        .collect())
}

/// Every address the host has, with the index of its interface.
pub fn indexed_addresses() -> io::Result<Vec<(u32, IpAddr)>> {
    Ok(dump(RTM_GETADDR, &[0u8; 8])?
        .into_iter()
        .filter(|message| message.kind == RTM_NEWADDR)
        .filter_map(|message| parse_interface_address(&message.payload))
        .collect())
}

/// The addresses the host has on the interface named `name`.
pub fn addresses_of(name: &str) -> io::Result<Vec<IpAddr>> {
    let addresses = dump(RTM_GETADDR, &[0u8; 8])?
        .into_iter()
        .filter(|message| message.kind == RTM_NEWADDR)
        .filter_map(|message| parse_interface_address(&message.payload));
    let links = links()?;
    let Some(index) = links
        .iter()
        .find(|link| link.name == name)
        .map(|link| link.index)
    else {
        return Ok(Vec::new());
    };
    Ok(addresses
        .filter(|(address_index, _)| *address_index == index)
        .map(|(_, address)| address)
        .collect())
}

/// An interface multicast can be sent from, with its addresses and their prefix lengths.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MulticastInterface {
    pub index: u32,
    pub name: String,
    pub addresses: Vec<(IpAddr, u8)>,
}

/// The interfaces that are up and multicast-capable, loopback aside: those mDNS asks on.
pub fn multicast_interfaces() -> io::Result<Vec<MulticastInterface>> {
    let mut interfaces: Vec<MulticastInterface> = dump(RTM_GETLINK, &[0u8; 16])?
        .into_iter()
        .filter(|message| message.kind == RTM_NEWLINK && message.payload.len() >= 16)
        .filter(|message| {
            let flags = native_u32(&message.payload[8..12]);
            flags & IFF_UP != 0 && flags & IFF_MULTICAST != 0 && flags & IFF_LOOPBACK == 0
        })
        .filter_map(|message| parse_link(&message.payload))
        .map(|link| MulticastInterface {
            index: link.index,
            name: link.name,
            addresses: Vec::new(),
        })
        .collect();
    for message in dump(RTM_GETADDR, &[0u8; 8])?
        .into_iter()
        .filter(|message| message.kind == RTM_NEWADDR)
    {
        let Some((index, address)) = parse_interface_address(&message.payload) else {
            continue;
        };
        if let Some(interface) = interfaces
            .iter_mut()
            .find(|interface| interface.index == index)
        {
            interface.addresses.push((address, message.payload[1]));
        }
    }
    Ok(interfaces)
}

/// Whether a route is the one traffic with no more specific match takes.
pub fn is_default_route(route: &Route) -> bool {
    route.destination_length == 0
        && route.interface_index.is_some()
        && route.table == u32::from(RT_TABLE_MAIN)
        && matches!(route.family, AF_INET | AF_INET6)
}

/// The interface a default route leaves by, preferring the lowest metric and then IPv4, so two
/// dumps of the same routing table answer the same.
pub fn default_route_interface(routes: &[Route]) -> Option<u32> {
    routes
        .iter()
        .filter(|route| is_default_route(route))
        .min_by_key(|route| {
            (
                route.priority.unwrap_or(0),
                u8::from(route.family == AF_INET6),
            )
        })
        .and_then(|route| route.interface_index)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn message(kind: u16, payload: &[u8]) -> Vec<u8> {
        let length = 16 + payload.len();
        let mut buffer = Vec::new();
        buffer.extend_from_slice(&u32::try_from(length).unwrap().to_ne_bytes());
        buffer.extend_from_slice(&kind.to_ne_bytes());
        buffer.extend_from_slice(&NLM_F_REQUEST.to_ne_bytes());
        buffer.extend_from_slice(&7u32.to_ne_bytes());
        buffer.extend_from_slice(&0u32.to_ne_bytes());
        buffer.extend_from_slice(payload);
        buffer.resize(length.next_multiple_of(4), 0);
        buffer
    }

    fn attribute(kind: u16, value: &[u8]) -> Vec<u8> {
        let mut buffer = Vec::new();
        let length = u16::try_from(4 + value.len()).unwrap();
        buffer.extend_from_slice(&length.to_ne_bytes());
        buffer.extend_from_slice(&kind.to_ne_bytes());
        buffer.extend_from_slice(value);
        buffer.resize(usize::from(length).next_multiple_of(4), 0);
        buffer
    }

    fn link_payload(index: i32, flags: u32, name: &str) -> Vec<u8> {
        let mut payload = Vec::new();
        payload.extend_from_slice(&[0, 0, 1, 0]);
        payload.extend_from_slice(&index.to_ne_bytes());
        payload.extend_from_slice(&flags.to_ne_bytes());
        payload.extend_from_slice(&0u32.to_ne_bytes());
        payload.extend_from_slice(&attribute(IFLA_IFNAME, format!("{name}\0").as_bytes()));
        payload
    }

    #[test]
    fn two_messages_are_read_one_after_the_other_with_their_padding() {
        let mut buffer = message(RTM_NEWLINK, &link_payload(2, 1, "eth0"));
        buffer.extend_from_slice(&message(RTM_NEWLINK, &link_payload(3, 0, "wlan0")));
        let read = messages(&buffer).unwrap();
        assert_eq!(read.len(), 2);
        assert_eq!(read[0].seq, 7);
        assert_eq!(
            parse_link(read[0].payload).unwrap(),
            Link {
                index: 2,
                name: "eth0".into(),
                up: true
            }
        );
        assert_eq!(
            parse_link(read[1].payload).unwrap(),
            Link {
                index: 3,
                name: "wlan0".into(),
                up: false
            }
        );
    }

    #[test]
    fn a_truncated_message_is_an_error_not_a_panic() {
        let buffer = message(RTM_NEWLINK, &link_payload(2, 1, "eth0"));
        assert!(messages(&buffer[..12]).is_err());
        assert!(messages(&buffer[..20]).is_err());
        assert!(messages(&[0; 16]).is_err(), "a zero length is refused");
    }

    #[test]
    fn attributes_stop_at_the_first_short_one() {
        let mut payload = attribute(IFLA_IFNAME, b"eth0\0");
        payload.extend_from_slice(&[3, 0, 9, 0]);
        let attributes = attributes(&payload);
        assert_eq!(attributes.len(), 1);
        assert_eq!(attributes[0].1, b"eth0\0");
    }

    fn route_payload(
        destination_length: u8,
        table: u8,
        family: u8,
        interface: Option<u32>,
        priority: Option<u32>,
    ) -> Vec<u8> {
        let mut payload = vec![family, destination_length, 0, 0, table, 0, 0, 0, 0, 0, 0, 0];
        if let Some(interface) = interface {
            payload.extend_from_slice(&attribute(RTA_OIF, &interface.to_ne_bytes()));
        }
        if let Some(priority) = priority {
            payload.extend_from_slice(&attribute(RTA_PRIORITY, &priority.to_ne_bytes()));
        }
        payload
    }

    #[test]
    fn the_default_route_is_the_one_without_a_destination() {
        let routes = vec![
            parse_route(&route_payload(
                24,
                RT_TABLE_MAIN,
                AF_INET,
                Some(2),
                Some(100),
            ))
            .unwrap(),
            parse_route(&route_payload(0, RT_TABLE_MAIN, AF_INET, Some(3), Some(50))).unwrap(),
            parse_route(&route_payload(0, RT_TABLE_MAIN, AF_INET, Some(4), Some(10))).unwrap(),
            parse_route(&route_payload(0, 100, AF_INET, Some(5), None)).unwrap(),
        ];
        assert!(!is_default_route(&routes[0]));
        let mut large = route_payload(0, 252, AF_INET, Some(6), None);
        large.extend_from_slice(&attribute(RTA_TABLE, &0x1000_0042u32.to_ne_bytes()));
        assert_eq!(
            parse_route(&large).unwrap().table,
            0x1000_0042,
            "a table past 255"
        );
        assert!(is_default_route(&routes[2]));
        assert_eq!(
            default_route_interface(&routes),
            Some(4),
            "the lowest metric wins"
        );
        assert_eq!(default_route_interface(&routes[..1]), None);
    }

    #[test]
    fn a_neighbour_carries_its_address_and_mac() {
        let mut payload = vec![AF_INET, 0, 0, 0, 0, 0, 0, 0];
        payload.extend_from_slice(&2u16.to_ne_bytes());
        payload.extend_from_slice(&[0, 0]);
        payload.extend_from_slice(&attribute(NDA_DST, &[192, 168, 1, 1]));
        payload.extend_from_slice(&attribute(NDA_LLADDR, &[0x02, 0, 0, 0, 0, 1]));
        let neighbour = parse_neighbour(&payload).unwrap();
        assert_eq!(neighbour.address, "192.168.1.1".parse::<IpAddr>().unwrap());
        assert_eq!(neighbour.mac, Some([0x02, 0, 0, 0, 0, 1]));
        assert_eq!(neighbour.state, 2);
    }

    #[test]
    fn a_neighbour_without_a_mac_is_still_read_and_filtered_later() {
        let mut payload = vec![
            AF_INET6,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            NUD_INCOMPLETE as u8,
            0x20,
            0,
            0,
        ];
        let address = [0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
        payload.extend_from_slice(&attribute(NDA_DST, &address));
        let neighbour = parse_neighbour(&payload).unwrap();
        assert_eq!(neighbour.address, IpAddr::V6(Ipv6Addr::from(address)));
        assert_eq!(neighbour.mac, None);
    }

    #[test]
    fn a_v4_mapped_neighbour_address_reads_as_ipv4() {
        let mut payload = vec![AF_INET6, 0, 0, 0, 0, 0, 0, 0, 2, 0, 0, 0];
        let mut address = [0u8; 16];
        address[10] = 0xff;
        address[11] = 0xff;
        address[12..].copy_from_slice(&[10, 0, 0, 1]);
        payload.extend_from_slice(&attribute(NDA_DST, &address));
        assert_eq!(
            parse_neighbour(&payload).unwrap().address,
            "10.0.0.1".parse::<IpAddr>().unwrap()
        );
    }

    #[test]
    fn a_negative_errno_is_the_dump_s_failure() {
        let error = io::Error::from_raw_os_error(1);
        assert_eq!(error.raw_os_error(), Some(1));
        assert_eq!(errno_of(&(-1i32).to_ne_bytes()), Some(-1));
    }
}
