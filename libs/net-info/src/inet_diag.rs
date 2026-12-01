//! `INET_DIAG` over netlink: which socket a connection belongs to, and so which uid owns it.
//!
//! A connection is found by its 4-tuple. The kernel's exact-match query (`inet_diag_bc`) is asked
//! first; a kernel that cannot answer it for a flow — a UDP socket it considers connected
//! elsewhere, a listener — falls back to a dump filtered by the local port, which is the only
//! filter a dump has. The reply layouts are `linux/inet_diag.h`'s.

use crate::netlink::{AF_INET, AF_INET6, NLM_F_DUMP, NLM_F_REQUEST};
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::os::fd::OwnedFd;
use std::time::Duration;

use rustix::io::Errno;
use rustix::net::netlink::{self, SocketAddrNetlink};
use rustix::net::sockopt::{Timeout, set_socket_timeout};
use rustix::net::{
    AddressFamily, RecvFlags, SendFlags, SocketFlags, SocketType, connect, recv, send,
};

/// `SOCK_DIAG_BY_FAMILY`, the message type both the request and the reply use.
pub const SOCK_DIAG_BY_FAMILY: u16 = 20;
const NLMSG_ERROR: u16 = 2;
const NLMSG_DONE: u16 = 3;

const IPPROTO_TCP: u8 = 6;
const IPPROTO_UDP: u8 = 17;

/// How long a query or dump waits: a local kernel answers at once or not at all.
const SOCKET_TIMEOUT: Duration = Duration::from_millis(100);
/// `inet_diag_req_v2`: eight-byte header followed by the 48-byte socket id.
const REQUEST_DATA: usize = 56;
const READ_CHUNK: usize = 64 * 1024;
/// `inet_diag_msg` is 72 bytes; the extensions after it are not read.
const MIN_RESPONSE: usize = 72;

/// Which protocol a socket is looked up by.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Protocol {
    Tcp,
    Udp,
}

impl Protocol {
    fn number(self) -> u8 {
        match self {
            Protocol::Tcp => IPPROTO_TCP,
            Protocol::Udp => IPPROTO_UDP,
        }
    }
}

/// A socket the kernel reports: its endpoints and who owns it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Socket {
    pub source: SocketAddr,
    pub destination: SocketAddr,
    pub uid: u32,
    pub inode: u32,
}

fn family_of(address: IpAddr) -> u8 {
    match address {
        IpAddr::V4(_) => AF_INET,
        IpAddr::V6(_) => AF_INET6,
    }
}

/// `inet_diag_req_v2`, native byte order as the kernel reads it. `None` when the source has no
/// address family of its own, which is a socket the kernel cannot describe.
pub fn request(
    family: u8,
    protocol: u8,
    source: SocketAddr,
    destination: Option<SocketAddr>,
    dump: bool,
) -> Option<Vec<u8>> {
    let mut data = vec![0u8; REQUEST_DATA];
    data[0] = family;
    data[1] = protocol;
    if dump {
        data[4..8].copy_from_slice(&0xffff_ffffu32.to_ne_bytes());
    }
    // `udp_dump_one` reads the endpoints reversed, as the UDP hash is keyed; TCP does not.
    let (source, destination) = match (protocol, dump) {
        (IPPROTO_UDP, false) => (destination?, Some(source)),
        _ => (source, destination),
    };
    // The socket id starts at byte 8 of this payload, not after a netlink header.
    data[48..56].fill(0xff); // INET_DIAG_NOCOOKIE, both cookie words.
    data[8..10].copy_from_slice(&source.port().to_be_bytes());
    if let Some(destination) = destination {
        data[10..12].copy_from_slice(&destination.port().to_be_bytes());
    }
    match family {
        AF_INET => {
            let IpAddr::V4(source_ip) = source.ip() else {
                return None;
            };
            data[12..16].copy_from_slice(&source_ip.octets());
            if let Some(destination) = destination {
                let IpAddr::V4(destination_ip) = destination.ip() else {
                    return None;
                };
                data[28..32].copy_from_slice(&destination_ip.octets());
            }
        }
        AF_INET6 => {
            data[12..28].copy_from_slice(&ipv6_octets(source.ip())?);
            if let Some(destination) = destination {
                data[28..44].copy_from_slice(&ipv6_octets(destination.ip())?);
            }
        }
        _ => return None,
    }
    Some(data)
}

fn ipv6_octets(address: IpAddr) -> Option<[u8; 16]> {
    match address {
        IpAddr::V6(address) => Some(address.octets()),
        IpAddr::V4(address) => Some(address.to_ipv6_mapped().octets()),
    }
}

/// The endpoints a request asks about, so a dump's unrelated sockets can be told apart.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Query {
    pub family: u8,
    pub protocol: u8,
    pub source: SocketAddr,
    pub destination: Option<SocketAddr>,
}

/// An entry of a reply, or of a dump.
pub fn parse_entry(data: &[u8]) -> Option<Socket> {
    if data.len() < MIN_RESPONSE {
        return None;
    }
    let (source, destination) = match data[0] {
        AF_INET => {
            let source = Ipv4Addr::new(data[8], data[9], data[10], data[11]);
            let destination = Ipv4Addr::new(data[24], data[25], data[26], data[27]);
            (IpAddr::V4(source), IpAddr::V4(destination))
        }
        AF_INET6 => {
            let mut source = [0u8; 16];
            source.copy_from_slice(&data[8..24]);
            let mut destination = [0u8; 16];
            destination.copy_from_slice(&data[24..40]);
            (
                IpAddr::V6(Ipv6Addr::from(source)),
                IpAddr::V6(Ipv6Addr::from(destination)),
            )
        }
        _ => return None,
    };
    let source_port = u16::from_be_bytes([data[4], data[5]]);
    let destination_port = u16::from_be_bytes([data[6], data[7]]);
    Some(Socket {
        source: SocketAddr::new(source, source_port),
        destination: SocketAddr::new(destination, destination_port),
        uid: u32::from_ne_bytes([data[64], data[65], data[66], data[67]]),
        inode: u32::from_ne_bytes([data[68], data[69], data[70], data[71]]),
    })
}

/// What a reply held: the one socket of an exact query, or every socket of a dump.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Reply {
    pub sockets: Vec<Socket>,
    /// `NLMSG_ERROR` with a non-zero code: the kernel refused the query, e.g. for lack of
    /// `CAP_NET_ADMIN` on a namespace it does not own.
    pub error: Option<i32>,
}

/// Every `SOCK_DIAG_BY_FAMILY` payload of a reply buffer, and the error it may end with.
pub fn parse_reply(buffer: &[u8]) -> io::Result<Reply> {
    let mut reply = Reply::default();
    let mut rest = buffer;
    while !rest.is_empty() {
        if rest.len() < 16 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "truncated netlink message header",
            ));
        }
        let length = u32::from_ne_bytes([rest[0], rest[1], rest[2], rest[3]]) as usize;
        if length < 16 || length > rest.len() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("netlink message of {length} bytes"),
            ));
        }
        let kind = u16::from_ne_bytes([rest[4], rest[5]]);
        let payload = &rest[16..length];
        if prefix_matches(rest, payload) {
            break;
        }
        match kind {
            NLMSG_ERROR => {
                if payload.len() >= 4 {
                    let errno =
                        i32::from_ne_bytes([payload[0], payload[1], payload[2], payload[3]]);
                    if errno != 0 {
                        reply.error = Some(errno);
                    }
                }
            }
            NLMSG_DONE => break,
            SOCK_DIAG_BY_FAMILY => {
                if let Some(socket) = parse_entry(payload)
                    && (socket.inode != 0 || socket.uid != 0)
                {
                    reply.sockets.push(socket);
                }
            }
            _ => {}
        }
        let aligned = length.next_multiple_of(4);
        if aligned > rest.len() {
            break;
        }
        rest = &rest[aligned..];
    }
    Ok(reply)
}

/// The socket of a dump that the query asked about: an exact match, else the local address, else
/// the wildcard one, as a dual-stack socket bound anywhere reports itself.
pub fn pick(sockets: &[Socket], query: &Query) -> Option<Socket> {
    let source = unmap(query.source);
    let destination = query.destination.map(unmap);
    let mut local = None;
    let mut wildcard = None;
    for socket in sockets {
        let candidate = unmap(socket.source);
        if candidate.port() != source.port() {
            continue;
        }
        if candidate == source
            && destination.is_none_or(|destination| unmap(socket.destination) == destination)
        {
            return Some(*socket);
        }
        if local.is_none() && candidate.ip() == source.ip() {
            local = Some(*socket);
        }
        if wildcard.is_none() && candidate.ip().is_unspecified() {
            wildcard = Some(*socket);
        }
    }
    local.or(wildcard)
}

/// Whether this is a message about the request rather than a reply to it: the kernel answers a
/// refused request with `NLMSG_ERROR` carrying the request's own first bytes.
fn prefix_matches(message: &[u8], payload: &[u8]) -> bool {
    let request = &message[..16.min(message.len())];
    !payload.is_empty() && payload.len() <= request.len() && request[..payload.len()] == *payload
}

/// A dual-stack socket reports a v4-mapped address; the flow it carries is the IPv4 one.
pub fn unmap(address: SocketAddr) -> SocketAddr {
    match address {
        SocketAddr::V6(v6) => v6
            .ip()
            .to_ipv4_mapped()
            .map_or(address, |v4| SocketAddr::new(v4.into(), v6.port())),
        SocketAddr::V4(_) => address,
    }
}

fn pack(kind: u16, flags: u16, seq: u32, payload: &[u8]) -> io::Result<Vec<u8>> {
    let length = 16usize
        .checked_add(payload.len())
        .and_then(|length| u32::try_from(length).ok())
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "netlink message too long"))?;
    let mut message = Vec::with_capacity(length as usize);
    message.extend_from_slice(&length.to_ne_bytes());
    message.extend_from_slice(&kind.to_ne_bytes());
    message.extend_from_slice(&flags.to_ne_bytes());
    message.extend_from_slice(&seq.to_ne_bytes());
    message.extend_from_slice(&0u32.to_ne_bytes());
    message.extend_from_slice(payload);
    Ok(message)
}

/// Opens a `NETLINK_SOCK_DIAG` socket connected to the kernel. Connecting is what keeps an
/// `NLMSG_ERROR` for a refused query from being queued to nobody: an unconnected socket gets
/// `ECONNREFUSED` from the next read instead of the error itself.
pub fn open() -> io::Result<OwnedFd> {
    let socket = rustix::net::socket_with(
        AddressFamily::NETLINK,
        SocketType::DGRAM,
        SocketFlags::CLOEXEC,
        Some(netlink::SOCK_DIAG),
    )?;
    set_socket_timeout(&socket, Timeout::Recv, Some(SOCKET_TIMEOUT))?;
    set_socket_timeout(&socket, Timeout::Send, Some(SOCKET_TIMEOUT))?;
    connect(&socket, &SocketAddrNetlink::new(0, 0))?;
    Ok(socket)
}

/// One connection to the kernel's socket table.
pub struct Connection {
    socket: OwnedFd,
}

impl Connection {
    pub fn open() -> io::Result<Connection> {
        Ok(Connection { socket: open()? })
    }

    /// Sends a request and reads its whole reply.
    fn exchange(&self, request: &[u8]) -> io::Result<Reply> {
        send(&self.socket, request, SendFlags::empty())?;
        let mut buffer = Vec::new();
        let mut chunk = vec![0u8; READ_CHUNK];
        loop {
            let length = match recv(&self.socket, &mut chunk, RecvFlags::empty()) {
                Ok((length, _)) => length,
                Err(Errno::INTR) => continue,
                Err(error) => return Err(error.into()),
            };
            buffer.extend_from_slice(&chunk[..length]);
            let reply = parse_reply(&buffer)?;
            if reply.error.is_some() || ends_reply(&buffer) || length == 0 {
                return Ok(reply);
            }
        }
    }

    /// The socket a flow belongs to: the exact match first, then a dump by the local port.
    pub fn find(&self, query: Query) -> io::Result<Option<Socket>> {
        if let Some(destination) = query.destination {
            let same_family = destination.ip().is_ipv4() == query.source.ip().is_ipv4();
            if same_family
                && let Some(data) = request(
                    query.family,
                    query.protocol,
                    query.source,
                    Some(destination),
                    false,
                )
            {
                let reply = self.exchange(&pack(SOCK_DIAG_BY_FAMILY, NLM_F_REQUEST, 0, &data)?)?;
                if let Some(socket) = reply.sockets.first() {
                    return Ok(Some(*socket));
                }
                if let Some(error) = reply
                    .error
                    .filter(|error| *error != -Errno::NOENT.raw_os_error())
                {
                    return Err(io::Error::from_raw_os_error(-error));
                }
            }
        }
        self.dump(query)
    }

    /// Every socket the kernel reports on the local port, filtered to the flow.
    pub fn dump(&self, query: Query) -> io::Result<Option<Socket>> {
        // A dual-stack socket with a v4-mapped address is only listed under IPv6.
        let mut families = vec![query.family];
        if query.family == AF_INET {
            families.push(AF_INET6);
        }
        for family in families {
            let Some(data) = request(family, query.protocol, query.source, None, true) else {
                continue;
            };
            let reply = self.exchange(&pack(
                SOCK_DIAG_BY_FAMILY,
                NLM_F_REQUEST | NLM_F_DUMP,
                0,
                &data,
            )?)?;
            if let Some(error) = reply.error {
                return Err(io::Error::from_raw_os_error(-error));
            }
            let mut query = query;
            query.family = family;
            if let Some(socket) = pick(&reply.sockets, &query) {
                return Ok(Some(socket));
            }
        }
        Ok(None)
    }
}

fn ends_reply(buffer: &[u8]) -> bool {
    let mut rest = buffer;
    while rest.len() >= 16 {
        let length = u32::from_ne_bytes([rest[0], rest[1], rest[2], rest[3]]) as usize;
        if length < 16 || length > rest.len() {
            return true;
        }
        let kind = u16::from_ne_bytes([rest[4], rest[5]]);
        let flags = u16::from_ne_bytes([rest[6], rest[7]]);
        // An exact lookup returns one non-multipart data message, without DONE.
        if kind == SOCK_DIAG_BY_FAMILY && flags & 2 == 0 {
            return true;
        }
        if kind == NLMSG_DONE {
            return true;
        }
        if kind == NLMSG_ERROR {
            // An error with a zero code acknowledges without ending a dump; with one it is the
            // failure `parse_reply` reports, and nothing more is coming.
            let payload = &rest[16..length];
            if payload.len() >= 4
                && i32::from_ne_bytes([payload[0], payload[1], payload[2], payload[3]]) != 0
            {
                return true;
            }
        }
        let aligned = length.next_multiple_of(4);
        if aligned > rest.len() {
            return false;
        }
        rest = &rest[aligned..];
    }
    false
}

/// The family and protocol a flow is looked up by. `None` for a source without an address
/// family, which an inbound never has.
pub fn query_of(
    protocol: Protocol,
    source: SocketAddr,
    destination: Option<SocketAddr>,
) -> Option<Query> {
    let family = family_of(source.ip());
    Some(Query {
        family,
        protocol: protocol.number(),
        source,
        destination,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::fd::AsRawFd;

    fn entry(
        family: u8,
        source: SocketAddr,
        destination: SocketAddr,
        uid: u32,
        inode: u32,
    ) -> Vec<u8> {
        let mut data = vec![0u8; MIN_RESPONSE];
        data[0] = family;
        data[4..6].copy_from_slice(&source.port().to_be_bytes());
        data[6..8].copy_from_slice(&destination.port().to_be_bytes());
        match (family, source.ip(), destination.ip()) {
            (AF_INET, IpAddr::V4(source), IpAddr::V4(destination)) => {
                data[8..12].copy_from_slice(&source.octets());
                data[24..28].copy_from_slice(&destination.octets());
            }
            (AF_INET6, source, destination) => {
                data[8..24].copy_from_slice(&ipv6_octets(source).unwrap());
                data[24..40].copy_from_slice(&ipv6_octets(destination).unwrap());
            }
            _ => unreachable!(),
        }
        data[64..68].copy_from_slice(&uid.to_ne_bytes());
        data[68..72].copy_from_slice(&inode.to_ne_bytes());
        data
    }

    fn message(kind: u16, payload: &[u8]) -> Vec<u8> {
        pack(kind, NLM_F_REQUEST, 0, payload).unwrap()
    }

    #[test]
    fn an_entry_carries_its_endpoints_and_owner() {
        let source = "10.0.0.1:5000".parse().unwrap();
        let destination = "10.0.0.2:443".parse().unwrap();
        let socket = parse_entry(&entry(AF_INET, source, destination, 1000, 42)).unwrap();
        assert_eq!(
            socket,
            Socket {
                source,
                destination,
                uid: 1000,
                inode: 42
            }
        );
    }

    #[test]
    fn the_request_names_the_flow_and_is_reversed_for_udp() {
        let source: SocketAddr = "10.0.0.1:5000".parse().unwrap();
        let destination: SocketAddr = "10.0.0.2:443".parse().unwrap();
        let tcp = request(AF_INET, IPPROTO_TCP, source, Some(destination), false).unwrap();
        assert_eq!(u16::from_be_bytes([tcp[8], tcp[9]]), 5000);
        assert_eq!(u16::from_be_bytes([tcp[10], tcp[11]]), 443);
        assert_eq!(&tcp[12..16], &[10, 0, 0, 1]);
        assert_eq!(&tcp[28..32], &[10, 0, 0, 2]);
        assert_eq!(&tcp[48..56], &[0xff; 8]);
        let udp = request(AF_INET, IPPROTO_UDP, source, Some(destination), false).unwrap();
        assert_eq!(
            u16::from_be_bytes([udp[8], udp[9]]),
            443,
            "`udp_dump_one` reads the endpoints reversed"
        );
        assert_eq!(u16::from_be_bytes([udp[10], udp[11]]), 5000);
    }

    #[test]
    fn a_dump_has_no_destination_and_every_state() {
        let source: SocketAddr = "10.0.0.1:5000".parse().unwrap();
        let data = request(AF_INET, IPPROTO_TCP, source, None, true).unwrap();
        assert_eq!(&data[4..8], &0xffff_ffffu32.to_ne_bytes());
        assert_eq!(&data[10..12], &[0, 0]);
    }

    #[test]
    fn ipv6_request_fits_the_kernel_socket_id() {
        let source: SocketAddr = "[2001:db8::1]:5000".parse().unwrap();
        let destination: SocketAddr = "[2001:db8::2]:443".parse().unwrap();
        let data = request(AF_INET6, IPPROTO_TCP, source, Some(destination), false).unwrap();
        assert_eq!(data.len(), 56);
        assert_eq!(&data[12..28], &ipv6_octets(source.ip()).unwrap());
        assert_eq!(&data[28..44], &ipv6_octets(destination.ip()).unwrap());
        assert_eq!(&data[44..48], &[0; 4]);
        assert_eq!(&data[48..56], &[0xff; 8]);
    }

    #[test]
    fn exact_data_reply_ends_without_done() {
        let source = "127.0.0.1:5000".parse().unwrap();
        let destination = "127.0.0.1:443".parse().unwrap();
        let mut data = message(
            SOCK_DIAG_BY_FAMILY,
            &entry(AF_INET, source, destination, 1, 42),
        );
        assert!(ends_reply(&data));
        data[6..8].copy_from_slice(&2u16.to_ne_bytes());
        assert!(!ends_reply(&data), "multipart data waits for DONE");
    }

    fn live_tcp(address: &str) {
        use std::net::{TcpListener, TcpStream};
        use std::os::unix::fs::MetadataExt;
        let listener = TcpListener::bind(address).unwrap();
        let client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let (_server, _) = listener.accept().unwrap();
        let owner = std::fs::metadata(format!("/proc/self/fd/{}", client.as_raw_fd())).unwrap();
        let query = query_of(
            Protocol::Tcp,
            client.local_addr().unwrap(),
            Some(client.peer_addr().unwrap()),
        )
        .unwrap();
        let result = Connection::open()
            .unwrap()
            .find(query)
            .unwrap()
            .expect("live TCP socket must be found");
        assert_eq!(result.source, client.local_addr().unwrap());
        assert_eq!(result.destination, client.peer_addr().unwrap());
        assert_eq!(u64::from(result.inode), owner.ino());
        assert_eq!(result.uid, owner.uid());
    }

    #[test]
    fn live_ipv4_tcp_lookup() {
        live_tcp("127.0.0.1:0");
    }

    #[test]
    fn live_ipv6_tcp_lookup() {
        live_tcp("[::1]:0");
    }

    #[test]
    fn live_unconnected_udp_uses_dump_after_exact_enoent() {
        use std::os::unix::fs::MetadataExt;
        for address in ["127.0.0.1:0", "[::1]:0"] {
            let socket = std::net::UdpSocket::bind(address).unwrap();
            let source = socket.local_addr().unwrap();
            let destination = SocketAddr::new(source.ip(), 443);
            let owner = std::fs::metadata(format!("/proc/self/fd/{}", socket.as_raw_fd())).unwrap();
            let result = Connection::open()
                .unwrap()
                .find(query_of(Protocol::Udp, source, Some(destination)).unwrap())
                .unwrap()
                .expect("bound UDP socket must be found by dump");
            assert_eq!(u64::from(result.inode), owner.ino());
        }
    }

    #[test]
    fn live_connected_udp_lookup() {
        use std::os::unix::fs::MetadataExt;
        for address in ["127.0.0.1:0", "[::1]:0"] {
            let peer = std::net::UdpSocket::bind(address).unwrap();
            let socket = std::net::UdpSocket::bind(address).unwrap();
            socket.connect(peer.local_addr().unwrap()).unwrap();
            let source = socket.local_addr().unwrap();
            let owner = std::fs::metadata(format!("/proc/self/fd/{}", socket.as_raw_fd())).unwrap();
            let result = Connection::open()
                .unwrap()
                .find(query_of(Protocol::Udp, source, Some(peer.local_addr().unwrap())).unwrap())
                .unwrap()
                .expect("connected UDP socket must be found");
            assert_eq!(result.source, source);
            assert_eq!(result.destination, peer.local_addr().unwrap());
            assert_eq!(u64::from(result.inode), owner.ino());
        }
    }

    #[test]
    fn a_reply_is_read_message_by_message() {
        let source: SocketAddr = "10.0.0.1:5000".parse().unwrap();
        let destination: SocketAddr = "10.0.0.2:443".parse().unwrap();
        let mut buffer = message(
            SOCK_DIAG_BY_FAMILY,
            &entry(AF_INET, source, destination, 7, 8),
        );
        buffer.extend_from_slice(&message(NLMSG_DONE, &[]));
        let reply = parse_reply(&buffer).unwrap();
        assert_eq!(reply.error, None);
        assert_eq!(reply.sockets.len(), 1);
        assert_eq!(reply.sockets[0].uid, 7);
    }

    #[test]
    fn a_refused_query_reports_its_errno() {
        // `-EPERM`: the kernel refused to describe the socket; the payload then echoes the
        // request, so it is longer than the errno.
        let mut payload = (-1i32).to_ne_bytes().to_vec();
        payload.extend_from_slice(&[0u8; 24]);
        let buffer = message(NLMSG_ERROR, &payload);
        let reply = parse_reply(&buffer).unwrap();
        assert_eq!(reply.error, Some(-1));
        assert!(reply.sockets.is_empty());
    }

    #[test]
    fn a_short_entry_is_skipped_not_trusted() {
        let mut buffer = message(SOCK_DIAG_BY_FAMILY, &[0u8; 40]);
        buffer.extend_from_slice(&message(NLMSG_DONE, &[]));
        assert_eq!(parse_reply(&buffer).unwrap().sockets.len(), 0);
    }

    #[test]
    fn a_dump_picks_the_exact_flow_over_a_wildcard_one() {
        let source: SocketAddr = "10.0.0.1:5000".parse().unwrap();
        let destination: SocketAddr = "10.0.0.2:443".parse().unwrap();
        let wildcard: SocketAddr = "0.0.0.0:5000".parse().unwrap();
        let sockets = [
            Socket {
                source: wildcard,
                destination: "0.0.0.0:0".parse().unwrap(),
                uid: 1,
                inode: 1,
            },
            Socket {
                source,
                destination,
                uid: 2,
                inode: 2,
            },
        ];
        let query = Query {
            family: AF_INET,
            protocol: IPPROTO_TCP,
            source,
            destination: Some(destination),
        };
        assert_eq!(pick(&sockets, &query).unwrap().inode, 2);
        // A socket on the port but another destination: the kernel's dump has no destination
        // filter, so `pick` falls back to the one holding the local address.
        let other: SocketAddr = "10.0.0.9:443".parse().unwrap();
        let query = Query {
            family: AF_INET,
            protocol: IPPROTO_TCP,
            source,
            destination: Some(other),
        };
        assert_eq!(
            pick(&sockets, &query).unwrap().inode,
            2,
            "the local address wins over the wildcard one"
        );
        let far: SocketAddr = "10.0.0.7:5000".parse().unwrap();
        let query = Query {
            family: AF_INET,
            protocol: IPPROTO_TCP,
            source: far,
            destination: Some(other),
        };
        assert_eq!(
            pick(&sockets, &query).unwrap().inode,
            1,
            "another local address still sees the wildcard one"
        );
    }

    #[test]
    fn a_dual_stack_socket_matches_an_ipv4_flow() {
        let source: SocketAddr = "10.0.0.1:5000".parse().unwrap();
        let mapped: SocketAddr = "[::ffff:10.0.0.1]:5000".parse().unwrap();
        let sockets = [Socket {
            source: mapped,
            destination: "[::]:0".parse().unwrap(),
            uid: 3,
            inode: 3,
        }];
        let query = Query {
            family: AF_INET6,
            protocol: IPPROTO_UDP,
            source,
            destination: None,
        };
        assert_eq!(pick(&sockets, &query).unwrap().inode, 3);
        assert_eq!(unmap(mapped), source);
    }

    #[test]
    fn the_query_takes_the_source_family() {
        let query = query_of(Protocol::Udp, "192.0.2.1:9".parse().unwrap(), None).unwrap();
        assert_eq!(query.family, AF_INET);
        assert_eq!(query.protocol, IPPROTO_UDP);
        let query = query_of(Protocol::Tcp, "[2001:db8::1]:9".parse().unwrap(), None).unwrap();
        assert_eq!(query.family, AF_INET6);
        assert_eq!(query.protocol, IPPROTO_TCP);
    }
}
