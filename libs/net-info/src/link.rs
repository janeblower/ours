//! Creating an interface and bringing it up with its addresses and routes over rtnetlink, as
//! `ip link add`, `ip link set up`, `ip address add` and `ip route add` do: for interfaces the
//! process creates itself.

use crate::netlink::{
    IFA_ADDRESS, IFA_LOCAL, IFF_UP, IFLA_IFNAME, RTA_DST, RTA_OIF, RTA_PRIORITY, RTA_TABLE,
    RTM_DELROUTE, RTM_NEWADDR, RTM_NEWLINK, RTM_NEWROUTE, RTPROT_BOOT,
};
use crate::request::{EEXIST, ENOENT, ESRCH};
use std::io;
use std::net::IpAddr;

use crate::request::{
    Attributes, Message, NLM_F_ACK, NLM_F_CREATE, NLM_F_EXCL, NLM_F_REPLACE, Socket,
};

const RTM_DELLINK: u16 = 17;
const RTM_DELADDR: u16 = 21;
const IFLA_MTU: u16 = 4;
const IFLA_LINKINFO: u16 = 18;
const IFLA_INFO_KIND: u16 = 1;
const IFA_F_NODAD: u8 = 0x02;
const RT_SCOPE_UNIVERSE: u8 = 0;
const RT_SCOPE_LINK: u8 = 253;
const RTN_UNICAST: u8 = 1;
const ENODEV: i32 = 19;
const EADDRNOTAVAIL: i32 = 99;

fn transact(message: Message) -> io::Result<()> {
    Socket::open(crate::request::ROUTE)?
        .transact(&[message])
        .map_err(|error| match error.kind() {
            io::ErrorKind::PermissionDenied => io::Error::new(
                error.kind(),
                format!("{error}; changing interfaces requires CAP_NET_ADMIN"),
            ),
            _ => error,
        })
}

fn exists(error: &io::Error) -> bool {
    crate::request::errno(error) == Some(EEXIST)
}

/// What a delete finds already gone.
fn gone(error: &io::Error) -> bool {
    matches!(
        crate::request::errno(error),
        Some(ENOENT | ESRCH | ENODEV | EADDRNOTAVAIL)
    )
}

fn family(address: IpAddr) -> u8 {
    if address.is_ipv4() {
        crate::policy::AF_INET
    } else {
        crate::policy::AF_INET6
    }
}

fn octets(address: IpAddr) -> Vec<u8> {
    match address {
        IpAddr::V4(v4) => v4.octets().to_vec(),
        IpAddr::V6(v6) => v6.octets().to_vec(),
    }
}

/// The index of the interface `name`.
pub fn index(name: &str) -> io::Result<u32> {
    crate::netlink::links()?
        .into_iter()
        .find(|link| link.name == name)
        .map(|link| link.index)
        .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, format!("no interface `{name}`")))
}

/// The index of interface `name` and its kind (`ip -d link`'s `wireguard`, `veth`...), if it
/// exists.
pub fn kind(name: &str) -> io::Result<Option<(u32, Option<String>)>> {
    let replies = crate::netlink::dump(crate::netlink::RTM_GETLINK, &[0u8; 16])?;
    Ok(replies
        .iter()
        .filter(|reply| reply.kind == RTM_NEWLINK)
        .find_map(|reply| {
            let link =
                crate::netlink::parse_link(&reply.payload).filter(|link| link.name == name)?;
            Some((link.index, link_kind(&reply.payload)))
        }))
}

fn link_kind(payload: &[u8]) -> Option<String> {
    let attributes = crate::netlink::attributes(payload.get(16..)?);
    let info = attributes
        .iter()
        .find(|(kind, _)| kind & 0x3fff == IFLA_LINKINFO)?
        .1;
    let kind = crate::netlink::attributes(info)
        .into_iter()
        .find(|(kind, _)| kind & 0x3fff == IFLA_INFO_KIND)?
        .1;
    std::str::from_utf8(kind)
        .ok()
        .map(|kind| kind.trim_end_matches('\0').to_string())
}

fn add_link_message(name: &str, kind: &str) -> Message {
    let mut attributes = Attributes::after(&[0u8; 16]);
    attributes
        .string(IFLA_IFNAME, name)
        .nest(IFLA_LINKINFO, |info| {
            info.string(IFLA_INFO_KIND, kind);
        });
    Message {
        kind: RTM_NEWLINK,
        flags: NLM_F_CREATE | NLM_F_EXCL | NLM_F_ACK,
        payload: attributes.into_bytes(),
    }
}

/// `ip link add <name> type <kind>`: the kernel loads the module of the kind if it can.
pub fn add(name: &str, kind: &str) -> io::Result<u32> {
    transact(add_link_message(name, kind))?;
    index(name)
}

fn delete_link_message(index: u32) -> Message {
    let mut header = [0u8; 16];
    header[4..8].copy_from_slice(&index.to_ne_bytes());
    Message {
        kind: RTM_DELLINK,
        flags: NLM_F_ACK,
        payload: header.to_vec(),
    }
}

/// `ip link del <index>`; an interface already gone is no error.
pub fn delete(index: u32) -> io::Result<()> {
    match transact(delete_link_message(index)) {
        Err(error) if gone(&error) => Ok(()),
        result => result,
    }
}

fn link_message(index: u32, mtu: Option<u32>) -> Message {
    let mut header = [0u8; 16];
    header[4..8].copy_from_slice(&index.to_ne_bytes());
    header[8..12].copy_from_slice(&IFF_UP.to_ne_bytes());
    header[12..16].copy_from_slice(&IFF_UP.to_ne_bytes());
    let mut attributes = Attributes::after(&header);
    if let Some(mtu) = mtu {
        attributes.u32(IFLA_MTU, mtu);
    }
    Message {
        kind: RTM_NEWLINK,
        flags: NLM_F_ACK,
        payload: attributes.into_bytes(),
    }
}

/// `ip link set <index> up [mtu <mtu>]`.
pub fn set_up(index: u32, mtu: Option<u32>) -> io::Result<()> {
    transact(link_message(index, mtu))
}

/// `ip address del <address>/<prefix> dev <index>`; one already gone is no error.
pub fn delete_address(index: u32, address: IpAddr, prefix: u8) -> io::Result<()> {
    let mut message = address_message(index, address, prefix);
    message.kind = RTM_DELADDR;
    message.flags = NLM_F_ACK;
    match transact(message) {
        Err(error) if gone(&error) => Ok(()),
        result => result,
    }
}

fn address_message(index: u32, address: IpAddr, prefix: u8) -> Message {
    let flags = if address.is_ipv6() { IFA_F_NODAD } else { 0 };
    let mut header = vec![family(address), prefix, flags, RT_SCOPE_UNIVERSE];
    header.extend_from_slice(&index.to_ne_bytes());
    let mut attributes = Attributes::after(&header);
    attributes
        .bytes(IFA_LOCAL, &octets(address))
        .bytes(IFA_ADDRESS, &octets(address));
    Message {
        kind: RTM_NEWADDR,
        flags: NLM_F_CREATE | NLM_F_REPLACE | NLM_F_ACK,
        payload: attributes.into_bytes(),
    }
}

/// `ip address replace <address>/<prefix> dev <index>`; IPv6 skips duplicate address detection,
/// so the address can be bound at once.
pub fn add_address(index: u32, address: IpAddr, prefix: u8) -> io::Result<()> {
    transact(address_message(index, address, prefix))
}

fn route_message(index: u32, destination: IpAddr, prefix: u8, table: u32, metric: u32) -> Message {
    let short_table = u8::try_from(table).unwrap_or(0);
    let header = [
        family(destination),
        prefix,
        0,
        0,
        short_table,
        RTPROT_BOOT,
        RT_SCOPE_LINK,
        RTN_UNICAST,
        0,
        0,
        0,
        0,
    ];
    let mut attributes = Attributes::after(&header);
    attributes
        .bytes(RTA_DST, &octets(destination))
        .u32(RTA_OIF, index)
        .u32(RTA_TABLE, table)
        .u32(RTA_PRIORITY, metric);
    Message {
        kind: RTM_NEWROUTE,
        flags: NLM_F_CREATE | NLM_F_EXCL | NLM_F_ACK,
        payload: attributes.into_bytes(),
    }
}

/// `ip route add <destination>/<prefix> dev <index> table <table> metric <metric>`; a route
/// already there is left as it is.
pub fn add_route(
    index: u32,
    destination: IpAddr,
    prefix: u8,
    table: u32,
    metric: u32,
) -> io::Result<()> {
    match transact(route_message(index, destination, prefix, table, metric)) {
        Err(error) if exists(&error) => Ok(()),
        result => result,
    }
}

/// `ip route del <destination>/<prefix> dev <index> table <table> metric <metric>`; one
/// already gone is no error.
pub fn delete_route(
    index: u32,
    destination: IpAddr,
    prefix: u8,
    table: u32,
    metric: u32,
) -> io::Result<()> {
    let mut message = route_message(index, destination, prefix, table, metric);
    message.kind = RTM_DELROUTE;
    message.flags = NLM_F_ACK;
    match transact(message) {
        Err(error) if gone(&error) => Ok(()),
        result => result,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_refused_change_names_the_capability() {
        let status = std::fs::read_to_string("/proc/self/status").unwrap();
        let caps = status
            .lines()
            .find_map(|line| line.strip_prefix("CapEff:"))
            .unwrap();
        if u64::from_str_radix(caps.trim(), 16).unwrap() != 0 {
            return;
        }
        let error = set_up(index("lo").unwrap(), None).unwrap_err();
        assert!(
            error
                .to_string()
                .ends_with("; changing interfaces requires CAP_NET_ADMIN"),
            "{error}"
        );
    }

    #[test]
    fn messages_are_written_as_ip_writes_them() {
        let link = link_message(7, Some(1420));
        assert_eq!(&link.payload[4..8], &7u32.to_ne_bytes());
        assert_eq!(link.payload.len(), 16 + 8);
        let address = address_message(7, "10.0.0.1".parse().unwrap(), 24);
        assert_eq!(&address.payload[..4], &[2, 24, 0, 0]);
        assert_eq!(address.payload.len(), 8 + 2 * 8);
        let route = route_message(7, "fd00::".parse().unwrap(), 64, 254, 100);
        assert_eq!(&route.payload[..8], &[10, 64, 0, 0, 254, 3, 253, 1]);
    }

    #[test]
    fn a_link_is_added_with_its_kind() {
        let message = add_link_message("wg0", "wireguard");
        assert_eq!(message.flags, NLM_F_CREATE | NLM_F_EXCL | NLM_F_ACK);
        let mut want = vec![0u8; 16];
        let ne = |halves: &[u16]| {
            halves
                .iter()
                .flat_map(|half| half.to_ne_bytes())
                .collect::<Vec<_>>()
        };
        want.extend(ne(&[8, 3]));
        want.extend(b"wg0\0");
        want.extend(ne(&[20, 0x8012, 14, 1]));
        want.extend(b"wireguard\0\0\0");
        assert_eq!(message.payload, want);
        assert_eq!(link_kind(&message.payload).as_deref(), Some("wireguard"));
        assert_eq!(&delete_link_message(9).payload[4..8], &9u32.to_ne_bytes());
    }
}
