//! The host's WAN: the interfaces the main table's default routes leave by, per family, with
//! their addresses, and a socket that wakes when links, addresses or routes change.
//!
//! A router may have several WANs, and IPv4 and IPv6 may leave by different ones (PPPoE for IPv4,
//! a DHCPv6 uplink for IPv6), so each family is answered on its own.

use std::io;
use std::net::IpAddr;
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, OwnedFd, RawFd};

use nix::sys::socket::{
    AddressFamily, MsgFlags, NetlinkAddr, SockFlag, SockProtocol, SockType, bind, recv,
};

use crate::netlink::{self, Link, Route};

/// One family's way out: the interface a default route leaves by and its addresses of that family.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Wan {
    pub v6: bool,
    pub index: u32,
    pub name: String,
    /// Link-local addresses are left out: nothing outside the link reaches them.
    pub addresses: Vec<IpAddr>,
}

impl Wan {
    /// Whether an address of this WAN is one the internet cannot reach as it is: behind NAT or
    /// carrier-grade NAT, so a client given it must be on the same network.
    pub fn is_private(&self) -> bool {
        self.addresses.iter().all(|address| is_private(*address))
    }
}

/// RFC 1918, RFC 6598 (CGNAT), loopback, link-local, unique-local IPv6, unspecified.
pub fn is_private(address: IpAddr) -> bool {
    match address {
        IpAddr::V4(v4) => {
            let [a, b, ..] = v4.octets();
            v4.is_private()
                || v4.is_loopback()
                || v4.is_link_local()
                || v4.is_unspecified()
                || (a == 100 && (64..128).contains(&b))
        }
        IpAddr::V6(v6) => {
            let first = v6.segments()[0];
            v6.is_loopback()
                || v6.is_unspecified()
                || first & 0xfe00 == 0xfc00
                || first & 0xffc0 == 0xfe80
        }
    }
}

/// The WANs the tables describe: each interface a default route of the main table leaves by,
/// once per family, in metric order.
pub fn from_tables(links: &[Link], routes: &[Route], addresses: &[(u32, IpAddr)]) -> Vec<Wan> {
    let mut defaults: Vec<&Route> = routes
        .iter()
        .filter(|route| netlink::is_default_route(route))
        .collect();
    defaults.sort_by_key(|route| (route.family, route.priority.unwrap_or(0)));
    let mut wans: Vec<Wan> = Vec::new();
    for route in defaults {
        let Some(index) = route.interface_index else {
            continue;
        };
        let v6 = route.family == 10;
        if wans.iter().any(|wan| wan.v6 == v6 && wan.index == index) {
            continue;
        }
        let Some(link) = links.iter().find(|link| link.index == index) else {
            continue;
        };
        let addresses = addresses
            .iter()
            .filter(|(owner, address)| {
                *owner == index
                    && address.is_ipv6() == v6
                    && !matches!(address, IpAddr::V6(v6) if v6.is_unicast_link_local())
            })
            .map(|(_, address)| *address)
            .collect();
        wans.push(Wan {
            v6,
            index,
            name: link.name.clone(),
            addresses,
        });
    }
    wans
}

/// The host's WANs now.
pub fn read() -> io::Result<Vec<Wan>> {
    Ok(from_tables(
        &netlink::links()?,
        &netlink::routes()?,
        &netlink::indexed_addresses()?,
    ))
}

const RTMGRP_LINK: u32 = 0x1;
const RTMGRP_IPV4_IFADDR: u32 = 0x10;
const RTMGRP_IPV4_ROUTE: u32 = 0x40;
const RTMGRP_IPV6_IFADDR: u32 = 0x100;
const RTMGRP_IPV6_ROUTE: u32 = 0x400;

/// A non-blocking rtnetlink socket subscribed to link, address and route changes. It says only
/// that something changed: the reader reads the tables again, as an overflow loses messages anyway.
pub struct Monitor {
    socket: OwnedFd,
}

impl Monitor {
    pub fn open() -> io::Result<Monitor> {
        let socket = nix::sys::socket::socket(
            AddressFamily::Netlink,
            SockType::Datagram,
            SockFlag::SOCK_CLOEXEC | SockFlag::SOCK_NONBLOCK,
            SockProtocol::NetlinkRoute,
        )?;
        let groups = RTMGRP_LINK
            | RTMGRP_IPV4_IFADDR
            | RTMGRP_IPV4_ROUTE
            | RTMGRP_IPV6_IFADDR
            | RTMGRP_IPV6_ROUTE;
        bind(socket.as_raw_fd(), &NetlinkAddr::new(0, groups))?;
        Ok(Monitor { socket })
    }

    /// Reads what is queued; whether anything was, or the queue overflowed (`ENOBUFS`), which
    /// is a change too.
    pub fn drain(&self) -> io::Result<bool> {
        let mut buffer = [0u8; 8192];
        let mut changed = false;
        loop {
            match recv(self.socket.as_raw_fd(), &mut buffer, MsgFlags::empty()) {
                Ok(0) => return Ok(changed),
                Ok(_) | Err(nix::errno::Errno::ENOBUFS) => changed = true,
                Err(nix::errno::Errno::EAGAIN) => return Ok(changed),
                Err(nix::errno::Errno::EINTR) => {}
                Err(error) => return Err(error.into()),
            }
        }
    }
}

impl AsFd for Monitor {
    fn as_fd(&self) -> BorrowedFd<'_> {
        self.socket.as_fd()
    }
}

impl AsRawFd for Monitor {
    fn as_raw_fd(&self) -> RawFd {
        self.socket.as_raw_fd()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn link(index: u32, name: &str) -> Link {
        Link {
            index,
            name: name.into(),
            up: true,
        }
    }

    fn default(family: u8, index: u32, priority: u32) -> Route {
        Route {
            family,
            destination_length: 0,
            table: 254,
            interface_index: Some(index),
            priority: Some(priority),
            gateway: None,
            has_destination: false,
        }
    }

    #[test]
    fn each_family_has_its_wans_in_metric_order() {
        let links = [link(2, "eth0"), link(3, "pppoe-wan"), link(4, "br-lan")];
        let routes = [
            default(2, 2, 20),
            default(2, 3, 10),
            default(10, 2, 1024),
            Route {
                destination_length: 24,
                ..default(2, 4, 0)
            },
            Route {
                table: 100,
                ..default(2, 4, 0)
            },
        ];
        let addresses = [
            (2, "192.168.1.10".parse().unwrap()),
            (3, "203.0.113.7".parse().unwrap()),
            (2, "fe80::1".parse().unwrap()),
            (2, "2001:db8::10".parse().unwrap()),
            (4, "192.168.2.1".parse().unwrap()),
        ];
        let wans = from_tables(&links, &routes, &addresses);
        let summary: Vec<(bool, &str, Vec<String>)> = wans
            .iter()
            .map(|wan| {
                (
                    wan.v6,
                    wan.name.as_str(),
                    wan.addresses.iter().map(ToString::to_string).collect(),
                )
            })
            .collect();
        assert_eq!(
            summary,
            [
                (false, "pppoe-wan", vec!["203.0.113.7".to_string()]),
                (false, "eth0", vec!["192.168.1.10".to_string()]),
                (true, "eth0", vec!["2001:db8::10".to_string()]),
            ]
        );
        assert!(!wans[0].is_private());
        assert!(wans[1].is_private());
    }

    #[test]
    fn private_covers_nat_and_cgnat() {
        for address in [
            "10.1.2.3",
            "172.16.0.1",
            "192.168.0.1",
            "100.64.0.1",
            "100.127.255.254",
            "127.0.0.1",
            "169.254.1.1",
            "fd00::1",
            "fe80::1",
            "::1",
        ] {
            assert!(is_private(address.parse().unwrap()), "{address}");
        }
        for address in ["100.128.0.1", "8.8.8.8", "2001:db8::1", "2a00::1"] {
            assert!(!is_private(address.parse().unwrap()), "{address}");
        }
    }
}
