//! The TUN device of an endpoint: one queue per shard, with the offloads that let the kernel hand
//! over and take whole TCP and UDP super-packets.

use std::io;
use std::net::IpAddr;
use std::os::fd::{AsFd, OwnedFd};

use ours_tun_sys::{
    IFF_MULTI_QUEUE, IFF_NO_PI, IFF_TUN, IFF_VNET_HDR, TUN_F_CSUM, TUN_F_TSO_ECN, TUN_F_TSO4,
    TUN_F_TSO6, TUN_F_USO4, TUN_F_USO6,
};
use ours_wireguard::offload::VNET_HDR_LEN;

const FLAGS: i16 = IFF_TUN | IFF_NO_PI | IFF_VNET_HDR | IFF_MULTI_QUEUE;

/// The offloads asked for, best first: UDP segmentation needs Linux 6.2.
const OFFLOADS: &[u32] = &[
    TUN_F_CSUM | TUN_F_TSO4 | TUN_F_TSO6 | TUN_F_TSO_ECN | TUN_F_USO4 | TUN_F_USO6,
    TUN_F_CSUM | TUN_F_TSO4 | TUN_F_TSO6 | TUN_F_TSO_ECN,
    0,
];

pub struct Device {
    pub name: String,
    pub offloads: u32,
}

fn prepare(fd: &OwnedFd, offloads: &[u32]) -> io::Result<u32> {
    ours_tun_sys::set_vnet_hdr_size(fd.as_fd(), VNET_HDR_LEN as i32)?;
    let mut last = None;
    for &flags in offloads {
        match ours_tun_sys::set_offload(fd.as_fd(), flags) {
            Ok(()) => return Ok(flags),
            Err(error) => last = Some(error),
        }
    }
    Err(last.unwrap_or_else(|| io::Error::other("no offloads to try")))
}

/// The metric of the routes to the peers' allowed IPs: below every route a system sets itself, so
/// they only answer for what nothing else routes.
const ROUTE_METRIC: u32 = 0x7fff_0000;
const MAIN_TABLE: u32 = 254;

/// Creates the device with its first queue, gives it its addresses and MTU, brings it up and
/// routes the peers' allowed IPs to it.
pub fn create(
    name: &str,
    mtu: u32,
    addresses: &[(IpAddr, u8)],
    routes: &[(IpAddr, u8)],
) -> io::Result<(OwnedFd, Device)> {
    let (fd, name) = ours_tun_sys::open(name, FLAGS).map_err(|error| {
        ours_net_sys::needs(
            error,
            format_args!("create TUN device {name}"),
            "requires CAP_NET_ADMIN",
        )
    })?;
    let offloads = prepare(&fd, OFFLOADS)?;
    let index = ours_net_info::link::index(&name)?;
    for (address, prefix) in addresses {
        ours_net_info::link::add_address(index, *address, *prefix)?;
    }
    ours_net_info::link::set_up(index, Some(mtu))?;
    // Replies through the device come from the peers' allowed IPs: without a route back through
    // it, loose reverse-path filtering drops them, and an IPv6 socket bound to the device finds
    // no route to dial with.
    for (address, prefix) in routes {
        ours_net_info::link::add_route(index, *address, *prefix, MAIN_TABLE, ROUTE_METRIC)?;
    }
    let _ = std::fs::write(format!("/proc/sys/net/ipv4/conf/{name}/rp_filter"), "0");
    // A connection to one of this host's own addresses gets its replies through the device from
    // that address, which the kernel drops as martian unless the device accepts local sources.
    let _ = std::fs::write(format!("/proc/sys/net/ipv4/conf/{name}/accept_local"), "1");
    Ok((fd, Device { name, offloads }))
}

/// Another queue of the device, with the offloads its first one got.
pub fn queue(device: &Device) -> io::Result<OwnedFd> {
    let (fd, _) = ours_tun_sys::open(&device.name, FLAGS)?;
    prepare(&fd, &[device.offloads])?;
    Ok(fd)
}
