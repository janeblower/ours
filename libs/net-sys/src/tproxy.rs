//! Sockets for transparent proxying (`IP_TRANSPARENT`).
//!
//! nftables `tproxy` delivers connections and packets addressed elsewhere to a local socket. An
//! accepted TCP connection keeps the original destination as its local address; a UDP packet
//! carries it in an `IP_ORIGDSTADDR` control message. Replies go out from a socket bound to the
//! original destination, so the client sees them come from where it sent its packets.

use std::io;
use std::io::IoSliceMut;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6};
use std::os::fd::{AsFd, AsRawFd, OwnedFd};

use nix::libc;
use nix::sys::socket::{
    ControlMessageOwned, MsgFlags, SockaddrStorage, recvmsg, setsockopt, sockopt,
};
use socket2::{Protocol, Socket, Type};
use tokio::io::Interest;
use tokio::net::{TcpListener, UdpSocket};

use crate::{SocketOptions, TcpRole, bind_listener, new_socket, new_tcp_socket};

/// Lets the socket accept traffic for, and send from, addresses that are not local. A dual-stack
/// socket needs the IPv4 option as well, for the IPv4 traffic it gets.
fn set_transparent(socket: &Socket, addr: SocketAddr) -> io::Result<()> {
    let transparent = if addr.is_ipv6() {
        let _ = socket.set_ip_transparent_v4(true);
        socket.set_ip_transparent_v6(true)
    } else {
        socket.set_ip_transparent_v4(true)
    };
    transparent.map_err(|error| {
        crate::needs(
            error,
            format_args!("set IP_TRANSPARENT on {addr}"),
            "requires CAP_NET_ADMIN or CAP_NET_RAW",
        )
    })?;
    if addr.is_ipv6() {
        socket.set_only_v6(false)?;
    }
    Ok(())
}

pub fn tcp_listener(addr: SocketAddr, options: &SocketOptions) -> io::Result<TcpListener> {
    let socket = new_tcp_socket(addr, options, TcpRole::Listen)?;
    set_transparent(&socket, addr)?;
    socket.set_reuse_address(true)?;
    bind_listener(&socket, addr)?;
    socket.listen(1024)?;
    TcpListener::from_std(socket.into())
}

pub fn udp_socket(addr: SocketAddr, options: &SocketOptions) -> io::Result<UdpSocket> {
    let socket = new_socket(addr, Type::DGRAM, Protocol::UDP, options, None)?;
    set_transparent(&socket, addr)?;
    socket.set_reuse_address(true)?;
    setsockopt(&socket, sockopt::Ipv4OrigDstAddr, &true)
        .or_else(|error| if addr.is_ipv6() { Ok(()) } else { Err(error) })?;
    if addr.is_ipv6() {
        setsockopt(&socket, sockopt::Ipv6OrigDstAddr, &true)?;
    }
    bind_listener(&socket, addr)?;
    UdpSocket::from_std(socket.into())
}

/// The same, keeping the socket's handle, so a reload can start the successor inbound on it
/// before this one lets go.
pub fn tcp_listener_handed(
    addr: SocketAddr,
    options: &SocketOptions,
) -> io::Result<(TcpListener, OwnedFd)> {
    let socket = crate::listening(options, move |options| {
        let socket = new_tcp_socket(addr, options, TcpRole::Listen)?;
        set_transparent(&socket, addr)?;
        socket.set_reuse_address(true)?;
        bind_listener(&socket, addr)?;
        socket.listen(1024)?;
        Ok(socket)
    })?;
    let handle = owned_fd(&socket)?;
    Ok((TcpListener::from_std(socket.into())?, handle))
}

/// A listening socket on the handle another inbound kept open: its accept queue and flags are
/// shared, so the connections its holder took are not lost, and the kernel wakes both owners
/// until the holder lets go.
pub fn inherited_tcp_listener(handle: &OwnedFd) -> io::Result<TcpListener> {
    let socket = Socket::from(std::net::TcpListener::from(handle.try_clone()?));
    socket.set_nonblocking(true)?;
    TcpListener::from_std(socket.into())
}

/// A UDP socket the caller gives the handle of, as `tcp_listener_handed` does for TCP.
pub fn udp_socket_handed(
    addr: SocketAddr,
    options: &SocketOptions,
) -> io::Result<(UdpSocket, OwnedFd)> {
    let socket = crate::listening(options, move |options| {
        let socket = new_socket(addr, Type::DGRAM, Protocol::UDP, options, None)?;
        set_transparent(&socket, addr)?;
        socket.set_reuse_address(true)?;
        setsockopt(&socket, sockopt::Ipv4OrigDstAddr, &true)
            .or_else(|error| if addr.is_ipv6() { Ok(()) } else { Err(error) })?;
        if addr.is_ipv6() {
            setsockopt(&socket, sockopt::Ipv6OrigDstAddr, &true)?;
        }
        bind_listener(&socket, addr)?;
        Ok(socket)
    })?;
    let handle = owned_fd(&socket)?;
    Ok((UdpSocket::from_std(socket.into())?, handle))
}

/// The same for the socket an inbound receives packets on: packets already queued arrive to
/// whichever inbound reads next, and none are dropped by the handover.
pub fn inherited_udp_socket(handle: &OwnedFd) -> io::Result<UdpSocket> {
    let socket = Socket::from(std::net::UdpSocket::from(handle.try_clone()?));
    socket.set_nonblocking(true)?;
    UdpSocket::from_std(socket.into())
}

fn owned_fd<F: AsFd>(socket: &F) -> io::Result<OwnedFd> {
    socket.as_fd().try_clone_to_owned()
}

/// Receives a packet without waiting: its length, source and original destination.
pub fn try_recv(socket: &UdpSocket, buf: &mut [u8]) -> io::Result<(usize, SocketAddr, SocketAddr)> {
    socket.try_io(Interest::READABLE, || {
        let mut iov = [IoSliceMut::new(buf)];
        let mut control = nix::cmsg_space!(libc::sockaddr_in6);
        let message = recvmsg::<SockaddrStorage>(
            socket.as_raw_fd(),
            &mut iov,
            Some(&mut control),
            MsgFlags::empty(),
        )?;
        let source = message
            .address
            .as_ref()
            .and_then(socket_addr)
            .ok_or_else(|| io::Error::other("packet without a source"))?;
        let mut destination = None;
        for control in message.cmsgs()? {
            match control {
                ControlMessageOwned::Ipv4OrigDstAddr(addr) => {
                    destination = Some(from_sockaddr_in(&addr))
                }
                ControlMessageOwned::Ipv6OrigDstAddr(addr) => {
                    destination = Some(from_sockaddr_in6(&addr))
                }
                _ => {}
            }
        }
        let destination = destination
            .ok_or_else(|| io::Error::other("packet without its original destination"))?;
        Ok((message.bytes, source, destination))
    })
}

/// A socket that sends from `from`, which need not be a local address.
pub fn reply_socket(from: SocketAddr, options: &SocketOptions) -> io::Result<std::net::UdpSocket> {
    // In a namespace each reply socket costs a thread that enters it; only such inbounds pay.
    crate::listening(options, move |options| {
        let socket = new_socket(from, Type::DGRAM, Protocol::UDP, options, None)?;
        set_transparent(&socket, from)?;
        socket.set_reuse_address(true)?;
        socket.bind(&from.into())?;
        Ok(socket.into())
    })
}

fn socket_addr(addr: &SockaddrStorage) -> Option<SocketAddr> {
    if let Some(v4) = addr.as_sockaddr_in() {
        return Some(SocketAddrV4::from(*v4).into());
    }
    addr.as_sockaddr_in6()
        .map(|v6| SocketAddrV6::from(*v6).into())
}

pub(crate) fn from_sockaddr_in(addr: &libc::sockaddr_in) -> SocketAddr {
    SocketAddrV4::new(
        Ipv4Addr::from(u32::from_be(addr.sin_addr.s_addr)),
        u16::from_be(addr.sin_port),
    )
    .into()
}

pub(crate) fn from_sockaddr_in6(addr: &libc::sockaddr_in6) -> SocketAddr {
    SocketAddrV6::new(
        Ipv6Addr::from(addr.sin6_addr.s6_addr),
        u16::from_be(addr.sin6_port),
        u32::from_be(addr.sin6_flowinfo),
        addr.sin6_scope_id,
    )
    .into()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn original_destinations_come_out_in_host_order() {
        let mut v4: libc::sockaddr_in = libc::sockaddr_in {
            sin_family: libc::AF_INET as libc::sa_family_t,
            sin_port: 8080u16.to_be(),
            sin_addr: libc::in_addr {
                s_addr: u32::from(Ipv4Addr::new(203, 0, 113, 10)).to_be(),
            },
            sin_zero: [0; 8],
        };
        assert_eq!(from_sockaddr_in(&v4), "203.0.113.10:8080".parse().unwrap());
        v4.sin_port = 53u16.to_be();
        assert_eq!(from_sockaddr_in(&v4).port(), 53);

        let v6 = libc::sockaddr_in6 {
            sin6_family: libc::AF_INET6 as libc::sa_family_t,
            sin6_port: 443u16.to_be(),
            sin6_flowinfo: 0,
            sin6_addr: libc::in6_addr {
                s6_addr: "2001:db8::1".parse::<Ipv6Addr>().unwrap().octets(),
            },
            sin6_scope_id: 0,
        };
        assert_eq!(from_sockaddr_in6(&v6), "[2001:db8::1]:443".parse().unwrap());
    }
}
