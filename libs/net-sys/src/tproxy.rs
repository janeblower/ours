//! Sockets for transparent proxying (`IP_TRANSPARENT`).
//!
//! nftables `tproxy` delivers connections and packets addressed elsewhere to a local socket. An
//! accepted TCP connection keeps the original destination as its local address; a UDP packet
//! carries it in an `IP_ORIGDSTADDR` control message. Replies go out from a socket bound to the
//! original destination, so the client sees them come from where it sent its packets.

use std::io;
use std::net::SocketAddr;
use std::os::fd::{AsFd, OwnedFd};

use socket2::{Protocol, Socket, Type};
use tokio::io::Interest;
use tokio::net::{TcpListener, UdpSocket};

use crate::{SocketOptions, TcpRole, bind_listener, new_socket, new_tcp_socket, set_int};
use ours_sys::cmsg;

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

/// Asks for the original destination of every packet; a dual-stack socket also of IPv4 ones,
/// where the kernel allows it.
fn receive_original_destination(socket: &Socket, addr: SocketAddr) -> io::Result<()> {
    set_int(socket, libc::IPPROTO_IP, libc::IP_RECVORIGDSTADDR, 1)
        .or_else(|error| if addr.is_ipv6() { Ok(()) } else { Err(error) })?;
    if addr.is_ipv6() {
        set_int(socket, libc::IPPROTO_IPV6, libc::IPV6_RECVORIGDSTADDR, 1)?;
    }
    Ok(())
}

/// A transparent TCP listener, with the socket's handle kept, so a reload can start the
/// successor inbound on it before this one lets go.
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
        receive_original_destination(&socket, addr)?;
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
        let mut control = ours_sys::Control::<{ cmsg::space(28) }>::default();
        let message = ours_sys::recvmsg(socket, buf, &mut control, 0)?;
        let source = message
            .source
            .ok_or_else(|| io::Error::other("packet without a source"))?;
        let destination = cmsg::messages(&control.0[..message.control_len])
            .filter(|&(level, kind, _)| {
                matches!(
                    (level, kind),
                    (libc::IPPROTO_IP, libc::IP_ORIGDSTADDR)
                        | (libc::IPPROTO_IPV6, libc::IPV6_ORIGDSTADDR)
                )
            })
            .filter_map(|(_, _, data)| ours_sys::socket_addr(data))
            .last()
            .ok_or_else(|| io::Error::other("packet without its original destination"))?;
        Ok((message.len, source, destination))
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

/// Whether traffic for `destination` came straight to a listener on port `port` rather than
/// through `tproxy`: routed on, it would come back here, and again. A local address is one the
/// kernel picks as its own source towards itself; a bind would not tell, as `ip_nonlocal_bind`
/// lets any address bind.
pub fn is_own_listener(destination: SocketAddr, port: u16, options: &SocketOptions) -> bool {
    if destination.port() != port {
        return false;
    }
    crate::listening(options, move |_| {
        let any: SocketAddr = match destination {
            SocketAddr::V4(_) => (std::net::Ipv4Addr::UNSPECIFIED, 0).into(),
            SocketAddr::V6(_) => (std::net::Ipv6Addr::UNSPECIFIED, 0).into(),
        };
        let socket = std::net::UdpSocket::bind(any)?;
        socket.connect(destination)?;
        Ok(socket.local_addr()?.ip() == destination.ip())
    })
    .unwrap_or(false)
}

#[cfg(test)]
mod tests {
    use super::*;
    use socket2::SockRef;

    #[tokio::test]
    async fn a_packet_comes_with_where_it_was_going() {
        for bind in ["127.0.0.1:0", "[::1]:0"] {
            let addr: SocketAddr = bind.parse().unwrap();
            let socket = UdpSocket::bind(addr).await.unwrap();
            let sender = UdpSocket::bind(addr).await.unwrap();
            let (from, to) = (sender.local_addr().unwrap(), socket.local_addr().unwrap());
            let receive = async |buf: &mut [u8]| {
                let received = async {
                    loop {
                        socket.readable().await.unwrap();
                        match try_recv(&socket, buf) {
                            Err(error) if error.kind() == io::ErrorKind::WouldBlock => {}
                            received => return received,
                        }
                    }
                };
                tokio::time::timeout(std::time::Duration::from_secs(10), received)
                    .await
                    .unwrap()
            };
            let mut buf = [0; 8];
            sender.send_to(b"none", to).await.unwrap();
            let error = receive(&mut buf).await.unwrap_err();
            assert_eq!(
                error.to_string(),
                "packet without its original destination",
                "{bind}: a socket that does not ask for it"
            );
            // qemu-user, which the big-endian tests run under, does not know the option.
            match receive_original_destination(&SockRef::from(&socket), addr) {
                Err(error) if cfg!(target_endian = "big") => return eprintln!("skipped: {error}"),
                set => set.unwrap(),
            }
            sender.send_to(b"packet", to).await.unwrap();
            assert_eq!(receive(&mut buf).await.unwrap(), (6, from, to), "{bind}");
            assert_eq!(&buf[..6], b"packet");
        }
    }

    #[test]
    fn own_listener_is_a_local_address_on_its_port() {
        let options = SocketOptions::default();
        let own: SocketAddr = "127.0.0.1:7895".parse().unwrap();
        assert!(is_own_listener(own, 7895, &options));
        assert!(!is_own_listener(own, 7896, &options));
        let remote: SocketAddr = "192.0.2.1:7895".parse().unwrap();
        assert!(!is_own_listener(remote, 7895, &options));
        let own: SocketAddr = "[::1]:7895".parse().unwrap();
        assert!(is_own_listener(own, 7895, &options));
    }
}
