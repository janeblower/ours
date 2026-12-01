//! Bounded Linux UDP message batches. All syscalls and control messages use nix's safe API.
use nix::{
    libc,
    sys::socket::{
        self, ControlMessage, ControlMessageOwned, MsgFlags, MultiHeaders, SockaddrStorage,
        setsockopt, sockopt,
    },
};
use std::{
    io::{self, IoSlice, IoSliceMut},
    net::SocketAddr,
    os::fd::{AsFd, AsRawFd},
    sync::OnceLock,
};
use tokio::{io::Interest, net::UdpSocket};

pub const MAX_BATCH: usize = 64;
pub const MAX_DATAGRAM: usize = 65535;
/// A diagnostic switch for paired benchmarks; read once per process, not per packet.
pub fn batch_size() -> usize {
    static SIZE: OnceLock<usize> = OnceLock::new();
    *SIZE.get_or_init(|| {
        std::env::var("OURS_UDP_BATCH_SIZE")
            .ok()
            .and_then(|v| v.parse().ok())
            .filter(|v| matches!(v, 1 | 16 | 32 | 64))
            .unwrap_or(16)
    })
}
pub fn offloads_enabled() -> bool {
    static ENABLED: OnceLock<bool> = OnceLock::new();
    *ENABLED.get_or_init(|| {
        batch_size() > 1 && std::env::var_os("OURS_UDP_OFFLOAD").is_none_or(|v| v != "0")
    })
}
#[derive(Debug, Clone, Copy)]
pub struct Received {
    pub len: usize,
    pub source: SocketAddr,
    pub original_destination: Option<SocketAddr>,
    pub local_ip: Option<std::net::IpAddr>,
    /// Zero denotes an ordinary datagram, otherwise the GRO segment size.
    pub segment_size: usize,
}

/// Enable ancillary destination information and GRO where supported. Original destination
/// options remain the responsibility of the transparent socket constructor.
pub fn configure(socket: &UdpSocket) {
    let _ = setsockopt(socket, sockopt::Ipv4PacketInfo, &true);
    let _ = setsockopt(socket, sockopt::Ipv6RecvPacketInfo, &true);
    if offloads_enabled() {
        let _ = setsockopt(socket, sockopt::UdpGroSegment, &true);
    }
}
/// Turns UDP GRO on: what the socket receives may be several datagrams of one size joined.
pub fn enable_gro(socket: &impl AsFd) -> io::Result<()> {
    Ok(setsockopt(socket, sockopt::UdpGroSegment, &true)?)
}

/// The control buffer [`receive_segments`] reads into, to be kept from one call to the next.
pub fn segments_control() -> Vec<u8> {
    nix::cmsg_space!(libc::c_int)
}

/// Receives without waiting: the length, the source and, for datagrams UDP GRO joined, their
/// size (zero for one datagram).
pub fn receive_segments(
    socket: &impl AsRawFd,
    buffer: &mut [u8],
    control: &mut [u8],
) -> io::Result<(usize, SocketAddr, usize)> {
    let mut slices = [IoSliceMut::new(buffer)];
    let message = socket::recvmsg::<SockaddrStorage>(
        socket.as_raw_fd(),
        &mut slices,
        Some(control),
        MsgFlags::MSG_DONTWAIT,
    )?;
    let source =
        message.address.as_ref().and_then(address).ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidData, "a datagram without a source")
        })?;
    let mut segment = 0;
    for cmsg in message.cmsgs()? {
        if let ControlMessageOwned::UdpGroSegments(size) = cmsg {
            segment = usize::try_from(size).unwrap_or(0);
        }
    }
    Ok((message.bytes, source, segment))
}

/// Sends `slices` without waiting, as one datagram or, given `segment`, as datagrams of that
/// many bytes but the last with UDP GSO.
pub fn send_segments(
    socket: &impl AsRawFd,
    slices: &[IoSlice<'_>],
    segment: Option<u16>,
    to: SocketAddr,
) -> io::Result<usize> {
    let gso;
    let messages: &[ControlMessage<'_>] = match segment {
        Some(size) => {
            gso = size;
            &[ControlMessage::UdpGsoSegments(&gso)]
        }
        None => &[],
    };
    Ok(socket::sendmsg(
        socket.as_raw_fd(),
        slices,
        messages,
        MsgFlags::MSG_DONTWAIT,
        Some(&SockaddrStorage::from(to)),
    )?)
}

fn address(addr: &SockaddrStorage) -> Option<SocketAddr> {
    addr.as_sockaddr_in()
        .map(|a| SocketAddr::V4((*a).into()))
        .or_else(|| addr.as_sockaddr_in6().map(|a| SocketAddr::V6((*a).into())))
}
fn metadata(message: socket::RecvMsg<'_, '_, SockaddrStorage>) -> io::Result<Received> {
    if message
        .flags
        .intersects(MsgFlags::MSG_TRUNC | MsgFlags::MSG_CTRUNC)
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "truncated UDP packet or ancillary data",
        ));
    }
    let source =
        message.address.as_ref().and_then(address).ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidData, "UDP packet without a source")
        })?;
    let mut result = Received {
        len: message.bytes,
        source,
        original_destination: None,
        local_ip: None,
        segment_size: 0,
    };
    for cmsg in message.cmsgs()? {
        match cmsg {
            ControlMessageOwned::Ipv4OrigDstAddr(a) => {
                result.original_destination = Some(crate::tproxy::from_sockaddr_in(&a))
            }
            ControlMessageOwned::Ipv6OrigDstAddr(a) => {
                result.original_destination = Some(crate::tproxy::from_sockaddr_in6(&a))
            }
            ControlMessageOwned::Ipv4PacketInfo(a) => {
                result.local_ip =
                    Some(std::net::Ipv4Addr::from(a.ipi_addr.s_addr.to_ne_bytes()).into())
            }
            ControlMessageOwned::Ipv6PacketInfo(a) => {
                result.local_ip = Some(std::net::Ipv6Addr::from(a.ipi6_addr.s6_addr).into())
            }
            ControlMessageOwned::UdpGroSegments(size) if size > 0 => {
                result.segment_size = size as usize
            }
            ControlMessageOwned::UdpGroSegments(_) => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "invalid UDP GRO segment size",
                ));
            }
            _ => {}
        }
    }
    if result.segment_size > result.len {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "UDP GRO segment exceeds packet",
        ));
    }
    Ok(result)
}
fn control_space() -> Vec<u8> {
    nix::cmsg_space!(
        libc::sockaddr_in6,
        libc::in_pktinfo,
        libc::in6_pktinfo,
        libc::c_int
    )
}
/// Receives up to the supplied number of full-size buffers; malformed datagrams are reported
/// separately so one bad packet cannot discard valid neighbours. ENOSYS falls back to recvmsg.
pub fn receive(
    socket: &UdpSocket,
    buffers: &mut [IoSliceMut<'_>],
    batched: &mut bool,
) -> io::Result<Vec<io::Result<Received>>> {
    socket.try_io(Interest::READABLE, || {
        if *batched && buffers.len() > 1 {
            // Rebuild headers: recvmmsg overwrites msg_namelen/msg_controllen and nix has
            // no public reset API. Reusing them could truncate a later IPv6 address or GRO cmsg.
            let mut headers = MultiHeaders::<SockaddrStorage>::preallocate(
                buffers.len().min(MAX_BATCH),
                Some(control_space()),
            );
            let mut slices: Vec<_> = buffers.iter_mut().map(|b| [IoSliceMut::new(b)]).collect();
            match socket::recvmmsg(
                socket.as_raw_fd(),
                &mut headers,
                &mut slices,
                MsgFlags::MSG_DONTWAIT,
                None,
            ) {
                Ok(messages) => return Ok(messages.map(metadata).collect()),
                Err(nix::errno::Errno::ENOSYS) => *batched = false,
                Err(e) => return Err(e.into()),
            }
        }
        let mut results = Vec::new();
        for buffer in buffers
            .iter_mut()
            .take(if *batched { MAX_BATCH } else { 1 })
        {
            let mut control = control_space();
            let mut slices = [IoSliceMut::new(buffer)];
            match socket::recvmsg(
                socket.as_raw_fd(),
                &mut slices,
                Some(&mut control),
                MsgFlags::MSG_DONTWAIT,
            ) {
                Ok(message) => results.push(metadata(message)),
                Err(nix::errno::Errno::EAGAIN) if !results.is_empty() => break,
                Err(e) if results.is_empty() => return Err(e.into()),
                Err(_) => break,
            }
        }
        Ok(results)
    })
}

/// Datagram-preserving send. A short successful return is a sent prefix; the caller retains
/// the suffix. Empty datagrams and different destinations are valid in the same batch.
pub fn send(
    socket: &UdpSocket,
    packets: &[(&[u8], SocketAddr)],
    batched: &mut bool,
    gso: &mut bool,
) -> io::Result<usize> {
    socket.try_io(Interest::WRITABLE, || {
        send_inner(socket, packets, batched, gso, None)
    })
}
/// [`send`] once `socket` takes data, trying zerocopy for large batches.
pub fn poll_send_with_zerocopy(
    cx: &mut std::task::Context<'_>,
    socket: &UdpSocket,
    packets: &[(&[u8], SocketAddr)],
    batched: &mut bool,
    gso: &mut bool,
    zerocopy: &mut crate::zerocopy::Cache,
    writable: &mut crate::zerocopy::Writable,
) -> std::task::Poll<io::Result<usize>> {
    writable.poll_udp(cx, socket, |_| {
        send_inner(
            socket,
            packets,
            &mut *batched,
            &mut *gso,
            Some(&mut *zerocopy),
        )
    })
}
/// One send of `packets`, with no wait for the socket.
fn send_inner(
    socket: &UdpSocket,
    packets: &[(&[u8], SocketAddr)],
    batched: &mut bool,
    gso: &mut bool,
    mut zerocopy: Option<&mut crate::zerocopy::Cache>,
) -> io::Result<usize> {
    if packets.is_empty() {
        return Ok(0);
    }
    let count = packets.len().min(MAX_BATCH);
    let packets = &packets[..count];
    if *gso && packets.len() > 1 {
        let size = packets[0].0.len();
        let destination = packets[0].1;
        // Only a final short segment is legal; never merge different destinations or
        // equal-sized encrypted datagrams without retaining their individual boundaries.
        let equal = packets
            .iter()
            .take_while(|(p, to)| *to == destination && p.len() == size)
            .count();
        if size > 0 && equal > 1 && size * equal >= 10 * 1024 && size * equal <= MAX_DATAGRAM {
            let mut data = Vec::with_capacity(size * equal);
            for (packet, _) in &packets[..equal] {
                data.extend_from_slice(packet);
            }
            let mut owned = Some(data.into_boxed_slice());
            let size = size as u16;
            if let Some(cache) = zerocopy.as_mut() {
                match cache.send(socket, &mut owned, destination, size) {
                    Ok(()) => return Ok(equal),
                    Err(error)
                        if matches!(
                            error.kind(),
                            io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
                        ) =>
                    {
                        return Err(error);
                    }
                    Err(_) => {}
                }
            }
            let data = owned.expect("copying fallback retains the buffer");
            let address = SockaddrStorage::from(destination);
            match socket::sendmsg(
                socket.as_raw_fd(),
                &[IoSlice::new(&data)],
                &[ControlMessage::UdpGsoSegments(&size)],
                MsgFlags::MSG_DONTWAIT,
                Some(&address),
            ) {
                Ok(_) => return Ok(equal),
                Err(nix::errno::Errno::EAGAIN) => return Err(io::ErrorKind::WouldBlock.into()),
                Err(nix::errno::Errno::EINTR) => return Err(io::ErrorKind::Interrupted.into()),
                Err(_) => *gso = false, // Unsupported offload/route/MTU: retry the same bytes as datagrams.
            }
        }
    }
    if *batched && packets.len() > 1 {
        use rustix::net::addr::SocketAddrArg;
        use rustix::net::{MMsgHdr, SendAncillaryBuffer, SendFlags};
        let slices: Vec<_> = packets.iter().map(|(p, _)| [IoSlice::new(p)]).collect();
        let addresses: Vec<_> = packets.iter().map(|(_, to)| to.as_any()).collect();
        let mut controls: Vec<_> = packets
            .iter()
            .map(|_| SendAncillaryBuffer::default())
            .collect();
        let mut messages: Vec<_> = addresses
            .iter()
            .zip(&slices)
            .zip(controls.iter_mut())
            .map(|((addr, slices), control)| MMsgHdr::new_with_addr(addr, slices, control))
            .collect();
        match rustix::net::sendmmsg(socket, &mut messages, SendFlags::DONTWAIT) {
            Ok(sent) => return Ok(sent),
            Err(rustix::io::Errno::NOSYS) => *batched = false,
            Err(e) => return Err(e.into()),
        }
    }
    socket::sendto(
        socket.as_raw_fd(),
        packets[0].0,
        &SockaddrStorage::from(packets[0].1),
        MsgFlags::MSG_DONTWAIT,
    )
    .map(|_| 1)
    .map_err(Into::into)
}

/// Immediate nonblocking send for a newly created reply socket which has not yet been
/// polled by Tokio. The original scalar NAT reply path also sent directly on its fd.
pub fn send_one(socket: &UdpSocket, packet: &[u8], destination: SocketAddr) -> io::Result<()> {
    socket::sendto(
        socket.as_raw_fd(),
        packet,
        &SockaddrStorage::from(destination),
        MsgFlags::MSG_DONTWAIT,
    )
    .map(|_| ())
    .map_err(Into::into)
}
