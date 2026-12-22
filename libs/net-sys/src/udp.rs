//! Bounded Linux UDP message batches: `recvmmsg` and `recvmsg` through `ours-sys`, `sendmmsg`
//! through rustix and `sendmsg` with its control message through socket2.
use ours_sys::cmsg;
use socket2::{MsgHdr, SockAddr, SockRef};
use std::{
    io::{self, IoSlice, IoSliceMut},
    net::SocketAddr,
    os::fd::AsFd,
    sync::OnceLock,
};
use tokio::{io::Interest, net::UdpSocket};

pub const MAX_BATCH: usize = ours_sys::MAX_BATCH;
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
    let _ = crate::set_int(socket, libc::IPPROTO_IP, libc::IP_PKTINFO, 1);
    let _ = crate::set_int(socket, libc::IPPROTO_IPV6, libc::IPV6_RECVPKTINFO, 1);
    if offloads_enabled() {
        let _ = enable_gro(socket);
    }
}
/// Turns UDP GRO on: what the socket receives may be several datagrams of one size joined.
pub fn enable_gro(socket: &impl AsFd) -> io::Result<()> {
    crate::set_int(socket, libc::SOL_UDP, libc::UDP_GRO, 1)
}

/// The control buffer [`receive_segments`] reads into: room for the GRO segment size.
pub type SegmentsControl = ours_sys::Control<{ cmsg::space(4) }>;

/// The control buffer [`receive_segments`] reads into, to be kept from one call to the next.
pub fn segments_control() -> SegmentsControl {
    SegmentsControl::default()
}

/// Receives without waiting: the length, the source and, for datagrams UDP GRO joined, their
/// size (zero for one datagram).
pub fn receive_segments(
    socket: &impl AsFd,
    buffer: &mut [u8],
    control: &mut SegmentsControl,
) -> io::Result<(usize, SocketAddr, usize)> {
    let message = ours_sys::recvmsg(socket, buffer, control, libc::MSG_DONTWAIT)?;
    let source = message
        .source
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "a datagram without a source"))?;
    let segment = cmsg::messages(&control.0[..message.control_len])
        .filter(|&(level, kind, _)| level == libc::SOL_UDP && kind == libc::UDP_GRO)
        .filter_map(|(_, _, data)| cmsg::int(data))
        .last()
        .map_or(0, |size| usize::try_from(size).unwrap_or(0));
    Ok((message.len, source, segment))
}

/// The control message that asks UDP GSO to cut what is sent into datagrams of `size` bytes.
fn gso_control(control: &mut [u8; cmsg::space(2)], size: u16) -> &[u8] {
    let len = cmsg::put(
        control,
        libc::SOL_UDP,
        libc::UDP_SEGMENT,
        &size.to_ne_bytes(),
    );
    &control[..len]
}

/// `sendmsg` without waiting, with UDP GSO cutting the data into datagrams of `segment` bytes
/// when it is given, and with any further `flags`.
pub(crate) fn send_msg(
    socket: &impl AsFd,
    slices: &[IoSlice<'_>],
    segment: Option<u16>,
    to: Option<SocketAddr>,
    flags: i32,
) -> io::Result<usize> {
    let mut control = [0; cmsg::space(2)];
    let address = to.map(SockAddr::from);
    let mut message = MsgHdr::new().with_buffers(slices);
    if let Some(address) = &address {
        message = message.with_addr(address);
    }
    if let Some(size) = segment {
        message = message.with_control(gso_control(&mut control, size));
    }
    SockRef::from(socket).sendmsg(&message, flags | libc::MSG_DONTWAIT)
}

/// Sends `slices` without waiting, as one datagram or, given `segment`, as datagrams of that
/// many bytes but the last with UDP GSO.
pub fn send_segments(
    socket: &impl AsFd,
    slices: &[IoSlice<'_>],
    segment: Option<u16>,
    to: SocketAddr,
) -> io::Result<usize> {
    send_msg(socket, slices, segment, Some(to), 0)
}

/// Room for what [`configure`] and the transparent socket ask the kernel to tell of a datagram:
/// its original destination, the address it came to and the GRO segment size.
const CONTROL: usize = cmsg::space(28) + cmsg::space(12) + cmsg::space(20) + cmsg::space(4);

fn metadata(message: &ours_sys::Message, control: &[u8]) -> io::Result<Received> {
    if message.flags & (libc::MSG_TRUNC | libc::MSG_CTRUNC) != 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "truncated UDP packet or ancillary data",
        ));
    }
    let source = message
        .source
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "UDP packet without a source"))?;
    let mut result = Received {
        len: message.len,
        source,
        original_destination: None,
        local_ip: None,
        segment_size: 0,
    };
    for (level, kind, data) in cmsg::messages(&control[..message.control_len]) {
        match (level, kind) {
            (libc::IPPROTO_IP, libc::IP_ORIGDSTADDR)
            | (libc::IPPROTO_IPV6, libc::IPV6_ORIGDSTADDR) => {
                result.original_destination = ours_sys::socket_addr(data)
            }
            // `in_pktinfo`: the interface, the local address, then the header's destination.
            (libc::IPPROTO_IP, libc::IP_PKTINFO) => {
                if let Some(ip) = data.get(8..12).and_then(|ip| <[u8; 4]>::try_from(ip).ok()) {
                    result.local_ip = Some(std::net::Ipv4Addr::from(ip).into());
                }
            }
            (libc::IPPROTO_IPV6, libc::IPV6_PKTINFO) => {
                if let Some(ip) = data.get(..16).and_then(|ip| <[u8; 16]>::try_from(ip).ok()) {
                    result.local_ip = Some(std::net::Ipv6Addr::from(ip).into());
                }
            }
            (libc::SOL_UDP, libc::UDP_GRO) => match cmsg::int(data) {
                Some(size) if size > 0 => result.segment_size = size as usize,
                _ => {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "invalid UDP GRO segment size",
                    ));
                }
            },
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
/// Receives up to the supplied number of full-size buffers; malformed datagrams are reported
/// separately so one bad packet cannot discard valid neighbours. ENOSYS falls back to recvmsg.
pub fn receive(
    socket: &UdpSocket,
    buffers: &mut [IoSliceMut<'_>],
    batched: &mut bool,
) -> io::Result<Vec<io::Result<Received>>> {
    socket.try_io(Interest::READABLE, || {
        let mut controls = [ours_sys::Control::<CONTROL>::default(); MAX_BATCH];
        if *batched && buffers.len() > 1 {
            let mut messages = [ours_sys::Message::default(); MAX_BATCH];
            match ours_sys::recvmmsg(
                socket,
                buffers,
                &mut controls,
                &mut messages,
                libc::MSG_DONTWAIT,
            ) {
                Ok(count) => {
                    return Ok(messages[..count]
                        .iter()
                        .zip(&controls)
                        .map(|(message, control)| metadata(message, &control.0))
                        .collect());
                }
                Err(error) if error.raw_os_error() == Some(libc::ENOSYS) => *batched = false,
                Err(error) => return Err(error),
            }
        }
        let mut results = Vec::new();
        let control = &mut controls[0];
        for buffer in buffers
            .iter_mut()
            .take(if *batched { MAX_BATCH } else { 1 })
        {
            match ours_sys::recvmsg(socket, buffer, control, libc::MSG_DONTWAIT) {
                Ok(message) => results.push(metadata(&message, &control.0)),
                Err(error) if results.is_empty() => return Err(error),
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
            match send_msg(
                socket,
                &[IoSlice::new(&data)],
                Some(size),
                Some(destination),
                0,
            ) {
                Ok(_) => return Ok(equal),
                Err(error)
                    if matches!(
                        error.kind(),
                        io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
                    ) =>
                {
                    return Err(error);
                }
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
    send_to(socket, packets[0].0, packets[0].1).map(|_| 1)
}

fn send_to(socket: &UdpSocket, packet: &[u8], to: SocketAddr) -> io::Result<usize> {
    Ok(rustix::net::sendto(
        socket,
        packet,
        rustix::net::SendFlags::DONTWAIT,
        &to,
    )?)
}

/// Immediate nonblocking send for a newly created reply socket which has not yet been
/// polled by Tokio. The original scalar NAT reply path also sent directly on its fd.
pub fn send_one(socket: &UdpSocket, packet: &[u8], destination: SocketAddr) -> io::Result<()> {
    send_to(socket, packet, destination).map(drop)
}
