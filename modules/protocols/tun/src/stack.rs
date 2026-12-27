//! The system stack, as sing-tun's `stack_system.go` has it: TCP through the device is rewritten
//! to the kernel's listener on the device's own address and back, UDP is taken and answered by
//! the process, and ICMP echo requests are answered in place.

use std::io;
use std::net::{IpAddr, SocketAddr};
use std::os::fd::{AsFd, OwnedFd};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU16, Ordering};
use std::time::{Duration, Instant};

use ours_api::{Destination, Dispatch, Metadata, Network, Stream};
use ours_relay::udpnat::{ReplySender, UdpNat};
use tokio::io::unix::AsyncFd;
use tokio::net::TcpListener;
use tracing::{debug, error};

use crate::nat::TcpNat;
use crate::packet::{self, ICMP, ICMPV6, Parsed, TCP, UDP};

pub const TYPE: &str = "tun";
const EXPIRE_EVERY: Duration = Duration::from_secs(30);

/// One family of the device.
pub struct Family {
    /// The device's own address: the listener's.
    pub address: IpAddr,
    /// The address after it: where connections reach the listener from.
    pub next: IpAddr,
    pub tcp_port: AtomicU16,
    pub broadcast: Option<IpAddr>,
    pub loopback: Vec<IpAddr>,
}

pub struct Stack {
    pub tag: Arc<str>,
    pub families: [Option<Family>; 2],
    pub tcp: TcpNat,
    pub udp: Arc<UdpNat>,
    pub udp_timeout: Duration,
    /// Destinations whose DNS traffic is `hijack-dns`.
    pub dns: Vec<IpAddr>,
    /// Out of TCP ports since the last sweep: said once until then.
    pub exhausted: AtomicBool,
}

/// A queue of the device, shared by the loop that reads it and the replies written to it.
pub struct Queue {
    fd: AsyncFd<OwnedFd>,
}

impl Queue {
    pub fn new(fd: OwnedFd) -> io::Result<Arc<Queue>> {
        // `register`, which replaces `new`, is unsafe, and the workspace forbids unsafe code.
        #[allow(deprecated, reason = "the replacement requires unsafe code")]
        let fd = AsyncFd::new(fd)?;
        Ok(Arc::new(Queue { fd }))
    }

    /// Writes one packet; a full queue drops it, as a link would.
    pub fn write(&self, packet: &[u8]) {
        match rustix::io::write(self.fd.get_ref().as_fd(), packet) {
            Ok(_) | Err(rustix::io::Errno::AGAIN) => {}
            Err(error) => debug!("{TYPE}: write a packet: {error}"),
        }
    }
}

fn learn_dns(metadata: &mut Metadata, dns: &[IpAddr], destination: IpAddr) {
    if dns.contains(&destination) {
        metadata.learn().protocol = Some("dns");
        metadata.hijack_dns = true;
    }
}

impl Stack {
    fn family(&self, v6: bool) -> Option<&Family> {
        self.families[usize::from(v6)].as_ref()
    }

    /// Handles a packet the device handed over; true writes it back as it now is.
    pub fn process(
        &self,
        packet: &mut [u8],
        queue: &Arc<Queue>,
        dispatcher: &Arc<dyn Dispatch>,
    ) -> bool {
        let Some(parsed) = packet::parse(packet) else {
            return false;
        };
        let packet = &mut packet[..parsed.len];
        let Some(family) = self.family(parsed.v6) else {
            return false;
        };
        let destination = packet::destination(packet, parsed.v6);
        if Some(destination) == family.broadcast || !packet::is_global_unicast(destination) {
            return false;
        }
        match parsed.protocol {
            TCP => self.tcp(packet, &parsed, family),
            UDP => {
                self.udp(packet, &parsed, queue, dispatcher);
                false
            }
            ICMP | ICMPV6 if parsed.protocol == if parsed.v6 { ICMPV6 } else { ICMP } => {
                packet::echo_reply(packet, &parsed)
            }
            _ => false,
        }
    }

    fn tcp(&self, packet: &mut [u8], parsed: &Parsed, family: &Family) -> bool {
        if parsed.fragment || parsed.len < parsed.transport + 20 {
            return false;
        }
        let at = parsed.transport;
        let source = SocketAddr::new(packet::source(packet, parsed.v6), packet::port(packet, at));
        let destination = SocketAddr::new(
            packet::destination(packet, parsed.v6),
            packet::port(packet, at + 2),
        );
        let listener = family.tcp_port.load(Ordering::Relaxed);
        if listener == 0 {
            return false;
        }
        if source.ip() == family.address && source.port() == listener {
            let Some(session) = self.tcp.back(
                destination.port(),
                Some((packet::tcp_flags(packet, at), Instant::now())),
            ) else {
                debug!("{TYPE}: tcp: session not found: {}", destination.port());
                return false;
            };
            packet::rewrite(
                packet,
                parsed,
                true,
                session.destination.ip(),
                Some(session.destination.port()),
            );
            packet::rewrite(
                packet,
                parsed,
                false,
                session.source.ip(),
                Some(session.source.port()),
            );
            return true;
        }
        if family.loopback.contains(&destination.ip()) {
            // A connection to a loopback address connects back to where it came from.
            packet::rewrite(packet, parsed, true, destination.ip(), None);
            packet::rewrite(packet, parsed, false, source.ip(), None);
            return true;
        }
        let Some(port) = self.tcp.lookup(
            source,
            destination,
            packet::tcp_flags(packet, at),
            Instant::now(),
        ) else {
            if !self.exhausted.swap(true, Ordering::Relaxed) {
                error!("{TYPE}: tcp: NAT port space exhausted");
            }
            return false;
        };
        packet::rewrite(packet, parsed, true, family.next, Some(port));
        packet::rewrite(packet, parsed, false, family.address, Some(listener));
        true
    }

    fn udp(
        &self,
        packet: &[u8],
        parsed: &Parsed,
        queue: &Arc<Queue>,
        dispatcher: &Arc<dyn Dispatch>,
    ) {
        let at = parsed.transport;
        if parsed.fragment || parsed.len < at + 8 {
            return;
        }
        let source = SocketAddr::new(packet::source(packet, parsed.v6), packet::port(packet, at));
        let destination = SocketAddr::new(
            packet::destination(packet, parsed.v6),
            packet::port(packet, at + 2),
        );
        let payload = &packet[at + 8..parsed.len];
        let mut buffer = ours_bufpool::packet_buf(payload.len());
        if buffer.extend_from_slice(payload).is_err() {
            return;
        }
        let queue = Arc::downgrade(queue);
        let reply = move || Box::new(Reply { queue }) as Box<dyn ReplySender>;
        if let Some(flow) = self.udp.push(source, destination.into(), buffer, reply) {
            let mut metadata = Metadata::new(
                Arc::clone(&self.tag),
                TYPE,
                Network::Udp,
                source,
                destination.into(),
            );
            learn_dns(&mut metadata, &self.dns, destination.ip());
            dispatcher.route_packet(flow, metadata, self.udp_timeout);
        }
    }

    /// Forgets closed and idle TCP sessions now and then; idle ones, as sing-tun does, after the
    /// UDP timeout.
    pub async fn expire(self: Arc<Self>) {
        let mut every = tokio::time::interval(EXPIRE_EVERY);
        loop {
            every.tick().await;
            self.sweep(Instant::now());
        }
    }

    fn sweep(&self, now: Instant) {
        self.tcp.expire(now, self.udp_timeout);
        self.exhausted.store(false, Ordering::Relaxed);
    }
}

/// The replies of a UDP flow, written to the device as datagrams from where each came from.
/// Weak: a flow outliving its inbound must not keep the device open.
struct Reply {
    queue: std::sync::Weak<Queue>,
}

impl ReplySender for Reply {
    fn send_reply(
        &mut self,
        packet: ours_bufpool::Buf,
        from: &Destination,
        to: SocketAddr,
    ) -> io::Result<()> {
        let Destination::Socket(from) = from else {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "reply from a domain",
            ));
        };
        let Some(queue) = self.queue.upgrade() else {
            return Err(io::Error::new(
                io::ErrorKind::NotConnected,
                "the device is closed",
            ));
        };
        let from = ours_api::session::unmap(*from);
        let Some(mut datagram) = packet::udp_headers(from, to, &packet) else {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!(
                    "a reply of {} bytes is larger than an IP datagram",
                    packet.len()
                ),
            ));
        };
        datagram.extend_from_slice(&packet);
        queue.write(&datagram);
        Ok(())
    }
}

/// Reads the queue until the task is dropped, writing back what the stack rewrote.
pub async fn run(stack: Arc<Stack>, queue: Arc<Queue>, mtu: usize, dispatcher: Arc<dyn Dispatch>) {
    let mut buffer = vec![0u8; mtu.max(1500) + 64];
    loop {
        let mut guard = match queue.fd.readable().await {
            Ok(guard) => guard,
            Err(error) => {
                error!("{TYPE}[{}]: read: {error}", stack.tag);
                return;
            }
        };
        loop {
            match rustix::io::read(queue.fd.get_ref().as_fd(), &mut buffer) {
                Ok(0) => return,
                Ok(len) => {
                    if stack.process(&mut buffer[..len], &queue, &dispatcher) {
                        let written =
                            packet::parse(&buffer[..len]).map_or(len, |parsed| parsed.len);
                        queue.write(&buffer[..written]);
                    }
                }
                Err(rustix::io::Errno::AGAIN) => {
                    guard.clear_ready();
                    break;
                }
                Err(rustix::io::Errno::INTR) => continue,
                Err(error) => {
                    error!("{TYPE}[{}]: read: {error}", stack.tag);
                    return;
                }
            }
        }
    }
}

/// Takes the connections the stack rewrote to `listener`, each to where it was going.
pub async fn accept(stack: Arc<Stack>, listener: TcpListener, dispatcher: Arc<dyn Dispatch>) {
    loop {
        let (stream, peer) = match listener.accept().await {
            Ok(accepted) => accepted,
            Err(error) => {
                error!("inbound/{TYPE}[{}]: accept: {error}", stack.tag);
                tokio::time::sleep(Duration::from_millis(100)).await;
                continue;
            }
        };
        let Some(session) = stack.tcp.back(peer.port(), None) else {
            debug!("inbound/{TYPE}[{}]: no session for {peer}", stack.tag);
            continue;
        };
        let _ = stream.set_nodelay(true);
        let mut metadata = Metadata::new(
            Arc::clone(&stack.tag),
            TYPE,
            Network::Tcp,
            session.source,
            session.destination.into(),
        );
        learn_dns(&mut metadata, &stack.dns, session.destination.ip());
        let dispatcher = Arc::clone(&dispatcher);
        ours_runtime::balance::spawn_accepted(stream, move |stream| async move {
            dispatcher.route_stream(Stream::Tcp(stream), metadata)
        });
    }
}

/// Takes the connections `auto_redirect` redirected to `listener`.
pub async fn accept_redirected(
    stack: Arc<Stack>,
    listener: TcpListener,
    dispatcher: Arc<dyn Dispatch>,
) {
    loop {
        let (stream, source) = match listener.accept().await {
            Ok(accepted) => accepted,
            Err(error) => {
                error!("inbound/{TYPE}[{}]: accept: {error}", stack.tag);
                tokio::time::sleep(Duration::from_millis(100)).await;
                continue;
            }
        };
        let destination = match ours_net_sys::original_destination(&stream) {
            Ok(destination) => ours_api::session::unmap(destination),
            Err(error) => {
                error!(
                    "inbound/{TYPE}[{}]: process connection from {source}: get redirect destination: {error}",
                    stack.tag
                );
                continue;
            }
        };
        let _ = stream.set_nodelay(true);
        let mut metadata = Metadata::new(
            Arc::clone(&stack.tag),
            TYPE,
            Network::Tcp,
            ours_api::session::unmap(source),
            destination.into(),
        );
        learn_dns(&mut metadata, &stack.dns, destination.ip());
        let dispatcher = Arc::clone(&dispatcher);
        ours_runtime::balance::spawn_accepted(stream, move |stream| async move {
            dispatcher.route_stream(Stream::Tcp(stream), metadata)
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::packet::tests::tcp4;

    use crate::nat::{ACK, FIN, RST, SYN};

    fn stack() -> Stack {
        Stack {
            tag: "tun".into(),
            families: [
                Some(Family {
                    address: "172.19.0.1".parse().unwrap(),
                    next: "172.19.0.2".parse().unwrap(),
                    tcp_port: AtomicU16::new(7000),
                    broadcast: None,
                    loopback: Vec::new(),
                }),
                None,
            ],
            tcp: TcpNat::default(),
            udp: UdpNat::new(Default::default()),
            udp_timeout: Duration::from_secs(300),
            dns: Vec::new(),
            exhausted: AtomicBool::new(false),
        }
    }

    /// Passes a TCP packet with `flags` through the stack; the port it was given, if any.
    fn send(stack: &Stack, source: SocketAddr, destination: SocketAddr, flags: u8) -> Option<u16> {
        let mut packet = tcp4(source, destination);
        packet[33] = flags;
        let parsed = packet::parse(&packet).unwrap();
        let family = stack.family(false).unwrap();
        stack
            .tcp(&mut packet, &parsed, family)
            .then(|| packet::port(&packet, parsed.transport))
    }

    /// The listener's packet to the connection on `port`.
    fn reply(stack: &Stack, port: u16, flags: u8) -> bool {
        let mut packet = tcp4(
            "172.19.0.1:7000".parse().unwrap(),
            SocketAddr::new("172.19.0.2".parse().unwrap(), port),
        );
        packet[33] = flags;
        let parsed = packet::parse(&packet).unwrap();
        let family = stack.family(false).unwrap();
        stack.tcp(&mut packet, &parsed, family)
    }

    fn client(index: u32) -> SocketAddr {
        SocketAddr::new(
            std::net::Ipv4Addr::from(0x0a00_0000 + 2 + index / 50_000).into(),
            10_000 + (index % 50_000) as u16,
        )
    }

    /// A datagram to a destination of the network's is routed from its sender, and an answer goes
    /// back to the device as from where it was sent; what is for the link alone goes nowhere.
    #[tokio::test]
    async fn datagrams_are_routed_and_answered() {
        let mut stack = stack();
        stack.families[0].as_mut().unwrap().broadcast = Some("172.19.0.3".parse().unwrap());
        stack.dns = vec!["1.1.1.1".parse().unwrap()];
        let (device, kernel) = std::os::unix::net::UnixDatagram::pair().unwrap();
        device.set_nonblocking(true).unwrap();
        kernel
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        let queue = Queue::new(device.into()).unwrap();
        let (recorder, mut routed) = ours_testkit::Recorder::new();
        let dispatcher: Arc<dyn Dispatch> = Arc::new(recorder);
        let source: SocketAddr = "10.0.0.2:5000".parse().unwrap();
        let datagram = |to: &str, payload: &[u8]| {
            let to = SocketAddr::new(to.parse().unwrap(), 53);
            let mut packet = packet::udp_headers(source, to, payload).unwrap();
            packet.extend_from_slice(payload);
            packet
        };
        for link in ["127.0.0.1", "224.0.0.1", "255.255.255.255", "172.19.0.3"] {
            assert!(!stack.process(&mut datagram(link, b"link"), &queue, &dispatcher));
        }
        let mut piece = datagram("1.1.1.1", b"piece");
        piece[6] = 0x20;
        assert!(!stack.process(&mut piece, &queue, &dispatcher));
        assert!(!stack.process(&mut datagram("1.1.1.1", b"query"), &queue, &dispatcher));

        let Ok(ours_testkit::Routed::Packet(mut conn, metadata, idle)) = routed.try_recv() else {
            panic!("the datagram was not routed");
        };
        let target = Destination::Socket("1.1.1.1:53".parse().unwrap());
        assert_eq!((metadata.source, &metadata.destination), (source, &target));
        assert_eq!((metadata.hijack_dns, idle), (true, stack.udp_timeout));
        let (query, to) = std::future::poll_fn(|cx| conn.poll_recv(cx)).await.unwrap();
        assert_eq!((&query[..], &to), (&b"query"[..], &target));
        assert!(routed.try_recv().is_err(), "a second flow was routed");

        let mut answer = ours_bufpool::packet_buf(6);
        answer.extend_from_slice(b"answer").unwrap();
        conn.send(answer, &target).unwrap();
        std::future::poll_fn(|cx| conn.poll_flush(cx))
            .await
            .unwrap();
        let mut packet = [0; 128];
        let len = kernel.recv(&mut packet).unwrap();
        let packet = &packet[..len];
        assert!(packet::tests::valid(packet));
        assert_eq!(packet::source(packet, false).to_string(), "1.1.1.1");
        assert_eq!(packet::destination(packet, false), source.ip());
        assert_eq!(
            (packet::port(packet, 20), packet::port(packet, 22)),
            (53, 5000)
        );
        assert_eq!(&packet[28..], b"answer");
    }

    #[test]
    fn refused_connections_give_their_ports_back_soon() {
        let stack = stack();
        let target: SocketAddr = "1.1.1.1:443".parse().unwrap();
        // A port scan: every probe is a SYN the listener answers and the scanner resets.
        let mut index = 0;
        while let Some(port) = send(&stack, client(index), target, SYN) {
            assert!(reply(&stack, port, SYN | ACK));
            send(&stack, client(index), target, RST);
            index += 1;
        }
        assert!(index >= 60_000, "{index} ports given out");
        let started = Instant::now();
        stack.sweep(started + Duration::from_secs(11));
        assert!(
            send(&stack, client(index), target, SYN).is_some(),
            "no port 11 s after {index} connections were reset"
        );
    }

    #[test]
    fn a_closed_connection_gives_its_port_back_and_an_open_one_keeps_it() {
        let stack = stack();
        let (open, closed, target): (SocketAddr, SocketAddr, SocketAddr) = (
            "10.0.0.2:5000".parse().unwrap(),
            "10.0.0.2:5001".parse().unwrap(),
            "1.1.1.1:443".parse().unwrap(),
        );
        let kept = send(&stack, open, target, SYN).unwrap();
        let port = send(&stack, closed, target, SYN).unwrap();
        assert!(reply(&stack, port, FIN | ACK));
        send(&stack, closed, target, FIN | ACK).unwrap();
        stack.sweep(Instant::now() + Duration::from_secs(11));
        assert!(
            !reply(&stack, port, ACK),
            "the closed connection still holds its port"
        );
        assert!(reply(&stack, kept, ACK), "an open connection lost its port");
    }

    #[test]
    fn an_idle_connection_lets_its_port_go_with_the_udp_timeout() {
        let stack = stack();
        let port = send(
            &stack,
            "10.0.0.2:5000".parse().unwrap(),
            "1.1.1.1:443".parse().unwrap(),
            SYN,
        )
        .unwrap();
        stack.sweep(Instant::now() + stack.udp_timeout + Duration::from_secs(1));
        assert!(
            !reply(&stack, port, ACK),
            "an idle connection still holds its port"
        );
    }
}
