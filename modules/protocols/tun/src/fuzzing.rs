//! The packet path for the fuzz targets: what the device hands the stack, with a dispatcher that
//! takes nothing and a device that is a socket pair.

use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU16};
use std::time::Duration;

use ours_api::dispatch::Connected;
use ours_api::route::RejectMethod;
use ours_api::{BoxFuture, Dispatch, Metadata, PacketConn, Stream};
use ours_relay::udpnat::UdpNat;

use crate::nat::TcpNat;
use crate::packet;
use crate::stack::{Family, Queue, Stack};

struct Nothing;

impl Dispatch for Nothing {
    fn route_stream(&self, _stream: Stream, _metadata: Metadata) {}

    fn route_packet(&self, _conn: Box<dyn PacketConn>, _metadata: Metadata, _idle: Duration) {}

    fn connect(&self, _metadata: Metadata) -> BoxFuture<'static, Result<Connected, RejectMethod>> {
        Box::pin(async { Err(RejectMethod::Default) })
    }

    fn inject(&self, _tag: &str, _stream: Stream, _source: SocketAddr) -> io::Result<()> {
        Err(io::ErrorKind::Unsupported.into())
    }

    fn inject_packet(
        &self,
        _tag: &str,
        _conn: Box<dyn PacketConn>,
        _source: SocketAddr,
    ) -> io::Result<()> {
        Err(io::ErrorKind::Unsupported.into())
    }
}

fn family(address: &str, next: &str, loopback: &str) -> Option<Family> {
    Some(Family {
        address: address.parse().unwrap(),
        next: next.parse().unwrap(),
        tcp_port: AtomicU16::new(7000),
        broadcast: None,
        loopback: vec![loopback.parse().unwrap()],
    })
}

/// Hands the stack each packet of `data`, each behind a 16-bit length; a packet it writes back
/// still parses to the same length, and an IPv4 header whose checksum was right still is.
/// Must run inside a Tokio runtime with I/O.
pub fn packets(mut data: &[u8]) {
    let stack = Stack {
        tag: "tun".into(),
        families: [
            family("172.19.0.1", "172.19.0.2", "172.19.0.9"),
            family("fdfe::1", "fdfe::2", "fdfe::9"),
        ],
        tcp: TcpNat::default(),
        udp: UdpNat::new(Default::default()),
        udp_timeout: Duration::from_secs(300),
        dns: vec!["172.19.0.53".parse().unwrap()],
        exhausted: AtomicBool::new(false),
    };
    let (device, _peer) = std::os::unix::net::UnixDatagram::pair().unwrap();
    device.set_nonblocking(true).unwrap();
    let queue = Queue::new(device.into()).unwrap();
    let dispatcher: Arc<dyn Dispatch> = Arc::new(Nothing);
    while let Some((length, rest)) = data.split_first_chunk::<2>() {
        let length = usize::from(u16::from_be_bytes(*length)).min(rest.len());
        let (packet, rest) = rest.split_at(length);
        data = rest;
        let mut packet = packet.to_vec();
        let before = packet::parse(&packet);
        let header_valid = before.is_some_and(|parsed| !parsed.v6 && ipv4_header_valid(&packet));
        if stack.process(&mut packet, &queue, &dispatcher) {
            let after = packet::parse(&packet);
            assert_eq!(
                before.map(|p| p.len),
                after.map(|p| p.len),
                "a packet written back changed its length"
            );
            assert!(
                !header_valid || ipv4_header_valid(&packet),
                "a rewrite broke the IPv4 header checksum"
            );
        }
    }
}

fn ipv4_header_valid(packet: &[u8]) -> bool {
    let header = usize::from(packet[0] & 15) * 4;
    packet::fold(packet::sum(&packet[..header], 0)) == 0xffff
}
