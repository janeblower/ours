//! Sends packets of any length to any address, connected or not: a packet past a length field
//! and one past the write backlog are refused and no other, and what was accepted is what the
//! peer reads, in order, in exactly the bytes the framing takes.

#![no_main]

use std::future::poll_fn;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use arbitrary::Arbitrary;
use libfuzzer_sys::fuzz_target;
use ours_api::Destination;
use ours_api::stream::{PacketConn, Stream};
use ours_uot::PacketStream;
use ours_wire::addr::Variant;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

const BACKLOG: usize = 1024 * 1024;

#[derive(Arbitrary, Debug)]
enum Host {
    V4([u8; 4]),
    V6([u8; 16]),
    Domain(String),
}

#[derive(Arbitrary, Debug)]
struct Packet {
    host: Host,
    port: u16,
    length: u32,
}

#[derive(Arbitrary, Debug)]
struct Input {
    connected: bool,
    fixed: u8,
    packets: Vec<Packet>,
}

fn destination(host: &Host, port: u16) -> Destination {
    match host {
        Host::V4(octets) => {
            Destination::Socket(SocketAddr::new(IpAddr::V4(Ipv4Addr::from(*octets)), port))
        }
        Host::V6(octets) => {
            let ip = Ipv6Addr::from(*octets);
            // Every protocol reads an IPv4-mapped address as the IPv4 address.
            let ip = ip.to_ipv4_mapped().map_or(IpAddr::V6(ip), IpAddr::V4);
            Destination::Socket(SocketAddr::new(ip, port))
        }
        Host::Domain(name) => Destination::Domain(name.as_str().into(), port),
    }
}

fn block_on<T>(future: impl Future<Output = T>) -> T {
    tokio::runtime::Builder::new_current_thread()
        .build()
        .unwrap()
        .block_on(future)
}

fn payload(index: usize, length: usize) -> Vec<u8> {
    (0..length).map(|at| (index + at) as u8).collect()
}

fuzz_target!(|input: Input| {
    if input.packets.len() > 64 {
        return;
    }
    block_on(async {
        let (near, mut far) = tokio::io::duplex(1 << 22);
        let fixed = Destination::Socket(([192, 0, 2, input.fixed], 53).into());
        let mut conn = if input.connected {
            let mut request = ours_uot::request(&fixed).unwrap();
            request[0] = 1;
            far.write_all(&request).await.unwrap();
            PacketStream::server(Stream::Boxed(Box::new(near)), 2)
                .await
                .unwrap()
        } else {
            PacketStream::new(Stream::Boxed(Box::new(near)))
        };
        let mut backlog = 0;
        let mut sent = Vec::new();
        for (index, packet) in input.packets.iter().enumerate() {
            let length = (packet.length % 70_000) as usize;
            let to = destination(&packet.host, packet.port);
            // The reader refuses an empty domain and reads one that spells an address as the
            // address (Variant::SING).
            if let Destination::Domain(name, _) = &to {
                let bare = name
                    .strip_prefix('[')
                    .and_then(|n| n.strip_suffix(']'))
                    .unwrap_or(name);
                if name.is_empty() || bare.parse::<IpAddr>().is_ok() {
                    continue;
                }
            }
            let data = payload(index, length);
            let mut buf = ours_bufpool::packet_buf(length);
            if buf.extend_from_slice(&data).is_err() {
                continue;
            }
            let result = conn.send(buf, &to);
            let header = if input.connected {
                2
            } else {
                to.written_len(Variant::SING) + 2
            };
            if length > usize::from(u16::MAX) {
                assert_eq!(result.unwrap_err().kind(), std::io::ErrorKind::InvalidInput);
            } else if backlog + length > BACKLOG {
                assert_eq!(result.unwrap_err().kind(), std::io::ErrorKind::WouldBlock);
            } else if result.is_ok() {
                backlog += header + length;
                sent.push((data, if input.connected { fixed.clone() } else { to }));
            } else {
                assert!(
                    matches!(&to, Destination::Domain(name, _) if name.len() > 255),
                    "{to:?} refused"
                );
            }
        }
        poll_fn(|cx| conn.poll_flush(cx)).await.unwrap();
        drop(conn);
        let mut written = Vec::new();
        far.read_to_end(&mut written).await.unwrap();
        assert_eq!(written.len(), backlog);

        if input.connected {
            let mut rest = &written[..];
            for (data, _) in &sent {
                let length = usize::from(u16::from_be_bytes([rest[0], rest[1]]));
                assert_eq!(&rest[2..2 + length], &data[..]);
                rest = &rest[2 + length..];
            }
            assert!(rest.is_empty());
            return;
        }
        let (near, mut far) = tokio::io::duplex(1 << 22);
        far.write_all(&written).await.unwrap();
        far.shutdown().await.unwrap();
        let mut again = PacketStream::server(Stream::Boxed(Box::new(near)), 1)
            .await
            .unwrap();
        let mut read = Vec::new();
        while let Ok((packet, to)) = poll_fn(|cx| again.poll_recv(cx)).await {
            read.push((packet.to_vec(), to));
        }
        assert_eq!(read, sent);
    });
});
