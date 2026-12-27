//! UDP-over-TCP v1/v2 framing (sing's `common/uot`) for the protocols that carry packets in a
//! stream to one of its two magic destinations.
use std::io;
use std::ops::Range;

use ours_api::stream::{Framed, PacketCodec};
use ours_api::{Destination, Stream};
use ours_wire::addr::Variant;
use tokio::io::AsyncReadExt;

pub const MAGIC_V1: &str = "sp.udp-over-tcp.arpa";
pub const MAGIC_V2: &str = "sp.v2.udp-over-tcp.arpa";

/// The UoT version a stream to `destination` asks for, if it is one of the magic names.
pub fn version_of(destination: &Destination) -> Option<u8> {
    match destination {
        Destination::Domain(name, _) if name.as_ref() == MAGIC_V1 => Some(1),
        Destination::Domain(name, _) if name.as_ref() == MAGIC_V2 => Some(2),
        _ => None,
    }
}

/// The v2 request a client writes after reaching the magic destination: packets each carry
/// their address (`connect` false) and `destination` is the first of them.
pub fn request(destination: &Destination) -> io::Result<Vec<u8>> {
    let mut request = vec![0];
    destination.write(Variant::SING, &mut request)?;
    Ok(request)
}

/// Packets over a UoT stream.
pub type PacketStream = Framed<Stream, Codec>;

/// A client's flow, whose packets each carry their address.
pub fn client(stream: Stream) -> PacketStream {
    Framed::new(stream, Codec { fixed: None }, Vec::new())
}

/// A server's flow, after reading the v2 request that comes first.
pub async fn server(mut stream: Stream, version: u8) -> io::Result<PacketStream> {
    let mut fixed = None;
    if version == 2 {
        let connect = stream.read_u8().await?;
        if connect > 1 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "uot: invalid connect flag",
            ));
        }
        let mut header = Vec::new();
        let destination = loop {
            header.push(stream.read_u8().await?);
            if let Some((destination, _)) = Destination::read(Variant::SING, &header)? {
                break destination;
            }
        };
        if connect == 1 {
            fixed = Some(destination);
        }
    }
    Ok(Framed::new(stream, Codec { fixed }, Vec::new()))
}

pub struct Codec {
    /// The one destination of a connected v2 stream, whose packets carry no address.
    fixed: Option<Destination>,
}

impl PacketCodec for Codec {
    fn parse(&self, input: &[u8]) -> io::Result<Option<(Range<usize>, Destination, usize)>> {
        let Some(&family) = input.first() else {
            return Ok(None);
        };
        let address = if let Some(destination) = &self.fixed {
            Some((destination.clone(), 0))
        } else {
            let mut header = input[..input.len().min(259)].to_vec();
            header[0] = match family {
                0 => 1,
                1 => 4,
                2 => 3,
                _ => {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "uot: invalid address family",
                    ));
                }
            };
            Destination::read(Variant::SING, &header)?
        };
        let Some((destination, used)) = address else {
            return Ok(None);
        };
        let Some(length) = input.get(used..used + 2) else {
            return Ok(None);
        };
        let size = usize::from(u16::from_be_bytes([length[0], length[1]]));
        let start = used + 2;
        Ok((input.len() >= start + size).then_some((
            start..start + size,
            destination,
            start + size,
        )))
    }

    fn encode(&mut self, packet: &[u8], to: &Destination, out: &mut Vec<u8>) -> io::Result<()> {
        let length = u16::try_from(packet.len())
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "uot: packet too large"))?;
        if self.fixed.is_none() {
            let mut address = Vec::new();
            to.write(Variant::SING, &mut address)?;
            address[0] = match address[0] {
                1 => 0,
                4 => 1,
                3 => 2,
                _ => unreachable!(),
            };
            out.extend_from_slice(&address);
        }
        out.extend_from_slice(&length.to_be_bytes());
        out.extend_from_slice(packet);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use std::future::poll_fn;
    use std::time::Duration;

    use ours_api::PacketConn;
    use ours_bufpool::packet_buf;
    use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream};

    use super::*;

    const WITHIN: Duration = Duration::from_secs(10);

    fn pipe() -> (Stream, DuplexStream) {
        let (near, far) = tokio::io::duplex(64 * 1024);
        (Stream::Boxed(Box::new(near)), far)
    }

    fn socket(address: &str) -> Destination {
        Destination::Socket(address.parse().unwrap())
    }

    async fn sent(flow: &mut PacketStream, payload: &[u8], to: &Destination) {
        let mut packet = packet_buf(payload.len());
        packet.extend_from_slice(payload).unwrap();
        flow.send(packet, to).unwrap();
        poll_fn(|cx| flow.poll_flush(cx)).await.unwrap();
    }

    async fn received(flow: &mut PacketStream) -> io::Result<(Vec<u8>, Destination)> {
        let packet = tokio::time::timeout(WITHIN, poll_fn(|cx| flow.poll_recv(cx)));
        let (packet, from) = packet.await.expect("no packet came")?;
        Ok((packet.to_vec(), from))
    }

    async fn written(wire: &mut DuplexStream, expected: &[u8], what: &str) {
        let mut got = vec![0; expected.len()];
        let read = tokio::time::timeout(WITHIN, wire.read_exact(&mut got)).await;
        assert!(read.is_ok(), "{what}: only {got:02x?} came");
        assert_eq!(got, expected, "{what}");
    }

    /// `protocol/udp-over-tcp` of sing-box's documentation: the family (0 IPv4, 1 IPv6, 2 a
    /// domain), the address, the port, the length and the payload.
    #[tokio::test]
    async fn each_packet_carries_its_address() {
        let packets: [(&str, Destination, &[u8]); 3] = [
            (
                "IPv4",
                socket("192.0.2.1:53"),
                b"\x00\xc0\x00\x02\x01\x00\x35\x00\x02hi",
            ),
            (
                "IPv6",
                socket("[2001:db8::1]:443"),
                b"\x01\x20\x01\x0d\xb8\0\0\0\0\0\0\0\0\0\0\0\x01\x01\xbb\x00\x02hi",
            ),
            (
                "a domain",
                Destination::Domain("a.example".into(), 80),
                b"\x02\x09a.example\x00\x50\x00\x02hi",
            ),
        ];
        let (stream, mut wire) = pipe();
        let mut client = client(stream);
        let (stream, mut peer) = pipe();
        let mut server = server(stream, 1).await.unwrap();
        for (name, address, expected) in &packets {
            sent(&mut client, b"hi", address).await;
            written(&mut wire, expected, name).await;
            peer.write_all(expected).await.unwrap();
            assert_eq!(
                received(&mut server).await.unwrap(),
                (b"hi".to_vec(), address.clone()),
                "{name}"
            );
        }
    }

    #[tokio::test]
    async fn a_connected_stream_names_its_destination_once() {
        let destination = socket("192.0.2.1:53");
        let (stream, mut peer) = pipe();
        peer.write_all(b"\x01\x01\xc0\x00\x02\x01\x00\x35\x00\x02hi\x00\x00")
            .await
            .unwrap();
        let mut server = server(stream, 2).await.unwrap();
        for payload in [&b"hi"[..], b""] {
            assert_eq!(
                received(&mut server).await.unwrap(),
                (payload.to_vec(), destination.clone())
            );
        }
        sent(&mut server, b"back", &socket("198.51.100.9:9")).await;
        written(&mut peer, b"\x00\x04back", "the reply").await;
    }

    #[tokio::test]
    async fn the_request_of_a_client_is_read_back() {
        let to = Destination::Domain("a.example".into(), 53);
        let request = request(&to).unwrap();
        assert_eq!(request, b"\x00\x03\x09a.example\x00\x35");
        let (stream, mut peer) = pipe();
        peer.write_all(&request).await.unwrap();
        peer.write_all(b"\x00\xc0\x00\x02\x01\x00\x35\x00\x01x")
            .await
            .unwrap();
        let mut server = server(stream, 2).await.unwrap();
        assert_eq!(
            received(&mut server).await.unwrap(),
            (b"x".to_vec(), socket("192.0.2.1:53")),
            "packets of a stream that is not connected carry their address"
        );
    }

    #[tokio::test]
    async fn a_request_that_is_none_is_refused() {
        for (request, kind) in [
            (
                &b"\x02\x01\xc0\x00\x02\x01\x00\x35"[..],
                io::ErrorKind::InvalidData,
            ),
            (
                b"\x00\x09\xc0\x00\x02\x01\x00\x35",
                io::ErrorKind::InvalidData,
            ),
            (b"\x01\x03\x00\x00\x35", io::ErrorKind::InvalidData),
            (b"\x01\x01\xc0\x00", io::ErrorKind::UnexpectedEof),
            (b"", io::ErrorKind::UnexpectedEof),
        ] {
            let (stream, mut peer) = pipe();
            peer.write_all(request).await.unwrap();
            drop(peer);
            let refused = server(stream, 2).await.err().map(|error| error.kind());
            assert_eq!(refused, Some(kind), "{request:02x?}");
        }
    }

    /// The first packet of `input`, as its payload and how many bytes it took.
    fn first(codec: &Codec, input: &[u8]) -> io::Result<Option<(Vec<u8>, usize)>> {
        let packet = codec.parse(input)?;
        Ok(packet.map(|(payload, _, used)| (input[payload].to_vec(), used)))
    }

    #[test]
    fn a_packet_is_taken_whole_or_not_at_all() {
        let per_packet = Codec { fixed: None };
        let connected = Codec {
            fixed: Some(socket("192.0.2.1:53")),
        };
        let addressed = b"\x02\x09a.example\x00\x50\x00\x03abc";
        for (codec, packet) in [(&per_packet, &addressed[..]), (&connected, b"\x00\x03abc")] {
            for length in 0..packet.len() {
                let part = first(codec, &packet[..length]).unwrap();
                assert_eq!(part, None, "{length} of {} bytes", packet.len());
            }
            let more = [packet, b"\xff\xff"].concat();
            assert_eq!(
                first(codec, &more).unwrap(),
                Some((b"abc".to_vec(), packet.len())),
                "what follows is the next packet's"
            );
        }
        for family in 3..=u8::MAX {
            assert!(first(&per_packet, &[family, 0, 0, 0]).is_err(), "{family}");
        }
        assert!(first(&per_packet, b"\x02\x00\x00\x50\x00\x00").is_err());
    }

    #[test]
    fn a_packet_longer_than_its_length_field_is_refused() {
        let mut codec = Codec { fixed: None };
        let to = socket("192.0.2.1:53");
        let mut out = Vec::new();
        codec.encode(&[0; 65535], &to, &mut out).unwrap();
        out.clear();
        let error = codec.encode(&[0; 65536], &to, &mut out).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
        assert!(out.is_empty(), "half a packet would break the stream");
    }
}
