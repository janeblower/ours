//! UDP over a sing-mux stream (`client_conn.go`, `server_conn.go`): each packet after its length,
//! to the stream's one destination, or, with `packet_addr`, after its SOCKS address too.

use std::io;
use std::ops::Range;

use ours_api::Destination;
use ours_api::stream::{Framed, PacketCodec};
use ours_wire::addr::Variant;

/// Packets over a sing-mux stream.
pub type MuxPacketConn<S> = Framed<S, Codec>;

/// A packet flow over `stream`, whose packets carry their address if `addressed`, or go to and
/// come from `destination`.
pub fn packet_conn<S>(stream: S, addressed: bool, destination: Destination) -> MuxPacketConn<S>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    Framed::new(
        stream,
        Codec {
            addressed,
            destination,
        },
        Vec::new(),
    )
}

pub struct Codec {
    /// Every packet carries its address.
    addressed: bool,
    destination: Destination,
}

impl PacketCodec for Codec {
    fn parse(&self, data: &[u8]) -> io::Result<Option<(Range<usize>, Destination, usize)>> {
        let (destination, header) = if self.addressed {
            match Destination::read(Variant::SING, data).map_err(|error| {
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("multiplex: invalid packet address: {error}"),
                )
            })? {
                Some(read) => read,
                None => return Ok(None),
            }
        } else {
            (self.destination.clone(), 0)
        };
        let Some(length) = data.get(header..header + 2) else {
            return Ok(None);
        };
        let length = usize::from(u16::from_be_bytes([length[0], length[1]]));
        if data.len() < header + 2 + length {
            return Ok(None);
        }
        let start = header + 2;
        Ok(Some((start..start + length, destination, start + length)))
    }

    fn encode(&mut self, packet: &[u8], to: &Destination, out: &mut Vec<u8>) -> io::Result<()> {
        let length = u16::try_from(packet.len()).map_err(|_| io::ErrorKind::WouldBlock)?;
        if self.addressed {
            let at = out.len();
            to.write(Variant::SING, out)
                .inspect_err(|_| out.truncate(at))?;
        }
        out.extend_from_slice(&length.to_be_bytes());
        out.extend_from_slice(packet);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ours_api::PacketConn;
    use ours_bufpool::{Buf, packet_buf};

    fn socket(address: &str) -> Destination {
        Destination::Socket(address.parse().unwrap())
    }

    fn codec(addressed: bool) -> Codec {
        Codec {
            addressed,
            destination: socket("0.0.0.0:0"),
        }
    }

    #[test]
    fn addressed_packets_parse_across_every_fragment_boundary() {
        for destination in [
            socket("127.0.0.1:53"),
            socket("[::1]:5353"),
            Destination::Domain("example.com".into(), 443),
        ] {
            let mut frame = Vec::new();
            destination.write(Variant::SING, &mut frame).unwrap();
            frame.extend_from_slice(&[0, 3, 1, 2, 3]);
            let codec = codec(true);
            for split in 0..frame.len() {
                assert!(
                    codec.parse(&frame[..split]).unwrap().is_none(),
                    "split={split} destination={destination}"
                );
            }
            let (payload, address, used) = codec.parse(&frame).unwrap().unwrap();
            assert_eq!(
                (&frame[payload], address, used),
                (&[1, 2, 3][..], destination.clone(), frame.len())
            );
        }
        assert!(codec(true).parse(&[0xfe]).is_err());
    }

    #[test]
    fn plain_packets_go_after_their_length() {
        let mut codec = codec(false);
        let mut out = Vec::new();
        codec
            .encode(b"abc", &socket("1.1.1.1:53"), &mut out)
            .unwrap();
        assert_eq!(out, [0, 3, b'a', b'b', b'c']);
        let (payload, address, _) = codec.parse(&out).unwrap().unwrap();
        assert_eq!((&out[payload], address), (&b"abc"[..], socket("0.0.0.0:0")));
    }

    fn packet(data: &[u8]) -> Buf {
        let mut packet = packet_buf(data.len());
        packet.extend_from_slice(data).unwrap();
        packet
    }

    #[tokio::test]
    async fn a_packet_crosses_a_stream_and_back() {
        let (client, server) = tokio::io::duplex(8);
        let destination = socket("127.0.0.1:53");
        let expected = vec![42; 9000];
        let peer = ours_api::task::spawn(async move {
            let (server, request) = crate::ServerStream::accept(server).await.unwrap();
            assert!(request.udp && request.packet_addr);
            let mut server = packet_conn(server, true, request.destination);
            let (data, address) = std::future::poll_fn(|cx| server.poll_recv(cx))
                .await
                .unwrap();
            server.send(data, &address).unwrap();
            std::future::poll_fn(|cx| server.poll_flush(cx))
                .await
                .unwrap();
        });
        let client = crate::ClientStream::packet(client, destination.clone());
        let mut client = packet_conn(client, true, destination.clone());
        client.send(packet(&expected), &destination).unwrap();
        let (received, from) = tokio::time::timeout(
            std::time::Duration::from_secs(30),
            std::future::poll_fn(|cx| client.poll_recv(cx)),
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!((&received[..], from), (&expected[..], destination));
        peer.await.unwrap();
    }
}
