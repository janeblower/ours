//! UDP inside a Trojan TCP connection: every packet is a destination, a length, a CRLF and its
//! payload, both up and down (`transport/trojan/protocol.go` of sing-box 1.14.4). The first write
//! of a client carries the request header ahead of the first packet.

use std::io;
use std::ops::Range;

use ours_api::Destination;
use ours_api::stream::{Framed, PacketCodec};

use crate::conn::Conn;
use crate::protocol::{MAX_PACKET, Packet, read_packet};

/// A Trojan UDP connection as a packet flow.
pub type PacketConn = Framed<Conn, Codec>;

/// A client's flow: `head` is the request, sent ahead of the first packet.
pub(crate) fn client(conn: Conn, head: Vec<u8>) -> PacketConn {
    Framed::new(conn, Codec { head }, Vec::new())
}

/// A server's flow: the request is already read, and `pending` is what came after it.
pub(crate) fn server(conn: Conn, pending: Vec<u8>) -> PacketConn {
    Framed::new(conn, Codec { head: Vec::new() }, pending)
}

pub struct Codec {
    /// The request header, sent with the first packet and never on its own.
    head: Vec<u8>,
}

impl PacketCodec for Codec {
    fn parse(&self, input: &[u8]) -> io::Result<Option<(Range<usize>, Destination, usize)>> {
        let packet = read_packet(input)
            .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?;
        Ok(packet
            .map(|(packet, used)| (used - packet.payload.len()..used, packet.destination, used)))
    }

    fn encode(&mut self, packet: &[u8], to: &Destination, out: &mut Vec<u8>) -> io::Result<()> {
        if packet.len() > MAX_PACKET {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("packet too long: {}", packet.len()),
            ));
        }
        let encoded = Packet {
            destination: to.clone(),
            payload: packet.to_vec(),
        }
        .encode()
        .map_err(io::Error::other)?;
        out.append(&mut self.head);
        out.extend_from_slice(&encoded);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use crate::{conn, udp};
    use std::io;
    use std::pin::Pin;
    use std::sync::Arc;
    use std::task::{Context, Poll};
    use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
    struct CountEof {
        polls: Arc<std::sync::atomic::AtomicUsize>,
    }
    impl AsyncRead for CountEof {
        fn poll_read(
            self: Pin<&mut Self>,
            _: &mut Context<'_>,
            _: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            if self.polls.fetch_add(1, std::sync::atomic::Ordering::SeqCst) > 8 {
                Poll::Ready(Err(io::Error::other("probe stopped repeated EOF")))
            } else {
                Poll::Ready(Ok(()))
            }
        }
    }
    impl AsyncWrite for CountEof {
        fn poll_write(
            self: Pin<&mut Self>,
            _: &mut Context<'_>,
            b: &[u8],
        ) -> Poll<io::Result<usize>> {
            Poll::Ready(Ok(b.len()))
        }
        fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
        fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }
    #[tokio::test]
    async fn trojan_truncated_packet_stops_on_eof() {
        use ours_api::PacketConn;
        let polls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let transport = conn::Conn::Other(Box::new(CountEof {
            polls: Arc::clone(&polls),
        }));
        let mut flow = udp::server(transport, vec![1]);
        let result = std::future::poll_fn(|cx| flow.poll_recv(cx)).await;
        assert!(
            polls.load(std::sync::atomic::Ordering::SeqCst) <= 1,
            "EOF polled {} times; result={result:?}",
            polls.load(std::sync::atomic::Ordering::SeqCst)
        );
    }

    #[tokio::test]
    async fn control_trojan_empty_eof_stops() {
        use ours_api::PacketConn;
        let polls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let transport = conn::Conn::Other(Box::new(CountEof {
            polls: Arc::clone(&polls),
        }));
        let mut flow = udp::server(transport, vec![]);
        assert!(std::future::poll_fn(|cx| flow.poll_recv(cx)).await.is_err());
        assert_eq!(polls.load(std::sync::atomic::Ordering::SeqCst), 1);
    }
}
