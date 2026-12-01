//! UDP inside a Trojan TCP connection: every packet is a destination, a length, a CRLF and its
//! payload, both up and down (`transport/trojan/protocol.go` of sing-box 1.14.4).
//!
//! What a write takes waits and leaves with the next flush, so a burst of packets fills TLS records
//! instead of taking one each. The first write of a client carries the request header ahead of the
//! first packet.

use std::io;
use std::pin::Pin;
use std::task::{Context, Poll, ready};

use ours_api::{Destination, PacketConn as PacketFlow};
use ours_bufpool::{Buf, packet_buf};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

use crate::conn::Conn;
use crate::protocol::{MAX_PACKET, Packet, read_packet};

/// Queued beyond this, sending waits; a packet that does not fit even so is dropped.
const QUEUE_SOFT: usize = 1024 * 1024;
const READ_CHUNK: usize = 64 * 1024;

/// A Trojan UDP connection as a packet flow.
pub struct PacketConn {
    conn: Conn,
    /// The request header, sent with the first packet and never on its own.
    head: Vec<u8>,
    /// The destination the request named, which a flow without packets still reports.
    initial: Destination,
    out: Vec<u8>,
    out_at: usize,
    input: Vec<u8>,
    input_at: usize,
}

impl PacketConn {
    /// A client's flow: `head` is the request, sent ahead of the first packet.
    pub(crate) fn client(conn: Conn, head: Vec<u8>, initial: Destination) -> PacketConn {
        PacketConn {
            conn,
            head,
            initial,
            out: Vec::new(),
            out_at: 0,
            input: Vec::new(),
            input_at: 0,
        }
    }

    /// A server's flow: the request is already read, and `pending` is what came after it.
    pub(crate) fn server(conn: Conn, pending: Vec<u8>, initial: Destination) -> PacketConn {
        PacketConn {
            conn,
            head: Vec::new(),
            initial,
            out: Vec::new(),
            out_at: 0,
            input: pending,
            input_at: 0,
        }
    }

    /// The destination the request named.
    pub fn initial(&self) -> &Destination {
        &self.initial
    }

    fn queued(&self) -> usize {
        self.out.len() - self.out_at
    }

    /// The request goes out with the first packet; if nothing was sent yet, it goes alone.
    fn queue_head(&mut self) {
        if self.head.is_empty() {
            return;
        }
        let head = std::mem::take(&mut self.head);
        self.out.extend_from_slice(&head);
    }

    fn encode(&self, packet: &[u8], destination: &Destination) -> io::Result<Vec<u8>> {
        if packet.len() > MAX_PACKET {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("packet too long: {}", packet.len()),
            ));
        }
        Packet {
            destination: destination.clone(),
            payload: packet.to_vec(),
        }
        .encode()
        .map_err(io::Error::other)
    }

    fn poll_send(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        while self.out_at < self.out.len() {
            let written =
                ready!(Pin::new(&mut self.conn).poll_write(cx, &self.out[self.out_at..]))?;
            if written == 0 {
                return Poll::Ready(Err(io::ErrorKind::WriteZero.into()));
            }
            self.out_at += written;
        }
        self.out.clear();
        self.out_at = 0;
        Pin::new(&mut self.conn).poll_flush(cx)
    }

    /// Reads more, keeping what is unread in front.
    fn poll_fill(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if self.input_at > 0 {
            self.input.drain(..self.input_at);
            self.input_at = 0;
        }
        let have = self.input.len();
        self.input.resize(have + READ_CHUNK, 0);
        let mut read = ReadBuf::new(&mut self.input[have..]);
        let polled = Pin::new(&mut self.conn).poll_read(cx, &mut read);
        let n = read.filled().len();
        self.input.truncate(have + n);
        ready!(polled)?;
        // The peer closed: what is left has no packet end, so the flow is over.
        if n == 0 {
            return Poll::Ready(Err(io::ErrorKind::UnexpectedEof.into()));
        }
        Poll::Ready(Ok(()))
    }

    /// Takes the next whole packet off the input, if one is there.
    fn take_packet(&mut self) -> io::Result<Option<(Buf, Destination)>> {
        let Some((packet, used)) = read_packet(&self.input[self.input_at..])
            .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?
        else {
            return Ok(None);
        };
        self.input_at += used;
        let mut buf = packet_buf(packet.payload.len());
        buf.extend_from_slice(&packet.payload)
            .expect("a packet buffer holds its size class");
        Ok(Some((buf, packet.destination)))
    }
}

impl PacketFlow for PacketConn {
    fn poll_recv(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<(Buf, Destination)>> {
        // The relay polls receiving whenever it wakes: queued packets go out from here too, so a
        // packet sent by a user who does not then flush still leaves.
        if self.out_at < self.out.len()
            && let Poll::Ready(Err(error)) = self.poll_send(cx)
        {
            return Poll::Ready(Err(error));
        }
        loop {
            if let Some(packet) = self.take_packet()? {
                return Poll::Ready(Ok(packet));
            }
            ready!(self.poll_fill(cx))?;
        }
    }

    fn poll_send_ready(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if self.queued() < QUEUE_SOFT {
            return Poll::Ready(Ok(()));
        }
        self.poll_send(cx)
    }

    fn poll_flush(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        // The relay flushes after a round of packets: whatever was gathered goes out together,
        // and a single packet still has to leave now.
        self.poll_send(cx)
    }

    fn send(&mut self, packet: Buf, destination: &Destination) -> io::Result<()> {
        self.queue_head();
        let encoded = self.encode(&packet, destination)?;
        self.out.extend_from_slice(&encoded);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{conn, udp};
    use std::sync::Arc;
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
        let mut flow = udp::PacketConn::server(
            transport,
            vec![1],
            "127.0.0.1:53"
                .parse::<std::net::SocketAddr>()
                .unwrap()
                .into(),
        );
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
        let mut flow = udp::PacketConn::server(
            transport,
            vec![],
            "127.0.0.1:53"
                .parse::<std::net::SocketAddr>()
                .unwrap()
                .into(),
        );
        assert!(std::future::poll_fn(|cx| flow.poll_recv(cx)).await.is_err());
        assert_eq!(polls.load(std::sync::atomic::Ordering::SeqCst), 1);
    }
}
