//! UDP over a sing-mux stream (`client_conn.go`, `server_conn.go`): each packet after its length,
//! to the stream's one destination, or, with `packet_addr`, after its SOCKS address too.
//!
//! Packets taken while the stream cannot write are queued and go out together.

use std::io;
use std::pin::Pin;
use std::task::{Context, Poll, ready};

use ours_api::{Destination, PacketConn};
use ours_bufpool::{Buf, packet_buf};
use ours_wire::addr::Variant;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

/// Queued up to this, packets wait for a flush to go out together.
const BATCH: usize = 64 * 1024;
/// Queued beyond this, sending waits; a packet that does not fit even so is dropped.
const QUEUE_SOFT: usize = 256 * 1024;
const QUEUE_HARD: usize = 1024 * 1024;
const READ_CHUNK: usize = 64 * 1024;

pub struct MuxPacketConn<S> {
    stream: S,
    /// Every packet carries its address.
    addressed: bool,
    destination: Destination,
    out: Vec<u8>,
    out_at: usize,
    input: Vec<u8>,
    input_at: usize,
    closed: bool,
}

impl<S: AsyncRead + AsyncWrite + Unpin> MuxPacketConn<S> {
    pub fn new(stream: S, addressed: bool, destination: Destination) -> MuxPacketConn<S> {
        MuxPacketConn {
            stream,
            addressed,
            destination,
            out: Vec::new(),
            out_at: 0,
            input: Vec::new(),
            input_at: 0,
            closed: false,
        }
    }

    /// The destination of the first packet, which stays queued: what an addressed stream is
    /// routed by.
    pub async fn first_destination(&mut self) -> io::Result<Destination> {
        std::future::poll_fn(|cx| {
            loop {
                if let Some((_, destination, _)) = self.parse()? {
                    return Poll::Ready(Ok(destination));
                }
                ready!(self.poll_fill(cx))?;
            }
        })
        .await
    }

    fn poll_send(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        while self.out_at < self.out.len() {
            let written =
                ready!(Pin::new(&mut self.stream).poll_write(cx, &self.out[self.out_at..]))?;
            if written == 0 {
                return Poll::Ready(Err(io::ErrorKind::WriteZero.into()));
            }
            self.out_at += written;
        }
        self.out.clear();
        self.out_at = 0;
        Pin::new(&mut self.stream).poll_flush(cx)
    }

    fn poll_fill(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if self.input_at > 0 {
            self.input.drain(..self.input_at);
            self.input_at = 0;
        }
        let have = self.input.len();
        self.input.resize(have + READ_CHUNK, 0);
        let mut read = ReadBuf::new(&mut self.input[have..]);
        let polled = Pin::new(&mut self.stream).poll_read(cx, &mut read);
        let n = read.filled().len();
        self.input.truncate(have + n);
        ready!(polled)?;
        if n == 0 {
            self.closed = true;
            return Poll::Ready(Err(io::ErrorKind::UnexpectedEof.into()));
        }
        Poll::Ready(Ok(()))
    }

    /// The next whole packet in the input: its payload's range, its address and its length.
    fn parse(&self) -> io::Result<Option<(std::ops::Range<usize>, Destination, usize)>> {
        let data = &self.input[self.input_at..];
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
        let start = self.input_at + header + 2;
        Ok(Some((
            start..start + length,
            destination,
            header + 2 + length,
        )))
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin + Send> PacketConn for MuxPacketConn<S> {
    fn poll_recv(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<(Buf, Destination)>> {
        // The relay polls receiving whenever it wakes: queued packets go out from here too.
        if let Poll::Ready(Err(error)) = self.poll_send(cx) {
            return Poll::Ready(Err(error));
        }
        loop {
            if let Some((payload, destination, used)) = self.parse()? {
                let mut packet = packet_buf(payload.len());
                packet
                    .extend_from_slice(&self.input[payload])
                    .expect("a packet buffer holds its size class");
                self.input_at += used;
                return Poll::Ready(Ok((packet, destination)));
            }
            if self.closed {
                return Poll::Ready(Err(io::ErrorKind::UnexpectedEof.into()));
            }
            ready!(self.poll_fill(cx))?;
        }
    }

    fn poll_send_ready(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if self.out.len() - self.out_at >= BATCH
            && let Poll::Ready(Err(error)) = self.poll_send(cx)
        {
            return Poll::Ready(Err(error));
        }
        if self.out.len() - self.out_at < QUEUE_SOFT {
            Poll::Ready(Ok(()))
        } else {
            Poll::Pending
        }
    }

    fn poll_flush(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.poll_send(cx)
    }

    fn send(&mut self, packet: Buf, destination: &Destination) -> io::Result<()> {
        if packet.len() > usize::from(u16::MAX)
            || self.out.len() - self.out_at + packet.len() > QUEUE_HARD
        {
            return Err(io::ErrorKind::WouldBlock.into());
        }
        if self.addressed {
            let mut address = Vec::with_capacity(32);
            destination.write(Variant::SING, &mut address)?;
            self.out.extend_from_slice(&address);
        }
        self.out
            .extend_from_slice(&(packet.len() as u16).to_be_bytes());
        self.out.extend_from_slice(&packet);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn socket(address: &str) -> Destination {
        Destination::Socket(address.parse().unwrap())
    }

    fn conn(addressed: bool) -> MuxPacketConn<tokio::io::Empty> {
        MuxPacketConn::new(tokio::io::empty(), addressed, socket("0.0.0.0:0"))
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
            for split in 0..frame.len() {
                let mut conn = conn(true);
                conn.input.extend_from_slice(&frame[..split]);
                assert!(
                    conn.parse().unwrap().is_none(),
                    "split={split} destination={destination}"
                );
                conn.input.extend_from_slice(&frame[split..]);
                let (payload, address, used) = conn.parse().unwrap().unwrap();
                assert_eq!(
                    (&conn.input[payload], address, used),
                    (&[1, 2, 3][..], destination.clone(), frame.len())
                );
            }
        }
        let mut conn = conn(true);
        conn.input.push(0xfe);
        assert!(conn.parse().is_err());
    }

    #[test]
    fn plain_packets_go_after_their_length() {
        let mut conn = conn(false);
        conn.send(packet(b"abc"), &socket("1.1.1.1:53")).unwrap();
        assert_eq!(conn.out, [0, 3, b'a', b'b', b'c']);
        conn.input = std::mem::take(&mut conn.out);
        let (payload, address, _) = conn.parse().unwrap().unwrap();
        assert_eq!(
            (&conn.input[payload], address),
            (&b"abc"[..], socket("0.0.0.0:0"))
        );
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
            let mut server = MuxPacketConn::new(server, true, request.destination);
            let (data, address) = std::future::poll_fn(|cx| server.poll_recv(cx))
                .await
                .unwrap();
            server.send(data, &address).unwrap();
            std::future::poll_fn(|cx| server.poll_flush(cx))
                .await
                .unwrap();
        });
        let client = crate::ClientStream::packet(client, destination.clone());
        let mut client = MuxPacketConn::new(client, true, destination.clone());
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
