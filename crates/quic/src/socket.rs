//! The UDP socket a QUIC endpoint runs on when another outbound carries its datagrams.

use std::fmt;
use std::io::{self, IoSliceMut};
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, Waker, ready};

use ours_api::{Destination, PacketConn};
use ours_bufpool::packet_buf;
use ours_quinn_ext::Obfs;
/// What a socket under a QUIC endpoint implements and the runtime that drives it.
pub use quinn::udp::{RecvMeta, Transmit};
pub use quinn::{AsyncUdpSocket, Runtime, TokioRuntime, UdpPoller};

/// QUIC's datagrams carried by an outbound to the server.
pub struct Tunnel {
    conn: Mutex<Box<dyn PacketConn>>,
    remote: SocketAddr,
    obfs: Option<Arc<dyn Obfs>>,
}

impl Tunnel {
    /// Datagrams over `conn`, which quinn knows as coming from `remote` whatever address the
    /// outbound reports.
    pub fn new(
        conn: Box<dyn PacketConn>,
        remote: SocketAddr,
        obfs: Option<Arc<dyn Obfs>>,
    ) -> Arc<Tunnel> {
        Arc::new(Tunnel {
            conn: Mutex::new(conn),
            remote,
            obfs,
        })
    }

    fn conn(&self) -> std::sync::MutexGuard<'_, Box<dyn PacketConn>> {
        self.conn
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }
}

impl fmt::Debug for Tunnel {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Tunnel")
            .field("remote", &self.remote)
            .finish_non_exhaustive()
    }
}

#[derive(Debug)]
struct TunnelPoller(Arc<Tunnel>);

impl UdpPoller for TunnelPoller {
    fn poll_writable(self: Pin<&mut Self>, cx: &mut Context) -> Poll<io::Result<()>> {
        self.0.conn().poll_send_ready(cx)
    }
}

impl AsyncUdpSocket for Tunnel {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
        Box::pin(TunnelPoller(self))
    }

    fn try_send(&self, transmit: &Transmit) -> io::Result<()> {
        let mut conn = self.conn();
        match conn.poll_send_ready(&mut Context::from_waker(Waker::noop())) {
            Poll::Ready(Ok(())) => {}
            Poll::Ready(Err(error)) => return Err(error),
            Poll::Pending => return Err(io::ErrorKind::WouldBlock.into()),
        }
        let destination = Destination::Socket(transmit.destination);
        let mut send = |datagram: &[u8]| {
            let mut packet = packet_buf(datagram.len());
            packet
                .extend_from_slice(datagram)
                .map_err(|_| io::Error::other("packet too large"))?;
            conn.send(packet, &destination)
        };
        match &self.obfs {
            Some(obfs) => obfs.seal(transmit.contents, &mut send)?,
            None => send(transmit.contents)?,
        }
        let _ = conn.poll_flush(&mut Context::from_waker(Waker::noop()));
        Ok(())
    }

    fn poll_recv(
        &self,
        cx: &mut Context,
        bufs: &mut [IoSliceMut<'_>],
        meta: &mut [RecvMeta],
    ) -> Poll<io::Result<usize>> {
        let mut conn = self.conn();
        loop {
            let (packet, _) = ready!(conn.poll_recv(cx))?;
            let length = packet.len().min(bufs[0].len());
            bufs[0][..length].copy_from_slice(&packet[..length]);
            let length = match &self.obfs {
                Some(obfs) => match obfs.open(self.remote, &mut bufs[0], length) {
                    Some(length) => length,
                    None => continue,
                },
                None => length,
            };
            meta[0] = RecvMeta {
                addr: self.remote,
                len: length,
                stride: length,
                ..RecvMeta::default()
            };
            return Poll::Ready(Ok(1));
        }
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        Ok(SocketAddr::from(([0, 0, 0, 0], 0)))
    }

    fn may_fragment(&self) -> bool {
        false
    }
}
