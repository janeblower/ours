//! Socket UDP batching shared by direct, transparent NAT and framed UDP transports.
use crate::udp::{self, Received};
use ours_bufpool::{Buf, BufPool, packet_buf};
use std::{
    collections::VecDeque,
    io::{self, IoSliceMut},
    net::SocketAddr,
    sync::OnceLock,
    task::{Context, Poll, ready},
};
use tokio::net::UdpSocket;

fn scratch_pool() -> &'static BufPool {
    static POOL: OnceLock<BufPool> = OnceLock::new();
    // A cache of at most four scratch areas per thread, rather than retained scratch per flow.
    POOL.get_or_init(|| BufPool::new(udp::batch_size() * udp::MAX_DATAGRAM, 0, 4))
}
#[derive(Default)]
pub struct Receiver {
    pending: VecDeque<(Buf, Received)>,
    configured: bool,
    single: bool,
}
impl Receiver {
    pub fn poll_recv(
        &mut self,
        socket: &UdpSocket,
        cx: &mut Context<'_>,
    ) -> Poll<io::Result<(Buf, Received)>> {
        let budget = ready!(tokio::task::coop::poll_proceed(cx));
        if let Some(packet) = self.pending.pop_front() {
            budget.made_progress();
            return Poll::Ready(Ok(packet));
        }
        if !self.configured {
            udp::configure(socket);
            self.configured = true;
            self.single = udp::batch_size() == 1;
        }
        loop {
            ready!(socket.poll_recv_ready(cx))?;
            let mut scratch = scratch_pool().get();
            let mut buffers: Vec<_> = scratch
                .spare_mut()
                .chunks_mut(udp::MAX_DATAGRAM)
                .map(IoSliceMut::new)
                .collect();
            let mut batch = !self.single;
            let result = udp::receive(socket, &mut buffers, &mut batch);
            self.single = !batch;
            match result {
                Ok(messages) => {
                    for (index, message) in messages.into_iter().enumerate() {
                        let meta = match message {
                            Ok(meta) => meta,
                            Err(error) => {
                                tracing::debug!("dropped malformed UDP datagram: {error}");
                                continue;
                            }
                        };
                        let data = &scratch.spare_mut()[index * udp::MAX_DATAGRAM..][..meta.len];
                        let size = if meta.segment_size == 0 {
                            meta.len.max(1)
                        } else {
                            meta.segment_size
                        };
                        // chunks() has no element for an empty datagram, which is still a packet.
                        if data.is_empty() {
                            self.pending.push_back((packet_buf(0), meta));
                        } else {
                            for segment in data.chunks(size) {
                                let mut packet = packet_buf(segment.len());
                                packet
                                    .extend_from_slice(segment)
                                    .map_err(io::Error::other)?;
                                self.pending.push_back((
                                    packet,
                                    Received {
                                        len: segment.len(),
                                        ..meta
                                    },
                                ));
                            }
                        }
                    }
                    if let Some(packet) = self.pending.pop_front() {
                        budget.made_progress();
                        return Poll::Ready(Ok(packet));
                    }
                    // Malformed-only batches must also yield under a hostile sender.
                    budget.made_progress();
                    cx.waker().wake_by_ref();
                    return Poll::Pending;
                }
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => continue,
                Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
                Err(error) => return Poll::Ready(Err(error)),
            }
        }
    }
    pub async fn recv(&mut self, socket: &UdpSocket) -> io::Result<(Buf, Received)> {
        std::future::poll_fn(|cx| self.poll_recv(socket, cx)).await
    }

    /// Receives on a listener, backing off and limiting logs if the socket fails repeatedly.
    pub async fn recv_retry(&mut self, socket: &UdpSocket, name: &str) -> (Buf, Received) {
        let mut retry = crate::retry::Retry::default();
        loop {
            match self.recv(socket).await {
                Ok(packet) => return packet,
                Err(error) => retry.failed(name, "receive", error).await,
            }
        }
    }
}

pub struct Sender {
    pending: VecDeque<(Buf, SocketAddr)>,
    batched: bool,
    gso: bool,
    enabled: bool,
    zerocopy: crate::zerocopy::Cache,
    writable: crate::zerocopy::Writable,
}
impl Default for Sender {
    fn default() -> Self {
        Self {
            pending: VecDeque::new(),
            batched: udp::batch_size() > 1,
            gso: udp::offloads_enabled(),
            enabled: false,
            zerocopy: Default::default(),
            writable: Default::default(),
        }
    }
}
impl Sender {
    pub fn batched() -> Self {
        Self {
            enabled: udp::batch_size() > 1,
            ..Default::default()
        }
    }
    pub fn enable_batching(&mut self) {
        self.enabled = udp::batch_size() > 1;
    }
    pub fn poll_ready(&mut self, socket: &UdpSocket, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if !self.enabled {
            return socket.poll_send_ready(cx);
        }
        if self.pending.len() >= udp::batch_size() {
            self.poll_flush(socket, cx)
        } else {
            Poll::Ready(Ok(()))
        }
    }
    /// poll_ready must precede each send, as for PacketConn. Ownership remains here until
    /// accepted by the kernel; a partial send never discards or resends the suffix.
    pub fn send(
        &mut self,
        socket: &UdpSocket,
        packet: Buf,
        destination: SocketAddr,
    ) -> io::Result<()> {
        if !self.enabled {
            return socket.try_send_to(&packet, destination).map(drop);
        }
        if self.pending.len() >= udp::batch_size() {
            return Err(io::ErrorKind::WouldBlock.into());
        }
        self.pending.push_back((packet, destination));
        Ok(())
    }
    pub fn poll_flush(&mut self, socket: &UdpSocket, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        while !self.pending.is_empty() {
            let packets: Vec<_> = self.pending.iter().map(|(p, to)| (&p[..], *to)).collect();
            match ready!(udp::poll_send_with_zerocopy(
                cx,
                socket,
                &packets,
                &mut self.batched,
                &mut self.gso,
                &mut self.zerocopy,
                &mut self.writable,
            )) {
                Ok(0) => return Poll::Ready(Err(io::ErrorKind::WriteZero.into())),
                Ok(sent) => {
                    self.pending.drain(..sent);
                }
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => continue,
                Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
                Err(error) => {
                    // As in the scalar relay, an unsendable datagram is lost. Its valid
                    // neighbours still get a chance, including after a sendmmsg short prefix.
                    tracing::debug!("dropped unsendable UDP datagram: {error}");
                    self.pending.pop_front();
                }
            }
        }
        Poll::Ready(Ok(()))
    }
}
