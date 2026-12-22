//! Optional connection interruption. Ordinary group streams stay transparent and spliceable.
use ours_api::{BoxFuture, Destination, PacketConn, Stream};
use ours_atomic64::AtomicU64;
use ours_bufpool::Buf;
use std::{
    io,
    pin::Pin,
    sync::{Arc, atomic::Ordering},
    task::{Context, Poll},
};
use tokio::{
    io::{AsyncRead, AsyncWrite, ReadBuf},
    sync::watch,
};
pub(crate) struct Epoch {
    version: AtomicU64,
    changed: watch::Sender<u64>,
}
impl Epoch {
    pub fn new() -> Arc<Self> {
        let (changed, _) = watch::channel(0);
        Arc::new(Self {
            version: AtomicU64::new(0),
            changed,
        })
    }
    pub fn switch(&self) {
        let next = self.version.fetch_add(1, Ordering::AcqRel) + 1;
        self.changed.send_replace(next);
    }
    pub fn pin(self: &Arc<Self>) -> PinnedEpoch {
        PinnedEpoch {
            epoch: Arc::clone(self),
            version: self.version.load(Ordering::Acquire),
        }
    }
}
/// The epoch a member was picked in.
#[derive(Clone)]
pub(crate) struct PinnedEpoch {
    epoch: Arc<Epoch>,
    version: u64,
}
impl PinnedEpoch {
    pub fn subscribe(self) -> Signal {
        let mut receiver = self.epoch.changed.subscribe();
        Signal {
            epoch: self.epoch,
            version: self.version,
            changed: Box::pin(async move {
                let _ = receiver.changed().await;
            }),
        }
    }
}
pub(crate) fn interrupted() -> io::Error {
    io::Error::new(
        io::ErrorKind::ConnectionAborted,
        "outbound group selection changed",
    )
}
pub(crate) struct Signal {
    epoch: Arc<Epoch>,
    version: u64,
    changed: BoxFuture<'static, ()>,
}
impl Signal {
    fn check(&self) -> io::Result<()> {
        if self.epoch.version.load(Ordering::Acquire) == self.version {
            Ok(())
        } else {
            Err(interrupted())
        }
    }
    pub fn poll(&mut self, cx: &mut Context<'_>) -> Poll<()> {
        if self.check().is_err() {
            return Poll::Ready(());
        }
        self.changed.as_mut().poll(cx)
    }
    fn ready(&mut self, cx: &mut Context<'_>) -> io::Result<()> {
        if self.poll(cx).is_ready() {
            Err(interrupted())
        } else {
            Ok(())
        }
    }
    pub fn stream(self, inner: Stream) -> Stream {
        Stream::Boxed(Box::new(InterruptedStream {
            inner,
            signal: self,
        }))
    }
    pub fn packet(self, inner: Box<dyn PacketConn>) -> Box<dyn PacketConn> {
        Box::new(InterruptedPacket {
            inner,
            signal: self,
        })
    }
}
struct InterruptedStream {
    inner: Stream,
    signal: Signal,
}
impl AsyncRead for InterruptedStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        this.signal.ready(cx)?;
        Pin::new(&mut this.inner).poll_read(cx, buf)
    }
}
impl AsyncWrite for InterruptedStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        this.signal.ready(cx)?;
        Pin::new(&mut this.inner).poll_write(cx, data)
    }
    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        this.signal.ready(cx)?;
        Pin::new(&mut this.inner).poll_flush(cx)
    }
    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        this.signal.ready(cx)?;
        Pin::new(&mut this.inner).poll_shutdown(cx)
    }
}
struct InterruptedPacket {
    inner: Box<dyn PacketConn>,
    signal: Signal,
}
impl PacketConn for InterruptedPacket {
    fn enable_batching(&mut self) {
        self.inner.enable_batching();
    }
    fn poll_recv(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<(Buf, Destination)>> {
        self.signal.ready(cx)?;
        self.inner.poll_recv(cx)
    }
    fn poll_send_ready(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.signal.ready(cx)?;
        self.inner.poll_send_ready(cx)
    }
    fn poll_flush(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.signal.ready(cx)?;
        self.inner.poll_flush(cx)
    }
    fn send(&mut self, packet: Buf, destination: &Destination) -> io::Result<()> {
        self.signal.check()?;
        self.inner.send(packet, destination)
    }
}
