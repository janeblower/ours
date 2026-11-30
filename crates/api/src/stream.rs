//! Connections as protocols hand them over: byte streams and packet flows.

use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::TcpStream;

use crate::session::Destination;
use ours_bufpool::Buf;

pub use ours_net_sys::stream::{
    AsyncStream, ReadForm, ReadPieces, ReadRanges, Splice, WriteForm, WriteFrom, WriteOwned,
    WriteRecords,
};

/// A byte stream. A plain TCP connection stays visible as such, and so does one whose TLS the
/// kernel handles, so a relay between two of them can move data in the kernel instead of through
/// a buffer.
pub enum Stream {
    Tcp(TcpStream),
    /// A protocol over a socket, each of whose directions may come to need the process no more.
    Spliced(Box<dyn Splice>),
    Boxed(Box<dyn AsyncStream>),
}

pub use ours_net_sys::splice::Side;

pub use ours_net_sys::ReadInto;

impl Stream {
    /// Preferred plaintext copy size of a framed protocol, if it has one.
    pub fn copy_buffer_size(&self) -> Option<usize> {
        match self {
            Stream::Spliced(stream) => stream.copy_buffer_size(),
            _ => None,
        }
    }

    /// The form reads take now: a plain TCP connection is a raw side.
    pub fn read_form(&mut self) -> ReadForm<'_> {
        match self {
            Stream::Tcp(tcp) => ReadForm::Raw(Side::Tcp(tcp)),
            Stream::Spliced(stream) => stream.read_form(),
            Stream::Boxed(_) => ReadForm::Copy,
        }
    }

    /// The form writes take now: a plain TCP connection is a raw side.
    pub fn write_form(&mut self) -> WriteForm<'_> {
        match self {
            Stream::Tcp(tcp) => WriteForm::Raw(Side::Tcp(tcp)),
            Stream::Spliced(stream) => stream.write_form(),
            Stream::Boxed(_) => WriteForm::Copy,
        }
    }

    /// What was read in the process and not yet returned, once reads go to splice.
    pub fn take_read_pending(&mut self) -> Vec<u8> {
        match self {
            Stream::Spliced(stream) => stream.take_read_pending(),
            _ => Vec::new(),
        }
    }

    /// What the protocol has yet to send first, once writes go to splice.
    pub fn take_write_head(&mut self) -> Vec<u8> {
        match self {
            Stream::Spliced(stream) => stream.take_write_head(),
            _ => Vec::new(),
        }
    }
}

impl AsyncRead for Stream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Stream::Tcp(stream) => Pin::new(stream).poll_read(cx, buf),
            Stream::Spliced(stream) => Pin::new(stream.as_mut()).poll_read(cx, buf),
            Stream::Boxed(stream) => Pin::new(stream.as_mut()).poll_read(cx, buf),
        }
    }
}

impl AsyncWrite for Stream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        match self.get_mut() {
            Stream::Tcp(stream) => Pin::new(stream).poll_write(cx, buf),
            Stream::Spliced(stream) => Pin::new(stream.as_mut()).poll_write(cx, buf),
            Stream::Boxed(stream) => Pin::new(stream.as_mut()).poll_write(cx, buf),
        }
    }

    fn poll_write_vectored(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        match self.get_mut() {
            Stream::Tcp(stream) => Pin::new(stream).poll_write_vectored(cx, bufs),
            Stream::Spliced(stream) => Pin::new(stream.as_mut()).poll_write_vectored(cx, bufs),
            Stream::Boxed(stream) => Pin::new(stream.as_mut()).poll_write_vectored(cx, bufs),
        }
    }

    fn is_write_vectored(&self) -> bool {
        match self {
            Stream::Tcp(stream) => stream.is_write_vectored(),
            Stream::Spliced(stream) => stream.supports_vectored_writes(),
            Stream::Boxed(stream) => stream.is_write_vectored(),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Stream::Tcp(stream) => Pin::new(stream).poll_flush(cx),
            Stream::Spliced(stream) => Pin::new(stream.as_mut()).poll_flush(cx),
            Stream::Boxed(stream) => Pin::new(stream.as_mut()).poll_flush(cx),
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Stream::Tcp(stream) => Pin::new(stream).poll_shutdown(cx),
            Stream::Spliced(stream) => Pin::new(stream.as_mut()).poll_shutdown(cx),
            Stream::Boxed(stream) => Pin::new(stream.as_mut()).poll_shutdown(cx),
        }
    }
}

/// A flow of packets, each with the address it came from or goes to.
///
/// A packet arrives in a buffer taken from a pool only once there is data, so an idle flow holds
/// no buffer. Sending never waits: once [`PacketConn::poll_send_ready`] has said so, a packet that
/// still does not fit is dropped, as the network itself would do.
pub trait PacketConn: Send {
    /// Relay opt-in: retain a bounded write batch until poll_flush. Standalone callers
    /// keep scalar send semantics unless they explicitly enable batching.
    fn enable_batching(&mut self) {}
    /// The next packet and, on the inbound side, the address it was sent to; on the outbound
    /// side, the address it came from.
    fn poll_recv(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<(Buf, Destination)>>;

    fn poll_send_ready(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>>;

    /// Sends what a flow queued; the relay calls it once the other side has nothing more for
    /// now, so a flow can gather packets that arrive together into one write.
    fn poll_flush(&mut self, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    /// Sends a packet to `destination`, or on the inbound side back to the client as if it came
    /// from `destination`.
    fn send(&mut self, packet: Buf, destination: &Destination) -> io::Result<()>;
}

/// A stream that first gives back data already read from it, for sniffing.
pub struct Prefixed {
    prefix: Vec<u8>,
    read: usize,
    inner: Box<dyn AsyncStream>,
}

impl Prefixed {
    pub fn new(prefix: Vec<u8>, inner: Box<dyn AsyncStream>) -> Self {
        Prefixed {
            prefix,
            read: 0,
            inner,
        }
    }
}

impl AsyncRead for Prefixed {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if self.read < self.prefix.len() {
            let n = buf.remaining().min(self.prefix.len() - self.read);
            buf.put_slice(&self.prefix[self.read..self.read + n]);
            self.read += n;
            if self.read == self.prefix.len() {
                self.prefix = Vec::new();
                self.read = 0;
            }
            return Poll::Ready(Ok(()));
        }
        Pin::new(self.inner.as_mut()).poll_read(cx, buf)
    }
}

impl AsyncWrite for Prefixed {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(self.inner.as_mut()).poll_write(cx, buf)
    }

    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        Pin::new(self.inner.as_mut()).poll_write_vectored(cx, bufs)
    }

    fn is_write_vectored(&self) -> bool {
        self.inner.is_write_vectored()
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(self.inner.as_mut()).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(self.inner.as_mut()).poll_shutdown(cx)
    }
}

/// A packet flow that first gives back packets already received from it, for sniffing.
pub struct Queued {
    queued: std::collections::VecDeque<(Buf, Destination)>,
    inner: Box<dyn PacketConn>,
}

impl Queued {
    pub fn new(
        queued: std::collections::VecDeque<(Buf, Destination)>,
        inner: Box<dyn PacketConn>,
    ) -> Self {
        Queued { queued, inner }
    }
}

impl PacketConn for Queued {
    fn enable_batching(&mut self) {
        self.inner.enable_batching();
    }
    fn poll_recv(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<(Buf, Destination)>> {
        match self.queued.pop_front() {
            Some(packet) => Poll::Ready(Ok(packet)),
            None => self.inner.poll_recv(cx),
        }
    }

    fn poll_send_ready(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.inner.poll_send_ready(cx)
    }

    fn poll_flush(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.inner.poll_flush(cx)
    }

    fn send(&mut self, packet: Buf, destination: &Destination) -> io::Result<()> {
        self.inner.send(packet, destination)
    }
}

tokio::task_local! {
    static DIALED_SOCKET: std::cell::RefCell<Option<std::os::fd::OwnedFd>>;
}

/// Runs `dial` and keeps a duplicate of the first TCP socket a dialer opens inside it: the socket
/// under whatever layers the dial puts on top, for settings that only the socket takes, such as
/// TCP Brutal on a multiplexed session.
pub async fn capture_socket<F: std::future::Future>(
    dial: F,
) -> (F::Output, Option<std::os::fd::OwnedFd>) {
    DIALED_SOCKET
        .scope(std::cell::RefCell::new(None), async {
            let output = dial.await;
            (
                output,
                DIALED_SOCKET.with(|socket| socket.borrow_mut().take()),
            )
        })
        .await
}

/// What a dialer calls for each TCP connection it opens; outside [`capture_socket`] it does
/// nothing.
pub fn offer_socket(socket: &TcpStream) {
    let _ = DIALED_SOCKET.try_with(|slot| {
        let mut slot = slot.borrow_mut();
        if slot.is_none() {
            *slot = std::os::fd::AsFd::as_fd(socket).try_clone_to_owned().ok();
        }
    });
}

/// A failure the proxy server reported in its transport, such as a gRPC status or an HTTP status
/// other than success, as opposed to a connection that broke. It is carried inside an
/// [`io::Error`] so that whoever ends the connection can tell the server's answer apart.
#[derive(Debug)]
pub struct ServerStatus(pub String);

impl ServerStatus {
    pub fn error(kind: io::ErrorKind, message: String) -> io::Error {
        io::Error::new(kind, ServerStatus(message))
    }

    /// Whether `error`, or an error it wraps, is a [`ServerStatus`].
    pub fn is_in(error: &io::Error) -> bool {
        let mut cause: Option<&(dyn std::error::Error + 'static)> =
            error.get_ref().map(|inner| inner as _);
        while let Some(error) = cause {
            if error.is::<ServerStatus>() {
                return true;
            }
            // An io::Error gives as its source the source of what it wraps, skipping that.
            cause = match error.downcast_ref::<io::Error>() {
                Some(io) => io.get_ref().map(|inner| inner as _),
                None => error.source(),
            };
        }
        false
    }
}

impl std::fmt::Display for ServerStatus {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for ServerStatus {}
