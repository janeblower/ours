//! What Trojan runs over, and the wrapper an inbound hands the relay: the request is read before
//! anything else, and what was read past it goes back out to the relay first.

use std::io;
use std::pin::Pin;
use std::task::{Context, Poll, ready};

use ours_api::Stream;
use ours_api::stream::{AsyncStream, ReadForm, Side, Splice, WriteForm};
use ours_tls13::KernelStream;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::TcpStream;

/// The connection under Trojan: a socket, TLS this crate carries, or TLS the kernel carries.
pub(crate) enum Conn {
    Tcp(TcpStream),
    Transport(Stream),
    /// TLS 1.3 carried on by the TLS module's own stream, in the process or in the kernel.
    Tls(Box<KernelStream>),
    /// Older TLS, or a stream another outbound produced.
    Other(Box<dyn AsyncStream>),
}

/// The TLS 1.3 stream of the TLS module, which the relay and the kernel reach under.
fn downcast_tls(stream: Box<dyn Splice>) -> Result<Box<KernelStream>, Box<dyn Splice>> {
    use std::any::Any;

    if (stream.as_ref() as &dyn Any).is::<KernelStream>() {
        Ok((stream as Box<dyn Any>)
            .downcast()
            .expect("checked the TLS stream type"))
    } else {
        Err(stream)
    }
}

impl From<Stream> for Conn {
    fn from(stream: Stream) -> Conn {
        match stream {
            Stream::Tcp(tcp) => Conn::Tcp(tcp),
            Stream::Spliced(stream) => match downcast_tls(stream) {
                Ok(tls) => Conn::Tls(tls),
                Err(stream) => Conn::Transport(Stream::Spliced(stream)),
            },
            Stream::Boxed(stream) => Conn::Other(stream),
        }
    }
}

impl Conn {
    pub(crate) fn read_form(&mut self) -> ReadForm<'_> {
        match self {
            Conn::Tcp(tcp) => ReadForm::Raw(Side::Tcp(tcp)),
            Conn::Transport(stream) => match stream.read_form() {
                ReadForm::Pieces(reader) => ReadForm::Pieces(reader),
                ReadForm::Ranges(reader) => ReadForm::Ranges(reader),
                form => form.raw_only(),
            },
            #[cfg(feature = "unstable-ktls")]
            Conn::Tls(tls) if tls.kernel().1 => ReadForm::Raw(Side::Tls(tls.as_mut())),
            _ => ReadForm::Copy,
        }
    }

    pub(crate) fn write_form(&mut self) -> WriteForm<'_> {
        match self {
            Conn::Tcp(tcp) => WriteForm::Raw(Side::Tcp(tcp)),
            Conn::Transport(stream) => stream.write_form(),
            #[cfg(feature = "unstable-ktls")]
            Conn::Tls(tls) if tls.kernel().0 => WriteForm::Raw(Side::Tls(tls.as_mut())),
            _ => WriteForm::Copy,
        }
    }

    /// A duplicate of the socket under the connection, for TCP Brutal; none under a transport,
    /// older TLS or another outbound.
    #[cfg(feature = "mux")]
    pub(crate) fn socket(&self) -> Option<std::os::fd::OwnedFd> {
        use std::os::fd::AsFd;
        let socket = match self {
            Conn::Tcp(tcp) => tcp,
            Conn::Tls(tls) => tls.get_ref(),
            _ => return None,
        };
        socket.as_fd().try_clone_to_owned().ok()
    }

    pub(crate) fn take_pending(&mut self) -> Vec<u8> {
        match self {
            Conn::Tls(tls) => tls.take_pending(),
            Conn::Transport(stream) => stream.take_read_pending(),
            _ => Vec::new(),
        }
    }

    /// Ends a connection the inbound refuses, of which `read` was read: what a web server
    /// answers, then close_notify and FIN; a transport's stream closes as the transport closes
    /// one. `alpn` is what TLS agreed on; the answer is dated by `clock`.
    pub(crate) async fn refuse(self, read: Vec<u8>, alpn: &str, clock: &ours_clock::Clock) {
        match self {
            Conn::Transport(stream) => ours_proto::decoy::close(stream).await,
            conn => {
                ours_proto::decoy::answer(conn.into_stream(Vec::new()), read, alpn, clock).await
            }
        }
    }

    /// The same connection as a core stream, carrying `pending` first.
    pub(crate) fn into_stream(self, pending: Vec<u8>) -> Stream {
        if pending.is_empty() {
            return match self {
                Conn::Tcp(tcp) => Stream::Tcp(tcp),
                Conn::Transport(stream) => stream,
                Conn::Tls(tls) => Stream::Spliced(tls),
                Conn::Other(other) => Stream::Boxed(Box::new(BoxedIo(other))),
            };
        }
        Stream::Spliced(Box::new(ServerStream {
            conn: self,
            pending,
            at: 0,
        }))
    }
}

impl AsyncRead for Conn {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Conn::Tcp(tcp) => Pin::new(tcp).poll_read(cx, buf),
            Conn::Transport(stream) => Pin::new(stream).poll_read(cx, buf),
            Conn::Tls(tls) => Pin::new(tls.as_mut()).poll_read(cx, buf),
            Conn::Other(other) => Pin::new(other.as_mut()).poll_read(cx, buf),
        }
    }
}

impl AsyncWrite for Conn {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        match self.get_mut() {
            Conn::Tcp(tcp) => Pin::new(tcp).poll_write(cx, buf),
            Conn::Transport(stream) => Pin::new(stream).poll_write(cx, buf),
            Conn::Tls(tls) => Pin::new(tls.as_mut()).poll_write(cx, buf),
            Conn::Other(other) => Pin::new(other.as_mut()).poll_write(cx, buf),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Conn::Tcp(tcp) => Pin::new(tcp).poll_flush(cx),
            Conn::Transport(stream) => Pin::new(stream).poll_flush(cx),
            Conn::Tls(tls) => Pin::new(tls.as_mut()).poll_flush(cx),
            Conn::Other(other) => Pin::new(other.as_mut()).poll_flush(cx),
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Conn::Tcp(tcp) => Pin::new(tcp).poll_shutdown(cx),
            Conn::Transport(stream) => Pin::new(stream).poll_shutdown(cx),
            Conn::Tls(tls) => Pin::new(tls.as_mut()).poll_shutdown(cx),
            Conn::Other(other) => Pin::new(other.as_mut()).poll_shutdown(cx),
        }
    }
}

/// An inbound connection after its request: what was read past the request comes first, then the
/// connection, whose directions the relay may hand to splice once the pending bytes are out.
pub(crate) struct ServerStream {
    conn: Conn,
    pending: Vec<u8>,
    at: usize,
}

impl AsyncRead for ServerStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if this.at < this.pending.len() {
            let n = buf.remaining().min(this.pending.len() - this.at);
            buf.put_slice(&this.pending[this.at..this.at + n]);
            this.at += n;
            if this.at == this.pending.len() {
                this.pending = Vec::new();
                this.at = 0;
            }
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut this.conn).poll_read(cx, buf)
    }
}

impl AsyncWrite for ServerStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.get_mut().conn).poll_write(cx, buf)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().conn).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().conn).poll_shutdown(cx)
    }
}

impl Splice for ServerStream {
    fn copy_buffer_size(&self) -> Option<usize> {
        match &self.conn {
            Conn::Transport(stream) => stream.copy_buffer_size(),
            _ => None,
        }
    }

    fn read_form(&mut self) -> ReadForm<'_> {
        if self.at < self.pending.len() {
            return ReadForm::Copy;
        }
        self.conn.read_form()
    }

    fn take_read_pending(&mut self) -> Vec<u8> {
        let mut pending = std::mem::take(&mut self.pending).split_off(self.at);
        self.at = 0;
        pending.extend(self.conn.take_pending());
        pending
    }

    fn write_form(&mut self) -> WriteForm<'_> {
        self.conn.write_form()
    }

    fn take_write_head(&mut self) -> Vec<u8> {
        Vec::new()
    }

    fn put_back(&mut self, _data: Vec<u8>) {}
}

/// A connection behind a trait object, as a core stream needs one.
struct BoxedIo(Box<dyn AsyncStream>);

impl AsyncRead for BoxedIo {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().0).poll_read(cx, buf)
    }
}

impl AsyncWrite for BoxedIo {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.get_mut().0).poll_write(cx, buf)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().0).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().0).poll_shutdown(cx)
    }
}

/// Reads the request off `conn`, after `data` was read off it already, up to `max` bytes; gives
/// back what came after it.
pub(crate) async fn read_request_after(
    conn: &mut Conn,
    mut data: Vec<u8>,
    max: usize,
) -> io::Result<(crate::protocol::Request, Vec<u8>)> {
    let mut chunk = vec![0u8; 4096];
    loop {
        if !data.is_empty() {
            if let Some((request, used)) =
                crate::protocol::read_request(&data).map_err(crate::protocol::invalid)?
            {
                return Ok((request, data.split_off(used)));
            }
            if data.len() > max {
                return Err(crate::protocol::invalid("request too long"));
            }
        }
        let read = read_some(conn, &mut chunk).await?;
        if read == 0 {
            return Err(io::ErrorKind::UnexpectedEof.into());
        }
        data.extend_from_slice(&chunk[..read]);
    }
}

pub(crate) async fn read_some(conn: &mut Conn, buf: &mut [u8]) -> io::Result<usize> {
    std::future::poll_fn(|cx| {
        let mut read = ReadBuf::new(buf);
        ready!(Pin::new(&mut *conn).poll_read(cx, &mut read))?;
        Poll::Ready(Ok(read.filled().len()))
    })
    .await
}
