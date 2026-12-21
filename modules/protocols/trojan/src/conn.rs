//! What Trojan runs over, and the wrapper an inbound hands the relay: the request is read before
//! anything else, and what was read past it goes back out to the relay first.

use std::io;
use std::pin::Pin;
use std::task::{Context, Poll, ready};

use ours_api::Stream;
use ours_api::stream::{ReadForm, Side, Splice, WriteForm};
pub(crate) use ours_proto::carrier::Conn;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

fn read_form(conn: &mut Conn) -> ReadForm<'_> {
    match conn {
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

fn write_form(conn: &mut Conn) -> WriteForm<'_> {
    match conn {
        Conn::Tcp(tcp) => WriteForm::Raw(Side::Tcp(tcp)),
        Conn::Transport(stream) => stream.write_form(),
        #[cfg(feature = "unstable-ktls")]
        Conn::Tls(tls) if tls.kernel().0 => WriteForm::Raw(Side::Tls(tls.as_mut())),
        _ => WriteForm::Copy,
    }
}

/// `conn` as a core stream, carrying `pending` first.
pub(crate) fn into_stream(conn: Conn, pending: Vec<u8>) -> Stream {
    if pending.is_empty() {
        return conn.into_stream();
    }
    Stream::Spliced(Box::new(ServerStream {
        conn,
        pending,
        at: 0,
    }))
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
        read_form(&mut self.conn)
    }

    fn take_read_pending(&mut self) -> Vec<u8> {
        let mut pending = std::mem::take(&mut self.pending).split_off(self.at);
        self.at = 0;
        pending.extend(self.conn.take_pending());
        pending
    }

    fn write_form(&mut self) -> WriteForm<'_> {
        write_form(&mut self.conn)
    }

    fn take_write_head(&mut self) -> Vec<u8> {
        Vec::new()
    }

    fn put_back(&mut self, _data: Vec<u8>) {}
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
