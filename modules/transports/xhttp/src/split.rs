//! One connection out of a read end and a write end, with no task or pipe between them: each
//! end hands the relay its buffers as the HTTP layer below takes and gives them.
use crate::http1::Body;
use bytes::Bytes;
use ours_api::stream::{ReadForm, ReadPieces, Splice, WriteForm, WriteFrom, WriteOwned};
use ours_bufpool::Buf;
use ours_proto::h2::tunnel::Tunnel;
use std::{
    io,
    pin::Pin,
    task::{Context, Poll},
};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

pub trait ReadEnd: Send + Unpin {
    fn poll_read(&mut self, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>>;
    /// See [`ReadPieces::poll_read_piece`].
    fn poll_read_owned(&mut self, _cx: &mut Context<'_>) -> Option<Poll<io::Result<Bytes>>> {
        None
    }
}

pub trait WriteEnd: Send + Unpin {
    fn poll_write(&mut self, cx: &mut Context<'_>, data: &[u8]) -> Poll<io::Result<usize>>;
    fn poll_flush(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>>;
    fn poll_shutdown(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>>;
    fn copy_buffer_size(&self) -> Option<usize> {
        None
    }
    /// See [`WriteOwned::headroom`]; `None` when buffers are not taken whole.
    fn write_headroom(&self) -> Option<usize> {
        None
    }
    /// See [`WriteOwned::poll_write_owned`].
    fn poll_write_owned(
        &mut self,
        _cx: &mut Context<'_>,
        _buf: &mut Option<Buf>,
    ) -> Poll<io::Result<()>> {
        Poll::Ready(Err(io::ErrorKind::Unsupported.into()))
    }
    /// See [`WriteOwned::write_from`].
    fn write_from(&mut self) -> Option<&mut dyn WriteFrom> {
        None
    }
}

/// Where a connection reads from and writes to: one request, or two.
pub trait Ends: Send + Unpin {
    type R: ReadEnd;
    type W: WriteEnd;
    fn reader(&mut self) -> &mut Self::R;
    fn writer(&mut self) -> &mut Self::W;
    fn writer_ref(&self) -> &Self::W;
}

impl<R: ReadEnd, W: WriteEnd> Ends for (R, W) {
    type R = R;
    type W = W;
    fn reader(&mut self) -> &mut R {
        &mut self.0
    }
    fn writer(&mut self) -> &mut W {
        &mut self.1
    }
    fn writer_ref(&self) -> &W {
        &self.1
    }
}

/// The body of one HTTP exchange, in both directions.
pub enum Wire {
    H1(Body),
    H2(Tunnel),
    H3(crate::h3::Body),
}

impl Wire {
    /// Ready once the peer gave the exchange up: closed its connection or reset its stream.
    pub fn poll_closed(&mut self, cx: &mut Context<'_>) -> Poll<()> {
        match self {
            Wire::H1(body) => body.poll_closed(cx),
            Wire::H2(tunnel) => tunnel.poll_closed(cx),
            Wire::H3(body) => body.poll_closed(cx),
        }
    }
}

impl Ends for Wire {
    type R = Wire;
    type W = Wire;
    fn reader(&mut self) -> &mut Wire {
        self
    }
    fn writer(&mut self) -> &mut Wire {
        self
    }
    fn writer_ref(&self) -> &Wire {
        self
    }
}

impl ReadEnd for Wire {
    fn poll_read(&mut self, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        match self {
            Wire::H1(body) => Pin::new(body).poll_read(cx, buf),
            Wire::H2(tunnel) => Pin::new(tunnel).poll_read(cx, buf),
            Wire::H3(body) => body.poll_read(cx, buf),
        }
    }
    fn poll_read_owned(&mut self, cx: &mut Context<'_>) -> Option<Poll<io::Result<Bytes>>> {
        match self {
            Wire::H1(_) => None,
            Wire::H2(tunnel) => match tunnel.read_form() {
                ReadForm::Pieces(pieces) => pieces.poll_read_piece(cx),
                _ => None,
            },
            Wire::H3(body) => Some(body.poll_chunk(cx, usize::MAX)),
        }
    }
}

impl WriteEnd for Wire {
    fn poll_write(&mut self, cx: &mut Context<'_>, data: &[u8]) -> Poll<io::Result<usize>> {
        match self {
            Wire::H1(body) => Pin::new(body).poll_write(cx, data),
            Wire::H2(tunnel) => Pin::new(tunnel).poll_write(cx, data),
            Wire::H3(body) => body.poll_write(cx, data),
        }
    }
    fn poll_flush(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self {
            Wire::H1(body) => Pin::new(body).poll_flush(cx),
            Wire::H2(tunnel) => Pin::new(tunnel).poll_flush(cx),
            Wire::H3(body) => body.poll_flush(cx),
        }
    }
    fn poll_shutdown(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self {
            Wire::H1(body) => Pin::new(body).poll_shutdown(cx),
            Wire::H2(tunnel) => Pin::new(tunnel).poll_shutdown(cx),
            Wire::H3(body) => body.poll_shutdown(cx),
        }
    }
    fn copy_buffer_size(&self) -> Option<usize> {
        match self {
            Wire::H1(body) => body.copy_buffer_size(),
            Wire::H2(tunnel) => tunnel.copy_buffer_size(),
            Wire::H3(body) => body.copy_buffer_size(),
        }
    }
    fn write_headroom(&self) -> Option<usize> {
        match self {
            Wire::H1(body) => body.write_headroom(),
            Wire::H2(tunnel) => Some(WriteOwned::headroom(tunnel)),
            Wire::H3(body) => body.write_headroom(),
        }
    }
    fn poll_write_owned(
        &mut self,
        cx: &mut Context<'_>,
        buf: &mut Option<Buf>,
    ) -> Poll<io::Result<()>> {
        match self {
            Wire::H1(body) => body.poll_write_owned(cx, buf),
            Wire::H2(tunnel) => WriteOwned::poll_write_owned(tunnel, cx, buf),
            Wire::H3(body) => body.poll_write_owned(cx, buf),
        }
    }
    fn write_from(&mut self) -> Option<&mut dyn WriteFrom> {
        match self {
            Wire::H2(tunnel) => WriteOwned::write_from(tunnel),
            _ => None,
        }
    }
}

/// The connection a protocol runs over; `guard` lives as long as it does.
pub struct Split<E, G> {
    ends: E,
    back: Vec<u8>,
    _guard: G,
}

impl<E: Ends + 'static, G: Send + Unpin + 'static> Split<E, G> {
    pub fn stream(ends: E, guard: G) -> ours_api::Stream {
        ours_api::Stream::Spliced(Box::new(Split {
            ends,
            back: Vec::new(),
            _guard: guard,
        }))
    }
}

impl<E: Ends, G: Send + Unpin> AsyncRead for Split<E, G> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if !this.back.is_empty() {
            let n = this.back.len().min(buf.remaining());
            buf.put_slice(&this.back[..n]);
            this.back.drain(..n);
            return Poll::Ready(Ok(()));
        }
        this.ends.reader().poll_read(cx, buf)
    }
}

impl<E: Ends, G: Send + Unpin> AsyncWrite for Split<E, G> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        self.get_mut().ends.writer().poll_write(cx, data)
    }
    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.get_mut().ends.writer().poll_flush(cx)
    }
    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.get_mut().ends.writer().poll_shutdown(cx)
    }
}

impl<E: Ends + 'static, G: Send + Unpin + 'static> Splice for Split<E, G> {
    fn copy_buffer_size(&self) -> Option<usize> {
        self.ends.writer_ref().copy_buffer_size()
    }
    fn read_form(&mut self) -> ReadForm<'_> {
        if !self.back.is_empty() {
            return ReadForm::Copy;
        }
        ReadForm::Pieces(self)
    }
    fn write_form(&mut self) -> WriteForm<'_> {
        if self.ends.writer_ref().write_headroom().is_some() {
            WriteForm::Owned(self)
        } else {
            WriteForm::Copy
        }
    }
    fn take_read_pending(&mut self) -> Vec<u8> {
        std::mem::take(&mut self.back)
    }
    fn take_write_head(&mut self) -> Vec<u8> {
        Vec::new()
    }
    fn put_back(&mut self, mut data: Vec<u8>) {
        data.extend_from_slice(&self.back);
        self.back = data;
    }
}

impl<E: Ends + 'static, G: Send + Unpin + 'static> ReadPieces for Split<E, G> {
    fn poll_read_piece(&mut self, cx: &mut Context<'_>) -> Option<Poll<io::Result<Bytes>>> {
        self.ends.reader().poll_read_owned(cx)
    }
}

impl<E: Ends + 'static, G: Send + Unpin + 'static> WriteOwned for Split<E, G> {
    fn headroom(&self) -> usize {
        self.ends
            .writer_ref()
            .write_headroom()
            .expect("the writer takes buffers whole")
    }
    fn poll_write_owned(
        &mut self,
        cx: &mut Context<'_>,
        buf: &mut Option<Buf>,
    ) -> Poll<io::Result<()>> {
        self.ends.writer().poll_write_owned(cx, buf)
    }
    fn write_from(&mut self) -> Option<&mut dyn WriteFrom> {
        self.ends.writer().write_from()
    }
}
