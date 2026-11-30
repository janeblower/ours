//! A QUIC stream as the relay takes one: read in the pieces quinn holds and written in the
//! relay's buffers, without a copy.

use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::task::{Context, Poll, ready};

use bytes::Bytes;
use ours_bufpool::Buf;

use ours_api::stream::{ReadForm, ReadPieces, Splice, Stream, WriteForm, WriteOwned};
use ours_quinn_ext::BiStream;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

/// `stream` for the relay.
pub fn stream(stream: BiStream) -> Stream {
    Stream::Spliced(Box::new(Quic {
        stream,
        _held: None,
    }))
}

/// `stream` for the relay, counted in its connection's [`Load`] until it is dropped.
pub fn counted(stream: BiStream, held: Held) -> Stream {
    Stream::Spliced(Box::new(Quic {
        stream,
        _held: Some(held),
    }))
}

/// How many streams a client has open on a connection, so that a new one can take the least
/// busy of its connections.
#[derive(Default)]
pub struct Load(Arc<AtomicUsize>);

impl Load {
    pub fn streams(&self) -> usize {
        self.0.load(Ordering::Relaxed)
    }

    /// Counts a stream until what this returns is dropped.
    pub fn hold(&self) -> Held {
        self.0.fetch_add(1, Ordering::Relaxed);
        Held(Arc::clone(&self.0))
    }
}

/// A stream counted in a [`Load`].
pub struct Held(Arc<AtomicUsize>);

impl Drop for Held {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::Relaxed);
    }
}

struct Quic {
    stream: BiStream,
    _held: Option<Held>,
}

impl AsyncRead for Quic {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_read(cx, buf)
    }
}

impl AsyncWrite for Quic {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.stream).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_shutdown(cx)
    }
}

impl Splice for Quic {
    /// Reads into a QUIC stream take a large buffer: quinn keeps it as one piece until the peer
    /// has it, and fewer, larger reads of the source cost fewer syscalls.
    fn copy_buffer_size(&self) -> Option<usize> {
        Some(64 * 1024)
    }

    fn read_form(&mut self) -> ReadForm<'_> {
        ReadForm::Pieces(self)
    }

    fn write_form(&mut self) -> WriteForm<'_> {
        WriteForm::Owned(self)
    }

    fn take_read_pending(&mut self) -> Vec<u8> {
        Vec::new()
    }

    fn take_write_head(&mut self) -> Vec<u8> {
        Vec::new()
    }

    fn put_back(&mut self, data: Vec<u8>) {
        self.stream.put_back(data);
    }
}

impl ReadPieces for Quic {
    fn poll_read_piece(&mut self, cx: &mut Context<'_>) -> Option<Poll<io::Result<Bytes>>> {
        Some(self.stream.poll_read_bytes(cx))
    }
}

impl WriteOwned for Quic {
    fn headroom(&self) -> usize {
        0
    }

    fn poll_write_owned(
        &mut self,
        cx: &mut Context<'_>,
        buf: &mut Option<Buf>,
    ) -> Poll<io::Result<()>> {
        ready!(self.stream.poll_send_ready(cx))?;
        let buf = buf.take().expect("a buffer to write");
        // quinn holds what it is given until the peer acknowledges it: a buffer that is mostly
        // empty would keep much memory for little data, and is copied instead.
        let data = match buf.len() * 2 >= buf.capacity() {
            true => Bytes::from_owner(buf),
            false => Bytes::copy_from_slice(&buf),
        };
        Poll::Ready(self.stream.start_send(cx, data))
    }
}
