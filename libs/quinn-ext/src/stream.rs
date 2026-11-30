//! A bidirectional QUIC stream as the relay takes one.

use std::future::Future;
use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};

use bytes::Bytes;
use quinn::{RecvStream, SendStream, StoppedError, VarInt};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

/// Both halves of a stream. Reading starts with what was read past a protocol's header;
/// dropping it ends the sending half in order rather than resetting it.
pub struct BiStream {
    send: SendStream,
    recv: RecvStream,
    first: Vec<u8>,
    at: usize,
    stopped: Option<Pin<Box<Stopped>>>,
    /// What of a buffer handed over by [`BiStream::start_send`] quinn has not taken yet.
    queued: Bytes,
    /// Chunks read from quinn together and not handed on yet, in order from `next`.
    ahead: [Bytes; AHEAD],
    next: usize,
    end: usize,
}

/// Chunks taken from quinn at once: each read takes the connection's lock.
const AHEAD: usize = 64;

type Stopped = dyn Future<Output = Result<Option<VarInt>, StoppedError>> + Send + Sync;

impl BiStream {
    pub fn new(send: SendStream, recv: RecvStream, first: Vec<u8>) -> BiStream {
        BiStream {
            send,
            recv,
            first,
            at: 0,
            stopped: None,
            queued: Bytes::new(),
            ahead: std::array::from_fn(|_| Bytes::new()),
            next: 0,
            end: 0,
        }
    }

    /// The next data as quinn holds it, without a copy; empty at the end of the stream.
    pub fn poll_read_bytes(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<Bytes>> {
        if self.at < self.first.len() {
            let at = std::mem::take(&mut self.at);
            return Poll::Ready(Ok(Bytes::from(std::mem::take(&mut self.first)).slice(at..)));
        }
        if self.next == self.end {
            // The read is cancel-safe: one made anew on each poll loses nothing.
            match std::pin::pin!(self.recv.read_chunks(&mut self.ahead)).poll(cx) {
                Poll::Ready(Ok(Some(read))) => (self.next, self.end) = (0, read),
                Poll::Ready(Ok(None)) => return Poll::Ready(Ok(Bytes::new())),
                Poll::Ready(Err(error)) => return Poll::Ready(Err(error.into())),
                Poll::Pending => return Poll::Pending,
            }
        }
        self.next += 1;
        Poll::Ready(Ok(std::mem::take(&mut self.ahead[self.next - 1])))
    }

    /// Ready once what [`BiStream::start_send`] queued is written.
    pub fn poll_send_ready(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        while !self.queued.is_empty() {
            // The write is cancel-safe: one made anew on each poll loses nothing.
            let polled = std::pin::pin!(
                self.send
                    .write_chunks(std::slice::from_mut(&mut self.queued))
            )
            .poll(cx);
            match polled {
                Poll::Ready(Ok(_)) => {}
                Poll::Ready(Err(error)) => return Poll::Ready(Err(error.into())),
                Poll::Pending => return self.poll_stopped(cx).map_ok(drop),
            }
        }
        Poll::Ready(Ok(()))
    }

    /// Writes `data` without copying it, once [`BiStream::poll_send_ready`] is ready: quinn keeps
    /// the buffer until the peer has it. What quinn cannot take now waits for the next poll.
    pub fn start_send(&mut self, cx: &mut Context<'_>, data: Bytes) -> io::Result<()> {
        debug_assert!(self.queued.is_empty());
        self.queued = data;
        match self.poll_send_ready(cx) {
            Poll::Ready(Err(error)) => Err(error),
            _ => Ok(()),
        }
    }

    /// Pending until the peer stops the stream, an error then.
    fn poll_stopped(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<usize>> {
        // quinn tells a write that the peer stopped the stream only once the connection has
        // flow-control credit for it; without credit the write would wait forever, as the credit
        // is held by data the peer no longer reads.
        let send = &self.send;
        let stopped = self.stopped.get_or_insert_with(|| Box::pin(send.stopped()));
        match stopped.as_mut().poll(cx) {
            Poll::Ready(Ok(Some(code))) => Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                format!("stream stopped by peer: {code}"),
            ))),
            Poll::Ready(_) => {
                self.stopped = None;
                Poll::Pending
            }
            Poll::Pending => Poll::Pending,
        }
    }

    /// Has `data` read again before anything else.
    pub fn put_back(&mut self, mut data: Vec<u8>) {
        data.extend_from_slice(&self.first[self.at..]);
        self.first = data;
        self.at = 0;
    }
}

impl Drop for BiStream {
    fn drop(&mut self) {
        let _ = self.send.finish();
    }
}

impl AsyncRead for BiStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = &mut *self;
        if this.at < this.first.len() {
            let n = buf.remaining().min(this.first.len() - this.at);
            buf.put_slice(&this.first[this.at..this.at + n]);
            this.at += n;
            if this.at == this.first.len() {
                this.first = Vec::new();
                this.at = 0;
            }
            return Poll::Ready(Ok(()));
        }
        if this.next < this.end {
            let chunk = &mut this.ahead[this.next];
            let n = buf.remaining().min(chunk.len());
            buf.put_slice(&chunk.split_to(n));
            if chunk.is_empty() {
                this.next += 1;
            }
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut this.recv).poll_read(cx, buf)
    }
}

impl AsyncWrite for BiStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = &mut *self;
        std::task::ready!(this.poll_send_ready(cx))?;
        let polled = AsyncWrite::poll_write(Pin::new(&mut this.send), cx, buf);
        if polled.is_ready() {
            return polled;
        }
        this.poll_stopped(cx)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        std::task::ready!(self.poll_send_ready(cx))?;
        AsyncWrite::poll_flush(Pin::new(&mut self.send), cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        std::task::ready!(self.poll_send_ready(cx))?;
        AsyncWrite::poll_shutdown(Pin::new(&mut self.send), cx)
    }
}
