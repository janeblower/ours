//! A stream's handle: its received data, its sent data, its end.
use crate::conn::Shared;
use crate::frame::HEADER_LEN;
use crate::frames::{self, Frames};
use crate::{Error, Fields, Reason};
use bytes::Bytes;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll, ready};

/// The largest piece one `poll_write` takes; a copy of it is queued as one write.
const MAX_WRITE: usize = 64 * 1024;

/// One HTTP/2 stream. Dropping it before both sides finished resets it with CANCEL.
pub struct Stream {
    shared: Arc<Shared>,
    id: u32,
    /// Taken by a write and not yet queued: the stream's windows were full.
    out: Bytes,
    /// Received and not yet read through `AsyncRead`.
    partial: Bytes,
}

impl Stream {
    pub(crate) fn new(shared: Arc<Shared>, id: u32) -> Stream {
        Stream {
            shared,
            id,
            out: Bytes::new(),
            partial: Bytes::new(),
        }
    }

    pub fn id(&self) -> u32 {
        self.id
    }

    /// The next received data as it arrived, at most `max` bytes; `None` at the end of the
    /// stream. Its receive window is given back as it is taken.
    pub fn poll_chunk(
        &mut self,
        cx: &mut Context<'_>,
        max: usize,
    ) -> Poll<Result<Option<Bytes>, Error>> {
        if !self.partial.is_empty() {
            let n = max.min(self.partial.len());
            return Poll::Ready(Ok(Some(self.partial.split_to(n))));
        }
        self.shared.lock().poll_read(self.id, max, cx)
    }

    /// Ready once the peer reset the stream or the connection failed; for a stream whose
    /// data is not being read, since both wait in the same place.
    pub fn poll_closed(&mut self, cx: &mut Context<'_>) -> Poll<()> {
        self.shared.lock().poll_closed(self.id, cx)
    }

    /// Whether the stream can take another `start_send`.
    pub fn poll_ready_send(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), Error>> {
        self.poll_flush_send(cx)
    }

    /// Takes `data` to send. Nothing is queued until `poll_flush_send` (or the next
    /// `poll_ready_send`) is polled, which queues it as the windows allow. Call only once
    /// `poll_ready_send` is `Ready(Ok)`.
    pub fn start_send(&mut self, data: Bytes) {
        debug_assert!(
            self.out.is_empty(),
            "start_send before the previous data was queued"
        );
        self.out = data;
    }

    /// Queues what `start_send` took.
    pub fn poll_flush_send(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), Error>> {
        if self.out.is_empty() {
            return Poll::Ready(Ok(()));
        }
        self.shared
            .lock()
            .poll_send(self.id, &mut self.out, false, cx)
    }

    /// Frames for the next write, read straight into the buffer the connection's I/O seals its
    /// records in: messages of at most `message` bytes, each with `front` bytes of room before
    /// its data for a prefix of the caller's; `None` when the I/O does not take such buffers.
    /// Ready once some window is free. Call only once `poll_ready_send` is `Ready(Ok)`.
    pub fn poll_frames(
        &mut self,
        cx: &mut Context<'_>,
        front: usize,
        message: usize,
    ) -> Poll<Result<Option<Frames>, Error>> {
        let mut state = self.shared.lock();
        let Some(room) = state.records else {
            return Poll::Ready(Ok(None));
        };
        // Frames wait for more window than the prefix, which a stream window this small would
        // never have.
        if front > frames::MAX_FRONT
            || message <= front
            || room.max <= HEADER_LEN + front
            || state.peer_initial_window() as usize <= front
        {
            return Poll::Ready(Ok(None));
        }
        let buf = ours_bufpool::huge_stream_pool();
        let peer_max_frame = state.peer_max_frame();
        let (all, one) = frames::capacity(&room, peer_max_frame, message, front, buf.capacity());
        if all <= front {
            return Poll::Ready(Ok(None));
        }
        // Whole messages only, and waiting for a message's worth of window, keep messages as
        // large as the copying path sends: taking whatever little a window update frees makes
        // as small messages, and a peer that pays per message (Go's) then returns its window
        // in as small updates. A quarter of a window always comes back, short of a peer that
        // sits on most of it.
        let want = if all >= one && one > front {
            all / one * one
        } else {
            all
        };
        let wait = one.min(want).max(front + 1);
        let stream = wait.min(state.peer_initial_window() as usize / 4);
        let alone = wait.min(state.window_peak() / 4);
        let mut credit = ready!(state.poll_reserve(self.id, want, stream, alone, front + 1, cx))?;
        if one > front && credit > one {
            state.unreserve(self.id, credit % one);
            credit -= credit % one;
        }
        drop(state);
        Poll::Ready(Ok(Some(Frames::new(
            Arc::clone(&self.shared),
            self.id,
            buf.get(),
            &room,
            peer_max_frame,
            message,
            front,
            credit,
        ))))
    }

    /// Queues what `frames` read, each message behind the prefix `prefix` puts at the start of
    /// the room in front it is handed for a message of the given length; returns the prefix's
    /// length.
    pub fn send_frames(
        &mut self,
        frames: Frames,
        prefix: &mut dyn FnMut(usize, &mut [u8]) -> usize,
    ) -> Result<(), Error> {
        frames::send(frames, prefix)
    }

    /// Queues what is left, then END_STREAM.
    pub fn poll_finish(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), Error>> {
        self.shared
            .lock()
            .poll_send(self.id, &mut self.out, true, cx)
    }

    /// Queues what is left, then `trailers` with END_STREAM.
    pub fn poll_finish_trailers(
        &mut self,
        cx: &mut Context<'_>,
        trailers: &Fields,
    ) -> Poll<Result<(), Error>> {
        self.shared
            .lock()
            .poll_trailers(self.id, &mut self.out, trailers, cx)
    }

    /// The trailers the peer ended its side with: `Some` once, after the last of its data.
    pub fn trailers(&mut self) -> Option<Fields> {
        self.shared.lock().take_trailers(self.id)
    }

    /// A server's response to the request of this stream.
    pub fn send_response(&mut self, fields: &Fields, end: bool) -> Result<(), Error> {
        self.shared.lock().respond(self.id, fields, end)
    }

    pub fn reset(&mut self, reason: Reason) {
        self.shared.lock().reset(self.id, reason);
    }
}

impl std::fmt::Debug for Stream {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Stream")
            .field("id", &self.id)
            .finish_non_exhaustive()
    }
}

impl tokio::io::AsyncRead for Stream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        let this = self.get_mut();
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        if this.partial.is_empty() {
            let chunk = ready!(this.shared.lock().poll_read(this.id, usize::MAX, cx))?;
            match chunk {
                Some(chunk) => this.partial = chunk,
                None => return Poll::Ready(Ok(())),
            }
        }
        let n = buf.remaining().min(this.partial.len());
        buf.put_slice(&this.partial.split_to(n));
        Poll::Ready(Ok(()))
    }
}

impl tokio::io::AsyncWrite for Stream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        let this = self.get_mut();
        if data.is_empty() {
            return Poll::Ready(Ok(0));
        }
        ready!(this.poll_flush_send(cx))?;
        let n = data.len().min(MAX_WRITE);
        this.start_send(Bytes::copy_from_slice(&data[..n]));
        if let Poll::Ready(Err(error)) = this.poll_flush_send(cx) {
            return Poll::Ready(Err(error.into()));
        }
        Poll::Ready(Ok(n))
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Poll::Ready(ready!(self.get_mut().poll_flush_send(cx)).map_err(Into::into))
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Poll::Ready(ready!(self.get_mut().poll_finish(cx)).map_err(Into::into))
    }
}

impl Drop for Stream {
    fn drop(&mut self) {
        self.shared.lock().drop_stream(self.id);
    }
}

/// A client's wait for the response to its request.
pub struct ResponseFuture {
    shared: Arc<Shared>,
    id: u32,
}

impl ResponseFuture {
    pub(crate) fn new(shared: Arc<Shared>, id: u32) -> Self {
        ResponseFuture { shared, id }
    }
}

impl Future for ResponseFuture {
    type Output = Result<Fields, Error>;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        self.shared.lock().poll_response(self.id, cx)
    }
}
