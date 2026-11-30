//! An HTTP/2 stream as a duplex byte stream: raw or as gRPC-lite messages. Writes go out in
//! pooled buffers handed to the connection as they are; reads hand out what it received.
use super::grpc;
use bytes::{Buf as _, Bytes};
use ours_api::stream::{
    ReadForm, ReadInto, ReadPieces, ServerStatus, Splice, WriteForm, WriteFrom, WriteOwned,
};
use ours_bufpool::{Buf, large_stream_pool};
use std::future::Future;
use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll, ready};

/// The most one write sends, framing included: a 64 KiB DATA frame per write keeps per-frame
/// costs (TLS records, syscalls) small next to the copy itself.
pub const MAX_WRITE: usize = 64 * 1024;

pub struct Tunnel {
    stream: ours_h2::Stream,
    /// A client's response, checked before the first read.
    response: Option<ours_h2::ResponseFuture>,
    grpc: Option<grpc::Decoder>,
    /// A gRPC server's stream ends with an OK status in trailers, as grpc-go's does.
    status: bool,
    /// Received and not yet decoded.
    buffered: Bytes,
    back: Vec<u8>,
    _activity: Option<super::keepalive::Active>,
    /// Marks a client's session as in use until this stream ends its sending.
    busy: Option<Arc<()>>,
    /// Counts the stream against its connection while it lives.
    _driver: Arc<ours_transport_api::Driver>,
}

impl Tunnel {
    pub fn new(stream: ours_h2::Stream, driver: Arc<ours_transport_api::Driver>) -> Tunnel {
        Tunnel {
            stream,
            response: None,
            grpc: None,
            status: false,
            buffered: Bytes::new(),
            back: Vec::new(),
            _activity: None,
            busy: None,
            _driver: driver,
        }
    }

    /// A client's stream, written before its response arrives.
    pub fn late(
        stream: ours_h2::Stream,
        response: ours_h2::ResponseFuture,
        driver: Arc<ours_transport_api::Driver>,
    ) -> Tunnel {
        let mut tunnel = Tunnel::new(stream, driver);
        tunnel.response = Some(response);
        tunnel
    }

    pub fn with_activity(mut self, activity: super::keepalive::Active) -> Self {
        self._activity = Some(activity);
        self
    }

    pub fn with_busy(mut self, busy: Arc<()>) -> Self {
        self.busy = Some(busy);
        self
    }

    /// Carries the bytes as gRPC-lite messages.
    pub fn grpc(mut self) -> Self {
        self.grpc = Some(grpc::Decoder::default());
        self
    }

    /// A server's gRPC stream, its messages read by `decoder`.
    pub(crate) fn grpc_server(mut self, decoder: grpc::Decoder) -> Self {
        self.grpc = Some(decoder);
        self.status = true;
        self
    }

    /// See [`ours_h2::Stream::poll_closed`].
    pub fn poll_closed(&mut self, cx: &mut Context<'_>) -> Poll<()> {
        self.stream.poll_closed(cx)
    }

    fn headroom(&self) -> usize {
        if self.grpc.is_some() {
            grpc::HEADROOM
        } else {
            0
        }
    }

    fn queue(&mut self, mut buf: Buf) -> io::Result<()> {
        if self.grpc.is_some() {
            grpc::frame(&mut buf)?;
        }
        self.stream.start_send(Bytes::from_owner(buf));
        Ok(())
    }

    /// Sends what `read` puts straight into the stream's frames: where the connection's TLS
    /// seals records in place, into its records, so the data is not copied on its way out;
    /// elsewhere into a pooled buffer, as `poll_write_owned` takes it. Messages stay at most
    /// `MAX_WRITE` either way.
    fn poll_send_from(
        &mut self,
        cx: &mut Context<'_>,
        source: &mut dyn ReadInto,
    ) -> Poll<io::Result<Option<usize>>> {
        ready!(self.stream.poll_ready_send(cx))?;
        let front = self.headroom();
        loop {
            match source.poll_read_ready(cx) {
                Poll::Ready(ready) => ready?,
                Poll::Pending => return Poll::Ready(Ok(None)),
            }
            let read = match ready!(self.stream.poll_frames(cx, front, MAX_WRITE))? {
                Some(mut frames) => match frames.read(|bufs| source.read_into(bufs)) {
                    Ok(n) if n > 0 => {
                        let grpc = self.grpc.is_some();
                        self.stream.send_frames(frames, &mut |len, room| {
                            if !grpc {
                                return 0;
                            }
                            let (prefix, n) = grpc::prefix(len);
                            room[..n].copy_from_slice(&prefix[..n]);
                            n
                        })?;
                        Ok(n)
                    }
                    other => other,
                },
                None => {
                    let mut buf = large_stream_pool().get();
                    buf.reset(front);
                    let size = (MAX_WRITE - front).min(buf.tailroom());
                    match source.read_into(&mut [io::IoSliceMut::new(&mut buf.spare_mut()[..size])])
                    {
                        Ok(n) if n > 0 => {
                            buf.commit(n);
                            self.queue(buf)?;
                            if let Poll::Ready(Err(error)) = self.stream.poll_flush_send(cx) {
                                return Poll::Ready(Err(error.into()));
                            }
                            Ok(n)
                        }
                        other => other,
                    }
                }
            };
            match read {
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => continue,
                read => return Poll::Ready(read.map(Some)),
            }
        }
    }

    pub(crate) fn poll_response(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let Some(response) = &mut self.response else {
            return Poll::Ready(Ok(()));
        };
        let fields = ready!(Pin::new(response).poll(cx))?;
        self.response = None;
        let grpc_type = fields
            .get("content-type")
            .is_some_and(|v| v.starts_with(b"application/grpc"));
        if let Some(decoder) = &mut self.grpc
            && grpc_type
        {
            // A trailers-only response: the call failed before it started.
            if let Some(error) = grpc::status_error(&fields) {
                return Poll::Ready(Err(error));
            }
            *decoder = grpc::Decoder::with_encoding(fields.get("grpc-encoding"))?;
        }
        if let Some(status) = fields.status().filter(|&status| status != 200) {
            return Poll::Ready(Err(ServerStatus::error(
                io::ErrorKind::InvalidData,
                format!("HTTP/2 tunnel refused with status {status}"),
            )));
        }
        if fields.status().is_none() || (self.grpc.is_some() && !grpc_type) {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid HTTP/2 tunnel response",
            )));
        }
        Poll::Ready(Ok(()))
    }

    /// The next payload as the connection received it, at most `max` bytes; empty at the end.
    fn poll_chunk(&mut self, cx: &mut Context<'_>, max: usize) -> Poll<io::Result<Bytes>> {
        ready!(self.poll_response(cx))?;
        // Empty gRPC messages carry no data; bound how many are skipped in one poll.
        for _ in 0..64 {
            if let Some(chunk) = self.grpc.as_mut().and_then(|decoder| decoder.inflated(max)) {
                return Poll::Ready(Ok(chunk));
            }
            if self.buffered.is_empty() {
                match ready!(self.stream.poll_chunk(cx, usize::MAX))? {
                    Some(chunk) => self.buffered = chunk,
                    None if self.grpc.as_ref().is_some_and(grpc::Decoder::partial) => {
                        return Poll::Ready(Err(io::ErrorKind::UnexpectedEof.into()));
                    }
                    None => {
                        if self.grpc.is_some()
                            && let Some(error) =
                                self.stream.trailers().as_ref().and_then(grpc::status_error)
                        {
                            return Poll::Ready(Err(error));
                        }
                        return Poll::Ready(Ok(Bytes::new()));
                    }
                }
                continue;
            }
            let (framing, payload) = match &mut self.grpc {
                Some(decoder) => decoder.step(&self.buffered)?,
                None => (0, self.buffered.len()),
            };
            self.buffered.advance(framing);
            let chunk = self.buffered.split_to(payload.min(max));
            if let Some(decoder) = &mut self.grpc {
                decoder.take(chunk.len());
            }
            if !chunk.is_empty() {
                return Poll::Ready(Ok(chunk));
            }
        }
        cx.waker().wake_by_ref();
        Poll::Pending
    }
}

impl tokio::io::AsyncRead for Tunnel {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        if !this.back.is_empty() {
            let n = this.back.len().min(buf.remaining());
            buf.put_slice(&this.back[..n]);
            this.back.drain(..n);
            return Poll::Ready(Ok(()));
        }
        let chunk = ready!(this.poll_chunk(cx, buf.remaining()))?;
        buf.put_slice(&chunk);
        Poll::Ready(Ok(()))
    }
}

impl tokio::io::AsyncWrite for Tunnel {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        if data.is_empty() {
            return Poll::Ready(Ok(0));
        }
        ready!(this.stream.poll_ready_send(cx))?;
        let mut buf = large_stream_pool().get();
        buf.reset(this.headroom());
        let n = data.len().min(buf.tailroom());
        buf.extend_from_slice(&data[..n])
            .expect("room for the taken bytes");
        this.queue(buf)?;
        if let Poll::Ready(Err(error)) = this.stream.poll_flush_send(cx) {
            return Poll::Ready(Err(error.into()));
        }
        Poll::Ready(Ok(n))
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(ready!(self.get_mut().stream.poll_flush_send(cx)).map_err(Into::into))
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        // What is left is mostly the peer's teardown: a new stream may take the session now.
        this.busy = None;
        if this.status {
            let ok = ours_h2::Fields::new().with("grpc-status", "0");
            return Poll::Ready(
                ready!(this.stream.poll_finish_trailers(cx, &ok)).map_err(Into::into),
            );
        }
        Poll::Ready(ready!(this.stream.poll_finish(cx)).map_err(Into::into))
    }
}

impl Splice for Tunnel {
    fn copy_buffer_size(&self) -> Option<usize> {
        Some(MAX_WRITE - self.headroom())
    }

    fn read_form(&mut self) -> ReadForm<'_> {
        if self.back.is_empty() {
            ReadForm::Pieces(self)
        } else {
            ReadForm::Copy
        }
    }

    fn write_form(&mut self) -> WriteForm<'_> {
        WriteForm::Owned(self)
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

impl ReadPieces for Tunnel {
    fn poll_read_piece(&mut self, cx: &mut Context<'_>) -> Option<Poll<io::Result<Bytes>>> {
        Some(self.poll_chunk(cx, usize::MAX))
    }
}

impl WriteOwned for Tunnel {
    fn headroom(&self) -> usize {
        Tunnel::headroom(self)
    }

    fn poll_write_owned(
        &mut self,
        cx: &mut Context<'_>,
        buf: &mut Option<Buf>,
    ) -> Poll<io::Result<()>> {
        ready!(self.stream.poll_ready_send(cx))?;
        self.queue(buf.take().expect("a buffer to write"))?;
        if let Poll::Ready(Err(error)) = self.stream.poll_flush_send(cx) {
            return Poll::Ready(Err(error.into()));
        }
        Poll::Ready(Ok(()))
    }

    fn write_from(&mut self) -> Option<&mut dyn WriteFrom> {
        Some(self)
    }
}

impl WriteFrom for Tunnel {
    fn poll_write_from(
        &mut self,
        cx: &mut Context<'_>,
        source: &mut dyn ReadInto,
    ) -> Poll<io::Result<Option<usize>>> {
        self.poll_send_from(cx, source)
    }
}
