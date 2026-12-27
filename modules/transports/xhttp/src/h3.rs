//! An HTTP/3 request stream as the body of one exchange in both directions (RFC 9114): HEADERS
//! frames for the request, the response and trailers, DATA frames for the bytes. Data is read in
//! the pieces quinn holds it in and written without a copy where the relay hands over buffers.
use bytes::{BufMut, Bytes, BytesMut};
use ours_bufpool::Buf;
use ours_quinn_ext::{BiStream, h3};
use ours_wire::varint::quic;
use std::future::Future;
use std::io;
use std::pin::Pin;
use std::task::{Context, Poll, ready};

/// Room in front of a write for its frame's type and length.
pub const HEADROOM: usize = 9;
/// The most one DATA frame carries.
const MAX_WRITE: usize = 64 * 1024;

fn invalid(message: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, format!("HTTP/3: {message}"))
}

/// What the next frames carry.
pub enum Event {
    Data(Bytes),
    Headers(h3::Fields),
    End,
}

type Closed = Pin<Box<dyn Future<Output = ()> + Send + Sync>>;

pub struct Body {
    /// Boxed: it holds the chunks quinn hands over in a batch.
    stream: Box<BiStream>,
    /// Received and not parsed yet.
    pending: Bytes,
    /// The type and length of the next frame, as far as they came.
    head: Vec<u8>,
    /// What is left of the current DATA frame.
    data: u64,
    /// What is left of a frame passed over.
    skip: u64,
    /// A HEADERS frame being gathered, and its length.
    block: Option<(Vec<u8>, usize)>,
    /// A client's response is yet to be read.
    response: bool,
    /// Ready once the connection is gone.
    closed: Closed,
    /// What the connection needs while this stream lives.
    _keep: Option<std::sync::Arc<dyn Send + Sync>>,
}

impl Body {
    /// A stream of `connection`; `response` for a client's, which reads a response first.
    pub fn new(stream: BiStream, connection: &ours_quic::Connection, response: bool) -> Body {
        let connection = connection.clone();
        Body {
            stream: Box::new(stream),
            pending: Bytes::new(),
            head: Vec::with_capacity(16),
            data: 0,
            skip: 0,
            block: None,
            response,
            closed: Box::pin(async move {
                connection.closed().await;
            }),
            _keep: None,
        }
    }

    /// The stream keeps `keep` while it lives.
    pub fn with_keep(mut self, keep: std::sync::Arc<dyn Send + Sync>) -> Body {
        self._keep = Some(keep);
        self
    }

    /// The next thing the peer sent, at most `max` bytes of data.
    pub fn poll_event(&mut self, cx: &mut Context<'_>, max: usize) -> Poll<io::Result<Event>> {
        loop {
            if self.pending.is_empty() {
                self.pending = ready!(self.stream.poll_read_bytes(cx))?;
                if self.pending.is_empty() {
                    if self.data > 0
                        || self.skip > 0
                        || self.block.is_some()
                        || !self.head.is_empty()
                    {
                        return Poll::Ready(Err(io::ErrorKind::UnexpectedEof.into()));
                    }
                    return Poll::Ready(Ok(Event::End));
                }
            }
            if self.data > 0 {
                let room = self.pending.len().min(max.max(1));
                let n = self.data.min(room as u64) as usize;
                self.data -= n as u64;
                return Poll::Ready(Ok(Event::Data(self.pending.split_to(n))));
            }
            if self.skip > 0 {
                let n = self.skip.min(self.pending.len() as u64) as usize;
                self.skip -= n as u64;
                let _ = self.pending.split_to(n);
                continue;
            }
            if let Some((block, length)) = &mut self.block {
                let n = (*length - block.len()).min(self.pending.len());
                block.extend_from_slice(&self.pending.split_to(n));
                if block.len() == *length {
                    let (block, _) = self.block.take().expect("a block");
                    return Poll::Ready(h3::decode(&block).map(Event::Headers));
                }
                continue;
            }
            self.head.push(self.pending[0]);
            let _ = self.pending.split_to(1);
            let Some((kind, at)) = quic::get(&self.head) else {
                continue;
            };
            let Some((length, _)) = quic::get(&self.head[at..]) else {
                continue;
            };
            self.head.clear();
            match kind {
                h3::FRAME_DATA => self.data = length,
                h3::FRAME_HEADERS if length > h3::MAX_BLOCK => {
                    return Poll::Ready(Err(invalid("frame too large")));
                }
                h3::FRAME_HEADERS if length == 0 => {
                    return Poll::Ready(Err(invalid("empty HEADERS frame")));
                }
                h3::FRAME_HEADERS => {
                    self.block = Some((Vec::with_capacity(length as usize), length as usize))
                }
                _ => self.skip = length,
            }
        }
    }

    /// The fields of the next HEADERS frame: a request's, or a response the caller checks.
    pub async fn headers(&mut self) -> io::Result<h3::Fields> {
        match std::future::poll_fn(|cx| self.poll_event(cx, usize::MAX)).await? {
            Event::Headers(fields) => {
                self.response = false;
                Ok(fields)
            }
            Event::Data(_) => Err(invalid("data before the headers")),
            Event::End => Err(io::ErrorKind::UnexpectedEof.into()),
        }
    }

    /// Sends a HEADERS frame of `fields`.
    pub async fn send_headers(&mut self, fields: &[(&str, &str)]) -> io::Result<()> {
        let frame = h3::frame(h3::FRAME_HEADERS, &h3::encode(fields));
        std::future::poll_fn(|cx| self.stream.poll_send_ready(cx)).await?;
        std::future::poll_fn(|cx| {
            Poll::Ready(self.stream.start_send(cx, Bytes::from(frame.clone())))
        })
        .await?;
        std::future::poll_fn(|cx| self.stream.poll_send_ready(cx)).await
    }

    /// Ends this side's sending.
    pub async fn finish(&mut self) -> io::Result<()> {
        std::future::poll_fn(|cx| {
            tokio::io::AsyncWrite::poll_shutdown(Pin::new(&mut *self.stream), cx)
        })
        .await
    }

    /// Sends `data` as one DATA frame.
    pub async fn send(&mut self, data: Bytes) -> io::Result<()> {
        let mut frame = BytesMut::with_capacity(HEADROOM + data.len());
        put_head(&mut frame, data.len());
        frame.put_slice(&data);
        std::future::poll_fn(|cx| self.stream.poll_send_ready(cx)).await?;
        let frame = frame.freeze();
        std::future::poll_fn(|cx| Poll::Ready(self.stream.start_send(cx, frame.clone()))).await?;
        std::future::poll_fn(|cx| self.stream.poll_send_ready(cx)).await
    }

    /// A client's response, checked before the first read.
    fn poll_response(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        while self.response {
            match ready!(self.poll_event(cx, usize::MAX))? {
                Event::Headers(fields) => match h3::field(&fields, ":status")
                    .and_then(|status| status.parse::<u16>().ok())
                {
                    Some(100..=199) => {}
                    Some(200) => self.response = false,
                    Some(status) => {
                        return Poll::Ready(Err(ours_api::stream::ServerStatus::error(
                            io::ErrorKind::InvalidData,
                            format!("XHTTP response with status {status}"),
                        )));
                    }
                    None => return Poll::Ready(Err(invalid("XHTTP response without a status"))),
                },
                _ => return Poll::Ready(Err(invalid("data before the response"))),
            }
        }
        Poll::Ready(Ok(()))
    }

    /// The next data, at most `max` bytes; empty at the end.
    pub fn poll_chunk(&mut self, cx: &mut Context<'_>, max: usize) -> Poll<io::Result<Bytes>> {
        ready!(self.poll_response(cx))?;
        loop {
            match ready!(self.poll_event(cx, max))? {
                Event::Data(chunk) if chunk.is_empty() => {}
                Event::Data(chunk) => return Poll::Ready(Ok(chunk)),
                // Trailers.
                Event::Headers(_) => {}
                Event::End => return Poll::Ready(Ok(Bytes::new())),
            }
        }
    }

    /// Ready once the connection the stream rides on is gone.
    pub fn poll_closed(&mut self, cx: &mut Context<'_>) -> Poll<()> {
        self.closed.as_mut().poll(cx)
    }

    pub fn poll_read(
        &mut self,
        cx: &mut Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let chunk = ready!(self.poll_chunk(cx, buf.remaining()))?;
        buf.put_slice(&chunk);
        Poll::Ready(Ok(()))
    }

    pub fn poll_write(&mut self, cx: &mut Context<'_>, data: &[u8]) -> Poll<io::Result<usize>> {
        if data.is_empty() {
            return Poll::Ready(Ok(0));
        }
        ready!(self.stream.poll_send_ready(cx))?;
        let n = data.len().min(MAX_WRITE);
        let mut frame = BytesMut::with_capacity(HEADROOM + n);
        put_head(&mut frame, n);
        frame.put_slice(&data[..n]);
        self.stream.start_send(cx, frame.freeze())?;
        Poll::Ready(Ok(n))
    }

    pub fn poll_write_owned(
        &mut self,
        cx: &mut Context<'_>,
        buf: &mut Option<Buf>,
    ) -> Poll<io::Result<()>> {
        ready!(self.stream.poll_send_ready(cx))?;
        let mut buf = buf.take().expect("a buffer to write");
        if buf.is_empty() {
            return Poll::Ready(Ok(()));
        }
        let mut head = BytesMut::with_capacity(HEADROOM);
        put_head(&mut head, buf.len());
        buf.prepend(&head).map_err(io::Error::other)?;
        self.stream.start_send(cx, Bytes::from_owner(buf))?;
        Poll::Ready(Ok(()))
    }

    pub fn poll_flush(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.stream.poll_send_ready(cx)
    }

    pub fn poll_shutdown(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        tokio::io::AsyncWrite::poll_shutdown(Pin::new(&mut *self.stream), cx)
    }

    pub fn copy_buffer_size(&self) -> Option<usize> {
        Some(MAX_WRITE)
    }

    pub fn write_headroom(&self) -> Option<usize> {
        Some(HEADROOM)
    }
}

/// A DATA frame's type and length.
fn put_head(out: &mut BytesMut, len: usize) {
    let mut head = Vec::with_capacity(HEADROOM);
    quic::put(&mut head, h3::FRAME_DATA);
    quic::put(&mut head, len as u64);
    out.put_slice(&head);
}

/// Fields as QPACK encodes them.
pub fn list(fields: &ours_h2::Fields) -> Vec<(&str, &str)> {
    fields
        .iter()
        .filter_map(|(name, value)| {
            Some((
                std::str::from_utf8(name).ok()?,
                std::str::from_utf8(value).ok()?,
            ))
        })
        .collect()
}
