//! A WebSocket connection as a byte stream: what the protocol reads and writes is its own
//! bytes, carried in binary frames.
//!
//! The shape follows sing-box's `WebsocketConn` in `transport/v2raywebsocket/conn.go`. Reads
//! hand back the payload of binary and continuation frames in order, skip text frames, and
//! answer control frames interleaved in a fragmented message where they arrive. Writes are one
//! binary frame per non-empty write and are never fragmented, as the reference writes them. A
//! close frame from the peer ends the read: `Ok(0)` for the normal or no-status code, an error
//! otherwise, as `wrapWsError` maps it.

use std::io;
use std::ops::Range;
use std::pin::Pin;
use std::task::{Context, Poll, Waker};

use ours_api::Stream;
use ours_api::stream::{ReadForm, ReadRanges, Splice, WriteForm, WriteOwned};
use ours_bufpool::Buf;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

use crate::frame::{
    self, CloseBody, Header, MAX_HEADER, OP_BINARY, OP_CLOSE, OP_CONTINUATION, OP_PING, OP_PONG,
    OP_TEXT, Side, apply_mask, encode_header, header_bytes, header_extra,
};

/// A frame larger than this is refused rather than reassembled: a peer-declared length is how one
/// frame pins memory. This cap is ours, not the reference's — gobwas has no limit and sing-box
/// sets none either, so a frame over it is one sing-box would carry.
pub const MAX_FRAME: u64 = 32 * 1024 * 1024;

/// One read from the socket fills at most this much.
const CHUNK: usize = 16 * 1024;

/// The relay's copy size over a stream that names none, such as plain TCP: a frame and a socket
/// read or write each carry this much, so a byte costs fewer syscalls.
const COPY: usize = 256 * 1024;

/// Bytes read from the socket and not yet consumed. Payload is mostly read straight into the
/// caller's buffer, so this holds headers and what one read brought past them. The allocation is
/// reused while data flows and let go when a read waits, so an idle connection keeps none.
#[derive(Default)]
struct Buffered {
    bytes: Vec<u8>,
    start: usize,
}

impl Buffered {
    fn as_slice(&self) -> &[u8] {
        &self.bytes[self.start..]
    }

    fn len(&self) -> usize {
        self.bytes.len() - self.start
    }

    fn is_empty(&self) -> bool {
        self.len() == 0
    }

    fn consume(&mut self, count: usize) {
        self.start += count;
        debug_assert!(self.start <= self.bytes.len());
        if self.start == self.bytes.len() {
            self.bytes.clear();
            self.start = 0;
        }
    }

    fn release_if_empty(&mut self) {
        if self.is_empty() {
            let _ = ours_bufpool::recycle_vec(std::mem::take(self).bytes);
        }
    }

    fn extend(&mut self, data: &[u8]) {
        if self.start > 0 {
            self.bytes.drain(..self.start);
            self.start = 0;
        }
        if self.bytes.capacity() == 0 {
            self.bytes = ours_bufpool::take_vec(CHUNK);
        }
        self.bytes.extend_from_slice(data);
    }
}

/// A WebSocket connection over a stream.
pub struct Conn {
    stream: Stream,
    side: Side,
    /// Payload to read before any frame: early data, or what was put back.
    unread: Vec<u8>,
    buffered: Buffered,
    /// The payload of the frame being read, when one is in progress.
    current: Option<Current>,
    /// Whether a fragmented message has started and not seen its final frame.
    in_message: bool,
    /// Whether the message being read is text and is therefore skipped whole, fragments and all.
    discard_message: bool,
    /// How the peer closed, once its close frame has been read; reads end here.
    close_end: Option<CloseEnd>,
    /// The socket itself ended.
    eof: bool,
    /// An error met after a read had already put payload in the caller's buffer.
    read_error: Option<io::Error>,
    /// Control bytes to send before the next read can proceed: a pong or a close answer.
    outbox: Vec<u8>,
    outbox_written: usize,
    /// A close frame has been written, so shutdown does not write another.
    sent_close: bool,
    /// The answer to the peer's close frame, held until this side shuts down: the peer ended its
    /// way only, and ours goes on until then.
    close_answer: Option<CloseBody>,
    /// A frame a write took, which the connection has not taken whole yet.
    write_frame: Option<WriteFrame>,
    write_waiter: Option<Waker>,
    /// The allocation of the last sent frame, reused by the next one until a flush.
    spare: Vec<u8>,
    /// Where the stream below left the records it opened, for a read of ranges.
    ranges: Vec<Range<usize>>,
}

struct Current {
    fin: bool,
    mask: [u8; 4],
    masked: bool,
    remaining: u64,
    consumed: u64,
    discard: bool,
}

struct WriteFrame {
    /// The frame as it goes on the wire: header, mask and masked payload.
    bytes: Frame,
    sent: usize,
}

enum Frame {
    /// Built by `poll_write`, from a copy of the caller's bytes.
    Copied(Vec<u8>),
    /// A relay buffer framed where it lies.
    Owned(Buf),
}

impl std::ops::Deref for Frame {
    type Target = [u8];

    fn deref(&self) -> &[u8] {
        match self {
            Frame::Copied(bytes) => bytes,
            Frame::Owned(buf) => buf,
        }
    }
}

impl Conn {
    /// Wraps `stream`, whose handshake is done, with bytes read past the handshake answered
    /// first.
    pub fn new(stream: Stream, leftover: Vec<u8>, side: Side) -> Conn {
        Conn {
            stream,
            side,
            unread: Vec::new(),
            buffered: Buffered {
                bytes: leftover,
                start: 0,
            },
            current: None,
            in_message: false,
            discard_message: false,
            close_end: None,
            eof: false,
            read_error: None,
            outbox: Vec::new(),
            outbox_written: 0,
            sent_close: false,
            close_answer: None,
            write_frame: None,
            write_waiter: None,
            spare: Vec::new(),
            ranges: Vec::new(),
        }
    }

    /// The peer's address, when the stream is a plain TCP connection that knows it.
    pub fn peer(&self) -> Option<std::net::SocketAddr> {
        match &self.stream {
            Stream::Tcp(tcp) => tcp.peer_addr().ok(),
            _ => None,
        }
    }

    /// Appends a control frame to the outbox.
    fn queue_control(&mut self, opcode: u8, payload: &[u8]) {
        let mask = self.side.masks_outgoing().then(random_mask);
        encode_header(true, opcode, mask, payload.len() as u64, &mut self.outbox);
        match mask {
            Some(key) => {
                let mut masked = payload.to_vec();
                apply_mask(&mut masked, key, 0);
                self.outbox.extend_from_slice(&masked);
            }
            None => self.outbox.extend_from_slice(payload),
        }
    }

    /// Writes as much of the outbox as the socket takes.
    fn poll_outbox(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        std::task::ready!(self.poll_frame(cx))?;
        while self.outbox_written < self.outbox.len() {
            match Pin::new(&mut self.stream).poll_write(cx, &self.outbox[self.outbox_written..]) {
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "websocket write stalled",
                    )));
                }
                Poll::Ready(Ok(written)) => self.outbox_written += written,
                Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                Poll::Pending => return Poll::Pending,
            }
        }
        self.outbox.clear();
        self.outbox_written = 0;
        Poll::Ready(Ok(()))
    }

    fn poll_frame(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if let Some(frame) = self.write_frame.as_mut() {
            while frame.sent < frame.bytes.len() {
                match Pin::new(&mut self.stream).poll_write(cx, &frame.bytes[frame.sent..]) {
                    Poll::Ready(Ok(0)) => return Poll::Ready(Err(io::ErrorKind::WriteZero.into())),
                    Poll::Ready(Ok(written)) => frame.sent += written,
                    Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                    Poll::Pending => return Poll::Pending,
                }
            }
            if let Some(waiter) = self.write_waiter.take()
                && !waiter.will_wake(cx.waker())
            {
                waiter.wake();
            }
        }
        Poll::Ready(Ok(()))
    }

    /// Reads more bytes into `buffered` unless the socket has ended.
    fn poll_fill(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if self.eof {
            return Poll::Ready(Ok(()));
        }
        let mut chunk = [0u8; CHUNK];
        let mut read = ReadBuf::new(&mut chunk);
        match Pin::new(&mut self.stream).poll_read(cx, &mut read) {
            Poll::Ready(Ok(())) => {
                if read.filled().is_empty() {
                    self.eof = true;
                } else {
                    self.buffered.extend(read.filled());
                }
                Poll::Ready(Ok(()))
            }
            Poll::Ready(Err(error)) => Poll::Ready(Err(error)),
            Poll::Pending => Poll::Pending,
        }
    }

    /// Takes the next frame header into `current`, or reports the end of the stream.
    fn poll_next_header(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<Option<Header>>> {
        loop {
            if self.buffered.len() >= 2 {
                let extra = header_extra(self.buffered.as_slice()[1]);
                if self.buffered.len() >= 2 + extra {
                    let header = frame::decode_header(&self.buffered.as_slice()[..2 + extra])?;
                    frame::check_header(&header, self.side, self.in_message)?;
                    if header.is_control()
                        && self.buffered.len() < 2 + extra + header.length as usize
                    {
                        if self.eof {
                            return Poll::Ready(Err(unexpected_eof()));
                        }
                        std::task::ready!(self.poll_fill(cx))?;
                        continue;
                    }
                    self.buffered.consume(2 + extra);
                    return Poll::Ready(Ok(Some(header)));
                }
            }
            if self.eof {
                return Poll::Ready(if self.buffered.is_empty() {
                    Ok(None)
                } else {
                    Err(unexpected_eof())
                });
            }
            match self.poll_fill(cx) {
                Poll::Ready(Ok(())) => continue,
                Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                Poll::Pending => return Poll::Pending,
            }
        }
    }
}

impl Conn {
    /// Takes in a frame whose header was read: a control frame, its payload in `buffered`, is
    /// answered; a data frame becomes the one being read.
    fn begin_frame(&mut self, header: Header) -> io::Result<()> {
        frame::check_header(&header, self.side, self.in_message)?;
        if header.length > MAX_FRAME {
            return Err(frame::protocol("frame over the message limit"));
        }
        if header.is_control() {
            let length = header.length as usize;
            let mut payload = self.buffered.as_slice()[..length].to_vec();
            self.buffered.consume(length);
            if header.masked {
                apply_mask(&mut payload, header.mask, 0);
            }
            match header.opcode {
                OP_PING => self.queue_control(OP_PONG, &payload),
                OP_PONG => {}
                _ => {
                    let end = match CloseBody::decode(&payload) {
                        Ok(body) => {
                            if !self.sent_close {
                                self.close_answer = Some(frame::close_response(&body));
                            }
                            CloseEnd::from(body.code)
                        }
                        Err(_) => {
                            if !self.sent_close {
                                let answer = CloseBody {
                                    code: Some(frame::CLOSE_PROTOCOL_ERROR),
                                    reason: String::new(),
                                };
                                self.queue_control(OP_CLOSE, &answer.encode());
                                self.sent_close = true;
                            }
                            CloseEnd::Abnormal(frame::CLOSE_PROTOCOL_ERROR)
                        }
                    };
                    self.close_end = Some(end);
                }
            }
            return Ok(());
        }
        if header.opcode != OP_CONTINUATION {
            self.discard_message = header.opcode == OP_TEXT;
        }
        if !header.fin {
            self.in_message = true;
        }
        self.current = Some(Current {
            fin: header.fin,
            mask: header.mask,
            masked: header.masked,
            remaining: header.length,
            consumed: 0,
            discard: self.discard_message,
        });
        Ok(())
    }
}

fn unexpected_eof() -> io::Error {
    io::Error::new(
        io::ErrorKind::UnexpectedEof,
        "websocket stream ended inside a frame",
    )
}

fn random_mask() -> [u8; 4] {
    let mut mask = [0u8; 4];
    rand_core::Rng::fill_bytes(&mut rand_core::UnwrapErr(getrandom::SysRng), &mut mask);
    mask
}

impl AsyncRead for Conn {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if !this.unread.is_empty() {
            let n = buf.remaining().min(this.unread.len());
            buf.put_slice(&this.unread[..n]);
            this.unread.drain(..n);
            return Poll::Ready(Ok(()));
        }
        if let Some(error) = this.read_error.take() {
            return Poll::Ready(Err(error));
        }
        // An error returned with the payload already put in `buf` would drop that payload, so
        // the payload goes back first and the error with the next read.
        let start = buf.filled().len();
        match this.poll_frames(cx, buf) {
            Poll::Ready(Err(error)) if buf.filled().len() > start => {
                this.read_error = Some(error);
                Poll::Ready(Ok(()))
            }
            poll => poll,
        }
    }
}

impl Conn {
    fn poll_frames(&mut self, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        let this = self;
        // Whether this call has already given the caller bytes. A read that would block after
        // some bytes hands those back instead of waiting for more, so a fragmented message and
        // the data after it can arrive in one call; a read that would block with nothing hands
        // the task back.
        let mut filled = false;
        macro_rules! pending {
            () => {{
                if filled {
                    return Poll::Ready(Ok(()));
                }
                this.buffered.release_if_empty();
                return Poll::Pending;
            }};
        }
        loop {
            if !this.outbox.is_empty() {
                match this.poll_outbox(cx) {
                    Poll::Ready(Ok(())) => {}
                    Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                    Poll::Pending => pending!(),
                }
            }
            // A pong, or the answer to a malformed close frame, goes out before reads end.
            if let Some(end) = this.close_end {
                if filled {
                    return Poll::Ready(Ok(()));
                }
                return Poll::Ready(end.result());
            }
            if let Some(current) = this.current.as_mut() {
                if current.remaining == 0 {
                    let fin = current.fin;
                    this.current = None;
                    if fin {
                        this.in_message = false;
                        this.discard_message = false;
                    }
                    continue;
                }
                if buf.remaining() == 0 {
                    return Poll::Ready(Ok(()));
                }
                if this.buffered.is_empty() {
                    if this.eof {
                        return Poll::Ready(Err(unexpected_eof()));
                    }
                    // Reads go straight into the caller's buffer, all of it: a stream below
                    // that is offered less than a record keeps the rest aside in a copy. What
                    // lands past this frame moves to `buffered`.
                    if !current.discard {
                        let mut direct = ReadBuf::new(buf.initialize_unfilled());
                        match Pin::new(&mut this.stream).poll_read(cx, &mut direct) {
                            Poll::Ready(Ok(())) => {
                                let total = direct.filled().len();
                                if total == 0 {
                                    this.eof = true;
                                    continue;
                                }
                                let read = (total as u64).min(current.remaining) as usize;
                                if read < total {
                                    this.buffered.extend(&direct.filled()[read..]);
                                }
                                let start = buf.filled().len();
                                buf.advance(read);
                                if current.masked {
                                    apply_mask(
                                        &mut buf.filled_mut()[start..],
                                        current.mask,
                                        current.consumed as usize,
                                    );
                                }
                                current.remaining -= read as u64;
                                current.consumed += read as u64;
                                filled = true;
                                continue;
                            }
                            Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                            Poll::Pending => pending!(),
                        }
                    }
                    match this.poll_fill(cx) {
                        Poll::Ready(Ok(())) => continue,
                        Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                        Poll::Pending => pending!(),
                    }
                }
                let current = this.current.as_mut().expect("the frame was just checked");
                let take = (buf.remaining() as u64)
                    .min(current.remaining)
                    .min(this.buffered.len() as u64) as usize;
                if !current.discard {
                    let start = buf.filled().len();
                    buf.put_slice(&this.buffered.as_slice()[..take]);
                    if current.masked {
                        apply_mask(
                            &mut buf.filled_mut()[start..],
                            current.mask,
                            current.consumed as usize,
                        );
                    }
                    filled = true;
                }
                this.buffered.consume(take);
                current.remaining -= take as u64;
                current.consumed += take as u64;
                continue;
            }
            // No room left for data: hand back what was read. A control frame is not consumed
            // here, so it stays queued ahead of the next data byte.
            if buf.remaining() == 0 {
                return Poll::Ready(Ok(()));
            }
            let header = match this.poll_next_header(cx) {
                Poll::Ready(Ok(Some(header))) => header,
                Poll::Ready(Ok(None)) => {
                    this.eof = true;
                    return Poll::Ready(Ok(()));
                }
                Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                Poll::Pending => pending!(),
            };
            if let Err(error) = this.begin_frame(header) {
                return Poll::Ready(Err(error));
            }
        }
    }
}

/// How a connection ended, from the close frame the peer sent.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum CloseEnd {
    /// The normal or no-status code: the peer closed the WebSocket, which reads as end of stream.
    Clean,
    Abnormal(u16),
}

impl CloseEnd {
    fn from(code: Option<u16>) -> CloseEnd {
        match code {
            None | Some(frame::CLOSE_NORMAL) => CloseEnd::Clean,
            Some(code) => CloseEnd::Abnormal(code),
        }
    }

    fn result(self) -> io::Result<()> {
        match self {
            CloseEnd::Clean => Ok(()),
            CloseEnd::Abnormal(code) => Err(io::Error::new(
                io::ErrorKind::ConnectionAborted,
                format!("websocket closed: {code}"),
            )),
        }
    }
}

impl AsyncWrite for Conn {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        // The read side may finish the previous frame while answering a ping.
        this.write_waiter = Some(cx.waker().clone());
        std::task::ready!(this.poll_written(cx))?;
        if !this.outbox.is_empty() {
            std::task::ready!(this.poll_outbox(cx))?;
        }
        // One binary frame per write, never fragmented, as `Writer.WriteBuffer` writes them. The
        // whole frame is built first so a partial socket write resumes at the right byte; it is
        // the write's once built, so a write given up on after that cannot leave it to another.
        let key = this.side.masks_outgoing().then(random_mask);
        let mut bytes = std::mem::take(&mut this.spare);
        if bytes.capacity() == 0 {
            bytes = ours_bufpool::take_vec(14 + buf.len());
        }
        bytes.clear();
        bytes.reserve(14 + buf.len());
        encode_header(true, OP_BINARY, key, buf.len() as u64, &mut bytes);
        let header_len = bytes.len();
        bytes.extend_from_slice(buf);
        if let Some(key) = key {
            apply_mask(&mut bytes[header_len..], key, 0);
        }
        this.write_frame = Some(WriteFrame {
            bytes: Frame::Copied(bytes),
            sent: 0,
        });
        if let Poll::Ready(Err(error)) = this.poll_written(cx) {
            return Poll::Ready(Err(error));
        }
        Poll::Ready(Ok(buf.len()))
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        std::task::ready!(this.poll_written(cx))?;
        std::task::ready!(this.poll_outbox(cx))?;
        // A flush is where a relay goes idle, so the frame buffer is not kept across waits.
        let _ = ours_bufpool::recycle_vec(std::mem::take(&mut this.spare));
        Pin::new(&mut this.stream).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if !this.sent_close {
            this.sent_close = true;
            let body = this.close_answer.take().unwrap_or_else(CloseBody::normal);
            this.queue_control(OP_CLOSE, &body.encode());
        }
        match this.poll_outbox(cx) {
            Poll::Ready(Ok(())) => {}
            Poll::Ready(Err(error)) => {
                if error.kind() != io::ErrorKind::BrokenPipe {
                    return Poll::Ready(Err(error));
                }
            }
            Poll::Pending => return Poll::Pending,
        }
        Pin::new(&mut this.stream).poll_shutdown(cx)
    }
}

impl Conn {
    /// Finishes sending the frame a write took, and lets its buffer go.
    fn poll_written(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if self.write_frame.is_some() {
            std::task::ready!(self.poll_frame(cx))?;
            if let Some(WriteFrame {
                bytes: Frame::Copied(bytes),
                ..
            }) = self.write_frame.take()
            {
                self.spare = bytes;
            }
        }
        Poll::Ready(Ok(()))
    }

    /// The header of a frame as large as the relay's copy fills.
    fn full_header(&self) -> usize {
        if self.side.masks_outgoing() { 14 } else { 10 }
    }
}

impl Splice for Conn {
    /// A frame and its header fill what the stream below takes in one write, so over TLS the
    /// records come out full rather than a full one and a header's worth.
    fn copy_buffer_size(&self) -> Option<usize> {
        Some(self.stream.copy_buffer_size().unwrap_or(COPY) - self.full_header())
    }

    /// Records the stream below opens in place are read as they lie, unmasked there, the frame
    /// headers between them left out; a header cut off by the end of a read is finished by a
    /// copying read.
    fn read_form(&mut self) -> ReadForm<'_> {
        let idle = self.unread.is_empty() && self.buffered.is_empty() && self.read_error.is_none();
        if idle
            && matches!(
                self.stream.read_form().unless_spliced(),
                ReadForm::Ranges(_)
            )
        {
            ReadForm::Ranges(self)
        } else {
            ReadForm::Copy
        }
    }

    fn write_form(&mut self) -> WriteForm<'_> {
        WriteForm::Owned(self)
    }

    fn take_read_pending(&mut self) -> Vec<u8> {
        std::mem::take(&mut self.unread)
    }

    fn take_write_head(&mut self) -> Vec<u8> {
        Vec::new()
    }

    fn put_back(&mut self, mut data: Vec<u8>) {
        data.extend_from_slice(&self.unread);
        self.unread = data;
    }
}

impl ReadRanges for Conn {
    fn poll_read_ranges(
        &mut self,
        cx: &mut Context<'_>,
        buf: &mut [u8],
        data: &mut Vec<Range<usize>>,
    ) -> Poll<io::Result<usize>> {
        if let Some(error) = self.read_error.take() {
            return Poll::Ready(Err(error));
        }
        if !self.outbox.is_empty() {
            std::task::ready!(self.poll_outbox(cx))?;
        }
        if let Some(end) = self.close_end {
            return Poll::Ready(end.result().map(|()| 0));
        }
        let ReadForm::Ranges(reader) = self.stream.read_form().unless_spliced() else {
            return Poll::Ready(Err(io::ErrorKind::Unsupported.into()));
        };
        let mut ranges = std::mem::take(&mut self.ranges);
        ranges.clear();
        let polled = reader.poll_read_ranges(cx, buf, &mut ranges);
        let first = data.len();
        let result = match polled {
            Poll::Pending => {
                self.buffered.release_if_empty();
                Poll::Pending
            }
            Poll::Ready(Ok(0)) => {
                self.eof = true;
                let inside = self.current.as_ref().is_some_and(|c| c.remaining > 0);
                Poll::Ready(if inside || !self.buffered.is_empty() {
                    Err(unexpected_eof())
                } else {
                    Ok(0)
                })
            }
            Poll::Ready(Ok(used)) => {
                let walked = ranges
                    .iter()
                    .try_for_each(|range| self.walk(buf, range.clone(), data));
                self.buffered.release_if_empty();
                match walked {
                    // The payload already found goes back first, the error with the next read.
                    Err(error) if data.len() > first => {
                        self.read_error = Some(error);
                        Poll::Ready(Ok(used))
                    }
                    Err(error) => Poll::Ready(Err(error)),
                    Ok(()) => Poll::Ready(Ok(used)),
                }
            }
            Poll::Ready(Err(error)) => Poll::Ready(Err(error)),
        };
        self.ranges = ranges;
        result
    }
}

impl Conn {
    /// Takes the frames in `buf[range]`: payload is unmasked where it lies and pushed to `data`,
    /// headers and control frames go through `buffered`.
    fn walk(
        &mut self,
        buf: &mut [u8],
        range: Range<usize>,
        data: &mut Vec<Range<usize>>,
    ) -> io::Result<()> {
        let mut at = range.start;
        while at < range.end && self.close_end.is_none() {
            let Some(current) = self.current.as_mut() else {
                at += self.feed_header(&buf[at..range.end])?;
                continue;
            };
            let take = ((range.end - at) as u64).min(current.remaining) as usize;
            if !current.discard && take > 0 {
                if current.masked {
                    apply_mask(
                        &mut buf[at..at + take],
                        current.mask,
                        current.consumed as usize,
                    );
                }
                match data.last_mut() {
                    Some(last) if last.end == at => last.end += take,
                    _ => data.push(at..at + take),
                }
            }
            current.remaining -= take as u64;
            current.consumed += take as u64;
            at += take;
            if current.remaining == 0 {
                let fin = current.fin;
                self.current = None;
                if fin {
                    self.in_message = false;
                    self.discard_message = false;
                }
            }
        }
        Ok(())
    }

    /// Adds what of `bytes` the next frame header needs to `buffered`, with a control frame's
    /// payload, and begins the frame once that is whole. Returns how many bytes it took.
    fn feed_header(&mut self, bytes: &[u8]) -> io::Result<usize> {
        let mut used = 0;
        loop {
            let held = self.buffered.as_slice();
            let need = if held.len() < 2 {
                2
            } else {
                let head = 2 + header_extra(held[1]);
                if held.len() < head {
                    head
                } else {
                    let header = frame::decode_header(&held[..head])?;
                    frame::check_header(&header, self.side, self.in_message)?;
                    let whole = if header.is_control() {
                        head + header.length as usize
                    } else {
                        head
                    };
                    if held.len() >= whole {
                        self.buffered.consume(head);
                        self.begin_frame(header)?;
                        return Ok(used);
                    }
                    whole
                }
            };
            if used == bytes.len() {
                return Ok(used);
            }
            let take = (need - held.len()).min(bytes.len() - used);
            self.buffered.extend(&bytes[used..used + take]);
            used += take;
        }
    }
}

impl WriteOwned for Conn {
    fn headroom(&self) -> usize {
        MAX_HEADER
    }

    /// The payload is masked and framed in place. The frame is taken once the one before it is
    /// out; what the socket does not take at once goes with the next write or flush.
    fn poll_write_owned(
        &mut self,
        cx: &mut Context<'_>,
        buf: &mut Option<Buf>,
    ) -> Poll<io::Result<()>> {
        std::task::ready!(self.poll_written(cx))?;
        if !self.outbox.is_empty() {
            std::task::ready!(self.poll_outbox(cx))?;
        }
        let mut data = buf.take().expect("a buffer to write");
        let key = self.side.masks_outgoing().then(random_mask);
        if let Some(key) = key {
            apply_mask(&mut data, key, 0);
        }
        let (header, len) = header_bytes(true, OP_BINARY, key, data.len() as u64);
        if data.prepend(&header[..len]).is_err() {
            return Poll::Ready(Err(io::Error::other("no room for a websocket header")));
        }
        self.write_frame = Some(WriteFrame {
            bytes: Frame::Owned(data),
            sent: 0,
        });
        if let Poll::Ready(Err(error)) = self.poll_written(cx) {
            return Poll::Ready(Err(error));
        }
        Poll::Ready(Ok(()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, TcpStream};

    fn frame_bytes(opcode: u8, fin: bool, payload: &[u8], mask: Option<[u8; 4]>) -> Vec<u8> {
        let mut bytes = Vec::new();
        encode_header(fin, opcode, mask, payload.len() as u64, &mut bytes);
        let mut body = payload.to_vec();
        if let Some(key) = mask {
            apply_mask(&mut body, key, 0);
        }
        bytes.extend_from_slice(&body);
        bytes
    }

    async fn pair() -> (Conn, TcpStream) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let client =
            ours_api::task::spawn(async move { TcpStream::connect(address).await.unwrap() });
        let (server, _) = listener.accept().await.unwrap();
        let client = client.await.unwrap();
        (
            Conn::new(Stream::Tcp(server), Vec::new(), Side::Server),
            client,
        )
    }

    #[tokio::test]
    async fn data_reads_across_frames_and_fragments() {
        let (mut conn, mut peer) = pair().await;
        let mut bytes = frame_bytes(OP_BINARY, false, b"hel", Some([1, 2, 3, 4]));
        bytes.extend(frame_bytes(
            OP_CONTINUATION,
            false,
            b"lo",
            Some([5, 6, 7, 8]),
        ));
        bytes.extend(frame_bytes(OP_CONTINUATION, true, b"!", Some([9, 9, 9, 9])));
        peer.write_all(&bytes).await.unwrap();
        let mut read = vec![0u8; 16];
        let filled = conn.read(&mut read).await.unwrap();
        assert_eq!(&read[..filled], b"hello!");
    }

    #[tokio::test]
    async fn payload_before_eof_inside_a_frame_is_read_before_the_error() {
        let (near, mut far) = tokio::io::duplex(64);
        far.shutdown().await.unwrap();
        let mut bytes = frame_bytes(OP_BINARY, true, b"abcdef", Some([1, 2, 3, 4]));
        bytes.truncate(bytes.len() - 3);
        let mut conn = Conn::new(Stream::Boxed(Box::new(near)), bytes, Side::Server);
        let mut read = vec![0u8; 16];
        let filled = conn.read(&mut read).await.unwrap();
        assert_eq!(&read[..filled], b"abc");
        let error = conn.read(&mut read).await.unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::UnexpectedEof);
    }

    #[tokio::test]
    async fn a_large_masked_frame_unmasks_across_small_reads_and_keeps_no_buffer() {
        let (mut conn, mut peer) = pair().await;
        let payload: Vec<u8> = (0..100_003u32).map(|i| (i * 7 + i / 251) as u8).collect();
        let mut bytes = frame_bytes(OP_BINARY, true, &payload, Some([0x12, 0x34, 0x56, 0x78]));
        bytes.extend(frame_bytes(OP_BINARY, true, b"tail", Some([9, 8, 7, 6])));
        let writer = ours_api::task::spawn(async move {
            for chunk in bytes.chunks(4093) {
                peer.write_all(chunk).await.unwrap();
            }
            peer
        });
        let mut read = vec![0u8; payload.len() + 4];
        let mut at = 0;
        while at < read.len() {
            let end = (at + 1000).min(read.len());
            let count = conn.read(&mut read[at..end]).await.unwrap();
            assert_ne!(count, 0, "stream ended at {at} of {}", read.len());
            at += count;
        }
        let _peer = writer.await.unwrap();
        let mismatch = read[..payload.len()]
            .iter()
            .zip(&payload)
            .position(|(got, want)| got != want);
        assert_eq!(mismatch, None, "first mismatching payload byte");
        assert_eq!(&read[payload.len()..], b"tail");
        let mut more = [0u8; 1];
        let waited =
            tokio::time::timeout(std::time::Duration::from_millis(50), conn.read(&mut more)).await;
        assert!(
            waited.is_err(),
            "a read with nothing sent did not wait: {waited:?}"
        );
        assert_eq!(
            conn.buffered.bytes.capacity(),
            0,
            "a waiting connection keeps its read buffer"
        );
    }

    #[tokio::test]
    async fn control_frames_are_answered_between_fragments() {
        let (mut conn, mut peer) = pair().await;
        let mut bytes = frame_bytes(OP_BINARY, false, b"ab", Some([1, 1, 1, 1]));
        bytes.extend(frame_bytes(OP_PING, true, b"p", Some([2, 2, 2, 2])));
        bytes.extend(frame_bytes(
            OP_CONTINUATION,
            true,
            b"cd",
            Some([3, 3, 3, 3]),
        ));
        peer.write_all(&bytes).await.unwrap();
        let mut read = [0u8; 2];
        conn.read_exact(&mut read).await.unwrap();
        assert_eq!(&read, b"ab");

        // The ping is met by the next read, which answers it and then continues the message;
        // the answer is on the socket, without a mask (the server does not mask) and before
        // the payload that follows it.
        let mut rest = [0u8; 2];
        conn.read_exact(&mut rest).await.unwrap();
        assert_eq!(&rest, b"cd");
        let mut pong = [0u8; 3];
        peer.read_exact(&mut pong).await.unwrap();
        assert_eq!(pong, [0x8a, 0x01, b'p']);
    }

    #[tokio::test]
    async fn a_new_data_frame_inside_a_fragmented_message_is_an_error() {
        let (mut conn, mut peer) = pair().await;
        let mut bytes = frame_bytes(OP_BINARY, false, b"a", Some([1, 1, 1, 1]));
        bytes.extend(frame_bytes(OP_BINARY, true, b"b", Some([2, 2, 2, 2])));
        peer.write_all(&bytes).await.unwrap();
        let mut read = vec![0u8; 4];
        let mut message = Vec::new();
        let error = loop {
            match conn.read(&mut read).await {
                Ok(count) => message.extend_from_slice(&read[..count]),
                Err(error) => break error,
            }
        };
        assert_eq!(message, b"a");
        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
    }

    #[tokio::test]
    async fn text_frames_are_skipped() {
        let (mut conn, mut peer) = pair().await;
        let mut bytes = frame_bytes(OP_TEXT, true, b"ignored", Some([0, 0, 0, 1]));
        bytes.extend(frame_bytes(OP_BINARY, true, b"kept", Some([0, 0, 0, 2])));
        peer.write_all(&bytes).await.unwrap();
        let mut read = vec![0u8; 8];
        let filled = conn.read(&mut read).await.unwrap();
        assert_eq!(&read[..filled], b"kept");
    }

    #[tokio::test]
    async fn empty_final_frame_is_not_data() {
        let (mut conn, mut peer) = pair().await;
        let mut bytes = frame_bytes(OP_BINARY, false, b"", Some([0, 0, 0, 0]));
        bytes.extend(frame_bytes(OP_CONTINUATION, true, b"x", Some([0, 0, 0, 0])));
        peer.write_all(&bytes).await.unwrap();
        let mut read = vec![0u8; 4];
        let filled = conn.read(&mut read).await.unwrap();
        assert_eq!(&read[..filled], b"x");
    }

    #[tokio::test]
    async fn a_close_frame_ends_the_read_and_is_answered_at_the_shutdown() {
        let (mut conn, mut peer) = pair().await;
        peer.write_all(&frame_bytes(
            OP_CLOSE,
            true,
            &[0x03, 0xe8],
            Some([1, 2, 3, 4]),
        ))
        .await
        .unwrap();
        let mut read = vec![0u8; 4];
        assert_eq!(conn.read(&mut read).await.unwrap(), 0);

        conn.write_all(b"late").await.unwrap();
        conn.shutdown().await.unwrap();
        let mut rest = Vec::new();
        peer.read_to_end(&mut rest).await.unwrap();
        assert_eq!(
            rest,
            [&[0x82, 0x04][..], b"late", &[0x88, 0x02, 0x03, 0xe8]].concat()
        );
    }

    #[tokio::test]
    async fn an_abnormal_close_is_an_error() {
        let (mut conn, mut peer) = pair().await;
        peer.write_all(&frame_bytes(
            OP_CLOSE,
            true,
            &[0x03, 0xed],
            Some([1, 2, 3, 4]),
        ))
        .await
        .unwrap();
        let mut read = vec![0u8; 4];
        let error = conn.read(&mut read).await.unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::ConnectionAborted);
    }

    #[tokio::test]
    async fn an_unmasked_client_frame_is_an_error() {
        let (mut conn, mut peer) = pair().await;
        peer.write_all(&frame_bytes(OP_BINARY, true, b"x", None))
            .await
            .unwrap();
        let mut read = vec![0u8; 4];
        assert_eq!(
            conn.read(&mut read).await.unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );
    }

    #[tokio::test]
    async fn an_oversized_frame_header_is_refused_before_its_body() {
        for (length, taken) in [(32 << 20, true), ((32 << 20) + 1, false)] {
            let (mut conn, mut peer) = pair().await;
            let mut bytes = Vec::new();
            encode_header(true, OP_BINARY, Some([0; 4]), length, &mut bytes);
            bytes.push(b'x');
            peer.write_all(&bytes).await.unwrap();
            let read = conn.read(&mut [0u8; 4]).await;
            match taken {
                true => assert_eq!(read.unwrap(), 1, "{length} bytes"),
                false => {
                    let error = read.unwrap_err().to_string();
                    assert!(error.contains("over the message limit"), "{error}");
                }
            }
        }
    }

    #[tokio::test]
    async fn writes_are_masked_binary_frames() {
        let (mut client, mut peer) = pair().await;
        client.side = Side::Client;
        client.write_all(b"hi").await.unwrap();
        let mut bytes = [0u8; 8];
        peer.read_exact(&mut bytes).await.unwrap();
        assert_eq!(bytes[0], 0x82);
        assert_eq!(bytes[1] & 0x80, 0x80, "a client masks its frames");
        assert_eq!(bytes[1] & 0x7f, 2);
        let mut payload = bytes[6..8].to_vec();
        let key = [bytes[2], bytes[3], bytes[4], bytes[5]];
        apply_mask(&mut payload, key, 0);
        assert_eq!(payload, b"hi");
    }

    #[tokio::test]
    async fn a_copy_over_a_socket_is_one_bounded_frame() {
        for side in [Side::Client, Side::Server] {
            let (mut conn, _peer) = pair().await;
            conn.side = side;
            let frame = conn.copy_buffer_size().unwrap() + conn.full_header();
            assert_eq!(frame, COPY, "{side:?}: a copy and its header");
            assert!(frame <= ours_bufpool::huge_stream_pool().get().capacity());
        }
    }

    #[tokio::test]
    async fn owned_writes_frame_the_buffer_in_place() {
        let (mut client, mut peer) = pair().await;
        client.side = Side::Client;
        let payload: Vec<u8> = (0..70_000u32).map(|i| i as u8).collect();
        let mut buf = Buf::new(MAX_HEADER + payload.len(), client.headroom());
        buf.extend_from_slice(&payload).unwrap();
        let mut buf = Some(buf);
        std::future::poll_fn(|cx| client.poll_write_owned(cx, &mut buf))
            .await
            .unwrap();
        assert!(buf.is_none());
        let reader = ours_api::task::spawn(async move {
            let mut bytes = vec![0u8; 14 + 70_000];
            peer.read_exact(&mut bytes).await.unwrap();
            bytes
        });
        client.flush().await.unwrap();
        let bytes = reader.await.unwrap();
        let header = frame::decode_header(&bytes[..14]).unwrap();
        assert_eq!(
            (header.fin, header.opcode, header.length),
            (true, OP_BINARY, 70_000)
        );
        let mut body = bytes[14..].to_vec();
        apply_mask(&mut body, header.mask, 0);
        assert_eq!(body, payload);
    }

    #[tokio::test]
    async fn frames_in_records_are_read_as_ranges() {
        use ours_testkit::forms::{Reads, Writes, stream};
        let (inner, mut peer, calls) = stream(Reads::Ranges, Writes::Copy, 1 << 20);
        let mut conn = Conn::new(inner, Vec::new(), Side::Server);
        let payload: Vec<u8> = (0..9000u32).map(|i| (i * 31 + i / 7) as u8).collect();
        let mut bytes = frame_bytes(OP_BINARY, true, &payload[..2500], Some([1, 2, 3, 4]));
        bytes.extend(frame_bytes(OP_PING, true, b"p", Some([5, 5, 5, 5])));
        bytes.extend(frame_bytes(OP_TEXT, true, b"skipped", Some([6, 6, 6, 6])));
        bytes.extend(frame_bytes(
            OP_BINARY,
            false,
            &payload[2500..2600],
            Some([7, 0, 7, 0]),
        ));
        bytes.extend(frame_bytes(
            OP_CONTINUATION,
            true,
            &payload[2600..9000],
            Some([9, 8, 7, 6]),
        ));
        bytes.extend(frame_bytes(
            OP_CLOSE,
            true,
            &[0x03, 0xe8],
            Some([1, 1, 1, 1]),
        ));
        peer.write_all(&bytes).await.unwrap();
        let mut got = Vec::new();
        let mut ranges = Vec::new();
        let mut buf = vec![0u8; 3 * 1005 + 7];
        loop {
            assert!(matches!(conn.read_form(), ReadForm::Ranges(_)));
            ranges.clear();
            let used = std::future::poll_fn(|cx| conn.poll_read_ranges(cx, &mut buf, &mut ranges))
                .await
                .unwrap();
            if used == 0 {
                break;
            }
            for range in &ranges {
                got.extend_from_slice(&buf[range.clone()]);
            }
        }
        assert_eq!(got, payload);
        assert!(calls.ranges.load(std::sync::atomic::Ordering::Relaxed) > 3);
        conn.shutdown().await.unwrap();
        let mut answers = [0u8; 7];
        peer.read_exact(&mut answers).await.unwrap();
        assert_eq!(answers, [0x8a, 0x01, b'p', 0x88, 0x02, 0x03, 0xe8]);
    }

    /// Reads by ranges end as copying reads do: payload before a bad frame comes first and the
    /// error after it, and only an end between frames is an end of the stream.
    #[tokio::test]
    async fn reads_by_ranges_tell_a_cut_or_bad_stream_from_an_end() {
        use ours_testkit::forms::{Reads, Writes, stream};
        let good = frame_bytes(OP_BINARY, true, b"good", Some([1, 2, 3, 4]));
        let bad = frame_bytes(OP_BINARY, true, b"bad", None);
        let half = |cut: usize| [&good[..], &good[..cut]].concat();
        for (name, wire, payload, ending) in [
            ("an end between frames", good.clone(), "good", None),
            (
                "an unmasked frame",
                [&good[..], &bad].concat(),
                "good",
                Some(io::ErrorKind::InvalidData),
            ),
            (
                "a cut header",
                half(3),
                "good",
                Some(io::ErrorKind::UnexpectedEof),
            ),
            (
                "a cut payload",
                half(good.len() - 1),
                "goodgoo",
                Some(io::ErrorKind::UnexpectedEof),
            ),
        ] {
            let (inner, mut peer, _) = stream(Reads::Ranges, Writes::Copy, 1 << 16);
            let mut conn = Conn::new(inner, Vec::new(), Side::Server);
            peer.write_all(&wire).await.unwrap();
            drop(peer);
            let mut got = Vec::new();
            let mut buf = vec![0u8; 4096];
            let ended = loop {
                let mut ranges = Vec::new();
                let read =
                    std::future::poll_fn(|cx| conn.poll_read_ranges(cx, &mut buf, &mut ranges));
                match read.await {
                    Ok(0) => break None,
                    Ok(_) => ranges
                        .iter()
                        .for_each(|range| got.extend_from_slice(&buf[range.clone()])),
                    Err(error) => break Some(error.kind()),
                }
            };
            assert_eq!(std::str::from_utf8(&got).unwrap(), payload, "{name}");
            assert_eq!(ended, ending, "{name}");
        }
    }

    #[tokio::test]
    async fn put_back_data_is_read_before_frames() {
        let (mut server, mut peer) = pair().await;
        server.put_back(b"early".to_vec());
        peer.write_all(&frame_bytes(OP_BINARY, true, b" data", Some([9, 8, 7, 6])))
            .await
            .unwrap();
        let mut read = [0u8; 10];
        server.read_exact(&mut read).await.unwrap();
        assert_eq!(&read, b"early data");
    }

    #[tokio::test]
    async fn a_write_after_one_given_up_sends_its_own_bytes() {
        let (client, server) = tokio::io::duplex(64);
        let mut conn = Conn::new(Stream::Boxed(Box::new(server)), Vec::new(), Side::Server);
        let mut first = std::pin::pin!(conn.write(&[7u8; 4096]));
        let given_up = futures_poll(first.as_mut());
        let reading = ours_api::task::spawn(async move {
            let mut client = client;
            let mut sink = Vec::new();
            let _ = client.read_to_end(&mut sink).await;
            sink
        });
        let mut sent = vec![frame_bytes(OP_BINARY, true, &[7u8; 4096], None)];
        if given_up.is_none() {
            // Given up before it was taken: nothing of it is on the wire.
            sent.clear();
        }
        let written = conn.write(b"ab").await.unwrap();
        assert_eq!(written, 2);
        conn.flush().await.unwrap();
        drop(conn);
        sent.push(frame_bytes(OP_BINARY, true, b"ab", None));
        let wire = reading.await.unwrap();
        assert_eq!(
            wire.len(),
            sent.concat().len(),
            "the wire holds the frames of what each write was told it wrote"
        );
        assert!(
            wire == sent.concat(),
            "a frame on the wire is not its write's"
        );
    }

    /// A write takes its frame before the stream below has taken it whole: the flush sends the
    /// rest, with nothing written after it.
    #[tokio::test(start_paused = true)]
    async fn a_flush_sends_the_rest_of_a_frame() {
        let (mut client, server) = tokio::io::duplex(64);
        let mut conn = Conn::new(Stream::Boxed(Box::new(server)), Vec::new(), Side::Server);
        let written = conn.write(&[7u8; 4096]).await.unwrap();
        assert_eq!(written, 4096);
        let expected = frame_bytes(OP_BINARY, true, &[7u8; 4096], None);
        let mut wire = vec![0; expected.len()];
        let (flushed, read) = tokio::join!(
            conn.flush(),
            tokio::time::timeout(
                std::time::Duration::from_secs(5),
                client.read_exact(&mut wire)
            )
        );
        flushed.unwrap();
        read.expect("the frame arrives whole").unwrap();
        assert!(wire == expected, "the frame differs from what was written");
    }

    fn futures_poll<F: std::future::Future + Unpin>(future: F) -> Option<F::Output> {
        let waker = std::task::Waker::noop();
        let mut cx = Context::from_waker(waker);
        match std::pin::Pin::new(&mut { future }).poll(&mut cx) {
            Poll::Ready(output) => Some(output),
            Poll::Pending => None,
        }
    }
}
