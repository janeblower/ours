//! A VLESS connection as a stream: the request or response written before the first data, the
//! response read off the front on the client, and Vision when the flow asks for it. Each
//! direction lets splice through once the protocol is done with it.

use std::future::Future;
use std::io;
use std::pin::Pin;
use std::task::{Context, Poll, ready};

use ours_api::Stream;
use ours_api::dispatch::PAYLOAD_TIMEOUT;
use ours_api::stream::{ReadForm, ReadRanges, Side, Splice, WriteForm};
use ours_proto::carrier::Conn as Base;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::TcpStream;

use crate::protocol::ResponseReader;
use crate::vision::{CHUNK, Vision};

/// What VLESS runs over: the connection, or VLESS encryption on it.
pub enum Conn {
    Plain(Base),
    #[cfg(feature = "vlessenc")]
    Encrypted(Box<ours_vlessenc::Encrypted<Stream>>),
}

impl From<Stream> for Conn {
    fn from(stream: Stream) -> Conn {
        Conn::Plain(Base::from(stream))
    }
}

impl Conn {
    pub fn into_stream(self) -> Stream {
        match self {
            Conn::Plain(conn) => conn.into_stream(),
            #[cfg(feature = "vlessenc")]
            Conn::Encrypted(stream) => Stream::Boxed(stream),
        }
    }

    /// Ends a connection the inbound refuses, of which `read` was read, as [`Base::refuse`]
    /// does; one VLESS encryption carries closes as it closes.
    pub async fn refuse(self, read: Vec<u8>, alpn: &str, clock: &ours_clock::Clock) {
        match self {
            Conn::Plain(conn) => conn.refuse(read, alpn, clock).await,
            #[cfg(feature = "vlessenc")]
            conn @ Conn::Encrypted(_) => ours_proto::decoy::close(conn.into_stream()).await,
        }
    }

    pub(crate) fn tls(&self) -> Option<&ours_tls13::KernelStream> {
        match self {
            Conn::Plain(Base::Tls(tls)) => Some(tls),
            _ => None,
        }
    }

    pub(crate) fn tls_mut(&mut self) -> Option<&mut ours_tls13::KernelStream> {
        match self {
            Conn::Plain(Base::Tls(tls)) => Some(tls),
            _ => None,
        }
    }

    fn tcp(&self) -> Option<&TcpStream> {
        match self {
            Conn::Plain(conn) => conn.tcp(),
            #[cfg(feature = "vlessenc")]
            Conn::Encrypted(s) if s.can_splice() => match &s.inner {
                Stream::Tcp(tcp) => Some(tcp),
                _ => None,
            },
            #[cfg(feature = "vlessenc")]
            Conn::Encrypted(_) => None,
        }
    }

    fn poll_direct_read(
        &mut self,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        #[cfg(feature = "vlessenc")]
        if let Self::Encrypted(s) = self {
            return s.poll_raw_read(cx, buf);
        }
        poll_read_tcp(self.tcp().expect("Vision TCP"), cx, buf)
    }
    fn poll_direct_write(&mut self, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        #[cfg(feature = "vlessenc")]
        if let Self::Encrypted(s) = self {
            return s.poll_raw_write(cx, buf);
        }
        if let Some(tls) = self.tls_mut() {
            return tls.poll_write_raw(cx, buf);
        }
        poll_write_tcp(self.tcp().expect("Vision TCP"), cx, buf)
    }
    fn poll_direct_shutdown(&mut self, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        #[cfg(feature = "vlessenc")]
        if let Self::Encrypted(s) = self {
            return s.poll_raw_shutdown(_cx);
        }
        let _ = ours_net_sys::shutdown_write(self.tcp().expect("Vision TCP"));
        Poll::Ready(Ok(()))
    }
    fn take_pending(&mut self) -> Vec<u8> {
        match self {
            Conn::Plain(conn) => conn.take_pending(),
            #[cfg(feature = "vlessenc")]
            Conn::Encrypted(s) => s.take_pending(),
        }
    }

    /// Whether the conn can carry Vision: TLS 1.3 under which the TCP connection is reachable.
    pub fn supports_vision(&self) -> bool {
        #[cfg(feature = "vlessenc")]
        if matches!(self, Conn::Encrypted(_)) {
            return true;
        }
        self.tls().is_some_and(|tls| tls.kernel() == (false, false))
    }
}

impl AsyncRead for Conn {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Conn::Plain(conn) => Pin::new(conn).poll_read(cx, buf),
            #[cfg(feature = "vlessenc")]
            Conn::Encrypted(s) => Pin::new(s.as_mut()).poll_read(cx, buf),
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
            Conn::Plain(conn) => Pin::new(conn).poll_write(cx, buf),
            #[cfg(feature = "vlessenc")]
            Conn::Encrypted(s) => Pin::new(s.as_mut()).poll_write(cx, buf),
        }
    }

    fn poll_write_vectored(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        match self.get_mut() {
            Conn::Plain(conn) => Pin::new(conn).poll_write_vectored(cx, bufs),
            #[cfg(feature = "vlessenc")]
            Conn::Encrypted(s) => Pin::new(s.as_mut()).poll_write_vectored(cx, bufs),
        }
    }

    fn is_write_vectored(&self) -> bool {
        match self {
            Conn::Plain(conn) => conn.is_write_vectored(),
            #[cfg(feature = "vlessenc")]
            Conn::Encrypted(s) => s.is_write_vectored(),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Conn::Plain(conn) => Pin::new(conn).poll_flush(cx),
            #[cfg(feature = "vlessenc")]
            Conn::Encrypted(s) => Pin::new(s.as_mut()).poll_flush(cx),
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Conn::Plain(conn) => Pin::new(conn).poll_shutdown(cx),
            #[cfg(feature = "vlessenc")]
            Conn::Encrypted(s) => Pin::new(s.as_mut()).poll_shutdown(cx),
        }
    }
}

/// A bulk of data and how much of it is through.
#[derive(Default)]
struct Queue {
    data: Vec<u8>,
    at: usize,
}

impl Queue {
    fn is_empty(&self) -> bool {
        self.at == self.data.len()
    }

    fn rest(&self) -> &[u8] {
        &self.data[self.at..]
    }

    fn take(&mut self) -> Vec<u8> {
        let rest = self.data.split_off(self.at);
        self.data = Vec::new();
        self.at = 0;
        rest
    }

    fn push(&mut self, data: &[u8]) {
        self.extend(|queued| queued.extend_from_slice(data));
    }

    /// Lets `fill` append to what is queued.
    fn extend<R>(&mut self, fill: impl FnOnce(&mut Vec<u8>) -> R) -> R {
        if self.is_empty() {
            self.data.clear();
            self.at = 0;
        }
        fill(&mut self.data)
    }

    /// Keeps the storage for the next push: a bulk write reuses it rather than allocating anew.
    fn advance(&mut self, count: usize) {
        self.at += count;
        if self.is_empty() {
            self.data.clear();
            self.at = 0;
        }
    }

    /// Frees the storage once nothing is queued.
    fn release(&mut self) {
        if self.is_empty() {
            self.data = Vec::new();
            self.at = 0;
        }
    }
}

pub struct VlessStream {
    conn: Conn,
    /// Sent before anything else: a client's request, a server's response.
    head: Vec<u8>,
    /// A client sends its request even with nothing to send along, once it has waited for data
    /// to go with it for `PAYLOAD_TIMEOUT`.
    eager_head: bool,
    head_timer: Option<Pin<Box<tokio::time::Sleep>>>,
    /// The response still to be read off the front, on a client.
    response: Option<ResponseReader>,
    vision: Option<Box<Vision>>,
    /// The directions to hand to the kernel once Vision ends padding in them without going
    /// direct: sending, receiving.
    kernel: (bool, bool),
    /// Taken by a write, not yet passed to the conn.
    out: Queue,
    /// Read and not yet returned.
    input: Queue,
    scratch: Vec<u8>,
}

impl VlessStream {
    /// A client's stream: `request` goes first. Vision needs `conn` to be TLS it supports.
    pub fn client(conn: Conn, request: Vec<u8>, vision: Option<Vision>) -> VlessStream {
        VlessStream::new(
            conn,
            request,
            true,
            Some(ResponseReader::default()),
            vision,
            Vec::new(),
        )
    }

    /// A server's stream: the response goes first, and `read` is what came after the request.
    pub fn server(conn: Conn, vision: Option<Vision>, read: Vec<u8>) -> VlessStream {
        VlessStream::new(
            conn,
            crate::protocol::RESPONSE.to_vec(),
            false,
            None,
            vision,
            read,
        )
    }

    /// Has the kernel take over sending and receiving, as asked, in each direction where Vision
    /// ends padding without going direct.
    pub fn with_kernel(mut self, tx: bool, rx: bool) -> VlessStream {
        self.kernel = (tx, rx);
        self
    }

    fn new(
        conn: Conn,
        head: Vec<u8>,
        eager_head: bool,
        response: Option<ResponseReader>,
        vision: Option<Vision>,
        read: Vec<u8>,
    ) -> VlessStream {
        let mut stream = VlessStream {
            conn,
            head,
            eager_head,
            head_timer: None,
            response,
            vision: vision.map(Box::new),
            kernel: (false, false),
            out: Queue::default(),
            input: Queue::default(),
            scratch: Vec::new(),
        };
        if !read.is_empty() {
            stream.take_in(&read).expect("no response on a server");
        }
        stream
    }

    /// Handles data read from the conn: the response off the front, Vision's frames.
    fn take_in(&mut self, mut data: &[u8]) -> io::Result<()> {
        if let Some(response) = &mut self.response {
            let (used, done) = response.feed(data).map_err(invalid)?;
            data = &data[used..];
            if done {
                self.response = None;
            }
        }
        // A server may send its response in a record of its own: Vision then gets nothing, and
        // must not take that for a peer that does not pad.
        if data.is_empty() {
            return Ok(());
        }
        match &mut self.vision {
            Some(vision) if vision.is_unpadding() => {
                let direct = self
                    .input
                    .extend(|input| vision.read(data, input))
                    .map_err(invalid)?;
                if direct {
                    match &mut self.conn {
                        Conn::Plain(Base::Tls(tls)) => {
                            self.input.push(&tls.take_pending());
                            self.input.push(&tls.take_raw());
                        }
                        #[cfg(feature = "vlessenc")]
                        Conn::Encrypted(s) => self.input.push(&s.take_pending()),
                        _ => return Err(invalid("unsupported Vision direct stream".into())),
                    }
                }
            }
            _ => self.input.push(data),
        }
        Ok(())
    }

    fn direct_read(&self) -> bool {
        self.vision
            .as_ref()
            .is_some_and(|vision| vision.direct_read())
    }

    fn direct_write(&self) -> bool {
        self.vision
            .as_ref()
            .is_some_and(|vision| vision.direct_write())
    }

    fn unpadding(&self) -> bool {
        self.vision
            .as_ref()
            .is_some_and(|vision| vision.is_unpadding())
    }

    fn padding(&self) -> bool {
        self.vision
            .as_ref()
            .is_some_and(|vision| vision.is_padding())
    }

    /// Sends what writes took and have not sent: to the conn, then what goes to TCP directly.
    fn poll_send(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        while !self.out.is_empty() {
            let written = ready!(Pin::new(&mut self.conn).poll_write(cx, self.out.rest()))?;
            if written == 0 {
                return Poll::Ready(Err(io::ErrorKind::WriteZero.into()));
            }
            self.out.advance(written);
        }
        Poll::Ready(Ok(()))
    }

    /// Hands receiving to the kernel once Vision ended padding there without going direct.
    fn poll_kernel_rx(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if !self.kernel.1
            || !self
                .vision
                .as_ref()
                .is_some_and(|vision| vision.read_ended())
        {
            return Poll::Ready(Ok(()));
        }
        match &mut self.conn {
            Conn::Plain(Base::Tls(tls)) if !tls.kernel().1 => tls.poll_kernel(cx, false, true),
            _ => Poll::Ready(Ok(())),
        }
    }

    /// As `poll_kernel_rx`, for sending; once what was written so far is out.
    fn poll_kernel_tx(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if !self.kernel.0
            || !self
                .vision
                .as_ref()
                .is_some_and(|vision| vision.write_ended())
        {
            return Poll::Ready(Ok(()));
        }
        match &mut self.conn {
            Conn::Plain(Base::Tls(tls)) if !tls.kernel().0 && tls.can_kernel_tx() => {
                tls.poll_kernel(cx, true, false)
            }
            _ => Poll::Ready(Ok(())),
        }
    }

    /// Moves the head to what is to be sent, if it was not sent yet.
    fn queue_head(&mut self) {
        if !self.head.is_empty() {
            let head = std::mem::take(&mut self.head);
            self.out.push(&head);
        }
    }
}

fn invalid(error: String) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, error)
}

fn poll_write_tcp(tcp: &TcpStream, cx: &mut Context<'_>, data: &[u8]) -> Poll<io::Result<usize>> {
    loop {
        ready!(tcp.poll_write_ready(cx))?;
        match tcp.try_write(data) {
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => continue,
            result => return Poll::Ready(result),
        }
    }
}

fn poll_read_tcp(
    tcp: &TcpStream,
    cx: &mut Context<'_>,
    buf: &mut ReadBuf<'_>,
) -> Poll<io::Result<()>> {
    loop {
        ready!(tcp.poll_read_ready(cx))?;
        match tcp.try_read(buf.initialize_unfilled()) {
            Ok(read) => {
                buf.advance(read);
                return Poll::Ready(Ok(()));
            }
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => continue,
            Err(error) => return Poll::Ready(Err(error)),
        }
    }
}

impl AsyncRead for VlessStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        let polled = this.poll_read_inner(cx, buf);
        // Nothing is held when there is nothing to read: the storage kept for gathering goes.
        if polled.is_pending() {
            this.input.release();
            let _ = ours_bufpool::recycle_vec(std::mem::take(&mut this.scratch));
        }
        polled
    }
}

impl VlessStream {
    fn poll_read_inner(
        &mut self,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self;
        // Unpadding takes a chunk at a time; what the TLS already holds beyond it goes out in
        // the same read, not in a read and a write of its own each.
        let mut gathering = false;
        loop {
            if !this.input.is_empty()
                && !(gathering && this.unpadding() && this.input.rest().len() < buf.remaining())
            {
                let n = this.input.rest().len().min(buf.remaining());
                buf.put_slice(&this.input.rest()[..n]);
                this.input.advance(n);
                return Poll::Ready(Ok(()));
            }
            if this.eager_head && !this.head.is_empty() {
                let timer = this
                    .head_timer
                    .get_or_insert_with(|| Box::pin(tokio::time::sleep(PAYLOAD_TIMEOUT)));
                if timer.as_mut().poll(cx).is_ready() {
                    this.queue_head();
                }
            }
            if !this.out.is_empty()
                && let Poll::Ready(Err(error)) = this.poll_send(cx)
            {
                return Poll::Ready(Err(error));
            }
            if this.direct_read() {
                return this.conn.poll_direct_read(cx, buf);
            }
            ready!(this.poll_kernel_rx(cx))?;
            if this.response.is_none() && !this.unpadding() {
                return Pin::new(&mut this.conn).poll_read(cx, buf);
            }
            if this.scratch.is_empty() {
                this.scratch = ours_bufpool::take_initialized(CHUNK);
                this.scratch.resize(CHUNK, 0);
            }
            let mut read = ReadBuf::new(&mut this.scratch);
            let n = match Pin::new(&mut this.conn).poll_read(cx, &mut read) {
                Poll::Ready(result) => {
                    result?;
                    read.filled().len()
                }
                Poll::Pending if this.input.is_empty() => return Poll::Pending,
                Poll::Pending => 0,
            };
            if n == 0 && !this.input.is_empty() {
                gathering = false;
                continue;
            }
            if n == 0 {
                // Xray and sing-box send no response for a target that ended without data: an
                // end before its first byte is the end of the stream.
                if this.response.as_ref().is_some_and(ResponseReader::started) {
                    return Poll::Ready(Err(io::ErrorKind::UnexpectedEof.into()));
                }
                return Poll::Ready(Ok(()));
            }
            let data = std::mem::take(&mut this.scratch);
            let result = this.take_in(&data[..n]);
            if this.response.is_some() || this.unpadding() {
                this.scratch = data;
            }
            result?;
            gathering = true;
        }
    }
}

impl AsyncWrite for VlessStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        ready!(this.poll_send(cx))?;
        ready!(this.poll_kernel_tx(cx))?;
        if this.direct_write() && !this.padding() {
            // The outer TLS may still hold records of the frame that went direct.
            ready!(Pin::new(&mut this.conn).poll_flush(cx))?;
            return this.conn.poll_direct_write(cx, buf);
        }
        let taken = match &mut this.vision {
            Some(vision) if vision.is_padding() => {
                if !this.head.is_empty() {
                    this.out.push(&std::mem::take(&mut this.head));
                }
                this.out.extend(|out| vision.write(buf, out))
            }
            _ if this.head.is_empty() => return Pin::new(&mut this.conn).poll_write(cx, buf),
            _ => {
                let taken = buf.len().min(CHUNK);
                this.queue_head();
                this.out.push(&buf[..taken]);
                taken
            }
        };
        if let Poll::Ready(Err(error)) = this.poll_send(cx) {
            return Poll::Ready(Err(error));
        }
        Poll::Ready(Ok(taken))
    }

    // An h2 frame header and its payload then reach TLS in one write, as one record.
    fn poll_write_vectored(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        if this.head.is_empty() && this.vision.is_none() {
            ready!(this.poll_send(cx))?;
            return Pin::new(&mut this.conn).poll_write_vectored(cx, bufs);
        }
        let buf = bufs
            .iter()
            .find(|buf| !buf.is_empty())
            .map_or(&[][..], |buf| &buf[..]);
        Pin::new(this).poll_write(cx, buf)
    }

    fn is_write_vectored(&self) -> bool {
        self.vision.is_none() && self.conn.is_write_vectored()
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        ready!(this.poll_send(cx))?;
        this.out.release();
        Pin::new(&mut this.conn).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        this.queue_head();
        ready!(this.poll_send(cx))?;
        if this.direct_write() {
            ready!(Pin::new(&mut this.conn).poll_flush(cx))?;
            return this.conn.poll_direct_shutdown(cx);
        }
        Pin::new(&mut this.conn).poll_shutdown(cx)
    }
}

impl Splice for VlessStream {
    fn copy_buffer_size(&self) -> Option<usize> {
        match &self.conn {
            Conn::Plain(Base::Transport(stream)) => stream.copy_buffer_size(),
            Conn::Plain(Base::Tls(tls)) => tls.copy_buffer_size(),
            #[cfg(feature = "vlessenc")]
            Conn::Encrypted(_) => Some(ours_vlessenc::COPY_SIZE),
            _ => None,
        }
    }

    fn read_form(&mut self) -> ReadForm<'_> {
        if self.response.is_some() || self.unpadding() {
            return ReadForm::Copy;
        }
        if self.direct_read() {
            return self
                .conn
                .tcp()
                .map_or(ReadForm::Copy, |tcp| ReadForm::Raw(Side::Tcp(tcp)));
        }
        // Only once nothing of the protocol is left on the read side, nor waits for a read to
        // drive it: then reading the VLESS stream is reading what is under it.
        let idle = self.input.is_empty()
            && !(self.eager_head && !self.head.is_empty())
            && self.out.is_empty();
        #[cfg(feature = "unstable-ktls")]
        let kernel_next = self.kernel.1
            && self
                .vision
                .as_ref()
                .is_some_and(|vision| vision.read_ended());
        #[cfg(not(feature = "unstable-ktls"))]
        let kernel_next = false;
        if idle && !kernel_next && self.conn.tls().is_some_and(|tls| !tls.kernel().1) {
            return ReadForm::Ranges(self);
        }
        #[cfg(feature = "vlessenc")]
        if idle && matches!(&self.conn, Conn::Encrypted(_)) {
            return ReadForm::Ranges(self);
        }
        let pieces = idle && self.vision.is_none();
        match &mut self.conn {
            Conn::Plain(Base::Tcp(tcp)) => ReadForm::Raw(Side::Tcp(tcp)),
            #[cfg(feature = "unstable-ktls")]
            Conn::Plain(Base::Tls(tls)) if tls.kernel().1 => ReadForm::Raw(Side::Tls(tls.as_mut())),
            Conn::Plain(Base::Transport(stream)) => match stream.read_form() {
                ReadForm::Pieces(reader) if pieces => ReadForm::Pieces(reader),
                ReadForm::Ranges(reader) if pieces => ReadForm::Ranges(reader),
                form => form.raw_only(),
            },
            _ => ReadForm::Copy,
        }
    }

    fn write_form(&mut self) -> WriteForm<'_> {
        // The head goes out with the first data, in one write, as sing-box sends it.
        if !self.head.is_empty() || !self.out.is_empty() || self.padding() {
            return WriteForm::Copy;
        }
        if self.direct_write() {
            if let Some(tls) = self.conn.tls()
                && tls.has_unsent()
            {
                return WriteForm::Copy;
            }
            return self
                .conn
                .tcp()
                .map_or(WriteForm::Copy, |tcp| WriteForm::Raw(Side::Tcp(tcp)));
        }
        #[cfg(feature = "unstable-ktls")]
        let (kernel, kernel_next) = (
            self.conn.tls().is_some_and(|tls| tls.kernel().0),
            self.kernel.0,
        );
        #[cfg(not(feature = "unstable-ktls"))]
        let kernel_next = false;
        let records = !kernel_next && self.conn.tls().is_some_and(|tls| tls.can_write_from());
        match &mut self.conn {
            Conn::Plain(Base::Tcp(tcp)) => WriteForm::Raw(Side::Tcp(tcp)),
            Conn::Plain(Base::Tls(tls)) => {
                #[cfg(feature = "unstable-ktls")]
                if kernel {
                    return WriteForm::Raw(Side::Tls(tls.as_mut()));
                }
                if records {
                    WriteForm::Records(tls.as_mut())
                } else {
                    WriteForm::Copy
                }
            }
            Conn::Plain(Base::Transport(stream)) => stream.write_form(),
            #[cfg(feature = "vlessenc")]
            Conn::Encrypted(s) => WriteForm::Records(s.as_mut()),
            _ => WriteForm::Copy,
        }
    }

    fn take_read_pending(&mut self) -> Vec<u8> {
        let mut pending = self.input.take();
        pending.extend(self.conn.take_pending());
        pending
    }

    fn take_write_head(&mut self) -> Vec<u8> {
        let mut pending = match &mut self.conn {
            Conn::Plain(Base::Transport(stream)) => stream.take_write_head(),
            _ => Vec::new(),
        };
        pending.extend(std::mem::take(&mut self.head));
        pending
    }

    fn put_back(&mut self, mut data: Vec<u8>) {
        data.extend_from_slice(self.input.rest());
        self.input = Queue { data, at: 0 };
    }
}

impl ReadRanges for VlessStream {
    fn poll_read_ranges(
        &mut self,
        cx: &mut Context<'_>,
        buf: &mut [u8],
        data: &mut Vec<std::ops::Range<usize>>,
    ) -> Poll<io::Result<usize>> {
        self.input.release();
        match &mut self.conn {
            Conn::Plain(Base::Tls(tls)) => tls.poll_read_ranges(cx, buf, data),
            #[cfg(feature = "vlessenc")]
            Conn::Encrypted(s) => s.poll_read_ranges(cx, buf, data),
            _ => unreachable!("ranges are read from TLS or VLESS encryption"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    /// A server that sends its response in a write of its own, before Vision's first frame,
    /// as some servers do: the client still unpads.
    #[tokio::test]
    async fn a_response_alone_leaves_padding_on() {
        let uuid = [5; 16];
        let (near, mut far) = tokio::io::duplex(65536);
        let mut client = VlessStream::client(
            Conn::from(Stream::Boxed(Box::new(near))),
            Vec::new(),
            Some(Vision::new(uuid)),
        );
        let hello = [22u8, 3, 1, 0, 10, 1, 0, 0, 6, 3, 3, 0, 0, 0, 0];
        let mut frame = Vec::new();
        Vision::new(uuid).write(&hello, &mut frame);
        let serving = ours_api::task::spawn(async move {
            far.write_all(&crate::protocol::RESPONSE).await.unwrap();
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
            far.write_all(&frame).await.unwrap();
            far
        });
        let mut read = vec![0u8; hello.len()];
        client.read_exact(&mut read).await.unwrap();
        assert_eq!(read, hello);
        drop(serving.await.unwrap());
    }

    #[tokio::test]
    async fn a_client_waiting_for_the_response_holds_no_buffer() {
        let (near, _far) = tokio::io::duplex(64);
        let mut client =
            VlessStream::client(Conn::from(Stream::Boxed(Box::new(near))), Vec::new(), None);
        let mut buf = [0; 16];
        let waiting = std::future::poll_fn(|cx| {
            Poll::Ready(Pin::new(&mut client).poll_read(cx, &mut ReadBuf::new(&mut buf)))
        });
        assert!(waiting.await.is_pending());
        assert_eq!(client.scratch.capacity(), 0);
    }

    /// Xray and sing-box servers end without a response when the target ended without data:
    /// that is the end of the stream, but an end inside the response is not.
    #[tokio::test]
    async fn an_end_before_the_response_is_the_end() {
        for (sent, ends) in [(&[][..], true), (&crate::protocol::RESPONSE[..1], false)] {
            let (near, mut far) = tokio::io::duplex(64);
            let mut client =
                VlessStream::client(Conn::from(Stream::Boxed(Box::new(near))), Vec::new(), None);
            far.write_all(sent).await.unwrap();
            far.shutdown().await.unwrap();
            let mut rest = Vec::new();
            let read = client.read_to_end(&mut rest).await;
            assert_eq!(read.is_ok(), ends, "after {sent:?}: {read:?}");
        }
    }
}
