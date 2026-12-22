//! Connections as protocols hand them over: byte streams and packet flows.

use std::io;
use std::ops::Range;
use std::pin::Pin;
use std::task::{Context, Poll, ready};

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::TcpStream;

use crate::session::Destination;
use ours_bufpool::{Buf, packet_buf};

pub use ours_net_sys::stream::{
    AsyncStream, ReadForm, ReadPieces, ReadRanges, Splice, WriteForm, WriteFrom, WriteOwned,
    WriteRecords,
};

/// A byte stream. A plain TCP connection stays visible as such, and so does one whose TLS the
/// kernel handles, so a relay between two of them can move data in the kernel instead of through
/// a buffer.
pub enum Stream {
    Tcp(TcpStream),
    /// A protocol over a socket, each of whose directions may come to need the process no more.
    Spliced(Box<dyn Splice>),
    Boxed(Box<dyn AsyncStream>),
}

/// Writes `buf` from `at` on to `io`, then empties it: what a writer queued and the connection has
/// not taken yet.
pub fn poll_drain<W: AsyncWrite + Unpin + ?Sized>(
    io: &mut W,
    cx: &mut Context<'_>,
    buf: &mut Vec<u8>,
    at: &mut usize,
) -> Poll<io::Result<()>> {
    while *at < buf.len() {
        match Pin::new(&mut *io).poll_write(cx, &buf[*at..]) {
            Poll::Ready(Ok(0)) => return Poll::Ready(Err(io::ErrorKind::WriteZero.into())),
            Poll::Ready(Ok(count)) => *at += count,
            Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
            Poll::Pending => return Poll::Pending,
        }
    }
    buf.clear();
    *at = 0;
    Poll::Ready(Ok(()))
}

/// Kept by an empty queue: a batch of 64 KiB and the packet that ends it, so that a steady flow
/// does not allocate for each.
const QUEUE_KEPT: usize = 128 * 1024;

/// [`poll_drain`] for a queue that is added to while it drains: what was sent is let go of once
/// it is half of `buf`, so the queue stays bounded and the moves cost less than the sends did.
/// An empty queue gives back the memory a burst took.
pub fn poll_drain_queue<W: AsyncWrite + Unpin + ?Sized>(
    io: &mut W,
    cx: &mut Context<'_>,
    buf: &mut Vec<u8>,
    at: &mut usize,
) -> Poll<io::Result<()>> {
    let drained = poll_drain(io, cx, buf, at);
    if *at >= buf.len() - *at {
        buf.drain(..*at);
        *at = 0;
    }
    if buf.is_empty() {
        buf.shrink_to(QUEUE_KEPT);
    }
    drained
}

pub use ours_net_sys::splice::Side;

pub use ours_net_sys::ReadInto;

impl Stream {
    /// Preferred plaintext copy size of a framed protocol, if it has one.
    pub fn copy_buffer_size(&self) -> Option<usize> {
        match self {
            Stream::Spliced(stream) => stream.copy_buffer_size(),
            _ => None,
        }
    }

    /// The form reads take now: a plain TCP connection is a raw side.
    pub fn read_form(&mut self) -> ReadForm<'_> {
        match self {
            Stream::Tcp(tcp) => ReadForm::Raw(Side::Tcp(tcp)),
            Stream::Spliced(stream) => stream.read_form(),
            Stream::Boxed(_) => ReadForm::Copy,
        }
    }

    /// The form writes take now: a plain TCP connection is a raw side.
    pub fn write_form(&mut self) -> WriteForm<'_> {
        match self {
            Stream::Tcp(tcp) => WriteForm::Raw(Side::Tcp(tcp)),
            Stream::Spliced(stream) => stream.write_form(),
            Stream::Boxed(_) => WriteForm::Copy,
        }
    }

    /// What was read in the process and not yet returned, once reads go to splice.
    pub fn take_read_pending(&mut self) -> Vec<u8> {
        match self {
            Stream::Spliced(stream) => stream.take_read_pending(),
            _ => Vec::new(),
        }
    }

    /// What the protocol has yet to send first, once writes go to splice.
    pub fn take_write_head(&mut self) -> Vec<u8> {
        match self {
            Stream::Spliced(stream) => stream.take_write_head(),
            _ => Vec::new(),
        }
    }
}

impl AsyncRead for Stream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Stream::Tcp(stream) => Pin::new(stream).poll_read(cx, buf),
            Stream::Spliced(stream) => Pin::new(stream.as_mut()).poll_read(cx, buf),
            Stream::Boxed(stream) => Pin::new(stream.as_mut()).poll_read(cx, buf),
        }
    }
}

impl AsyncWrite for Stream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        match self.get_mut() {
            Stream::Tcp(stream) => Pin::new(stream).poll_write(cx, buf),
            Stream::Spliced(stream) => Pin::new(stream.as_mut()).poll_write(cx, buf),
            Stream::Boxed(stream) => Pin::new(stream.as_mut()).poll_write(cx, buf),
        }
    }

    fn poll_write_vectored(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        match self.get_mut() {
            Stream::Tcp(stream) => Pin::new(stream).poll_write_vectored(cx, bufs),
            Stream::Spliced(stream) => Pin::new(stream.as_mut()).poll_write_vectored(cx, bufs),
            Stream::Boxed(stream) => Pin::new(stream.as_mut()).poll_write_vectored(cx, bufs),
        }
    }

    fn is_write_vectored(&self) -> bool {
        match self {
            Stream::Tcp(stream) => stream.is_write_vectored(),
            Stream::Spliced(stream) => stream.supports_vectored_writes(),
            Stream::Boxed(stream) => stream.is_write_vectored(),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Stream::Tcp(stream) => Pin::new(stream).poll_flush(cx),
            Stream::Spliced(stream) => Pin::new(stream.as_mut()).poll_flush(cx),
            Stream::Boxed(stream) => Pin::new(stream.as_mut()).poll_flush(cx),
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Stream::Tcp(stream) => Pin::new(stream).poll_shutdown(cx),
            Stream::Spliced(stream) => Pin::new(stream.as_mut()).poll_shutdown(cx),
            Stream::Boxed(stream) => Pin::new(stream.as_mut()).poll_shutdown(cx),
        }
    }
}

/// A flow of packets, each with the address it came from or goes to.
///
/// A packet arrives in a buffer taken from a pool only once there is data, so an idle flow holds
/// no buffer. Sending never waits: once [`PacketConn::poll_send_ready`] has said so, a packet that
/// still does not fit is dropped, as the network itself would do.
pub trait PacketConn: Send {
    /// Relay opt-in: retain a bounded write batch until poll_flush. Standalone callers
    /// keep scalar send semantics unless they explicitly enable batching.
    fn enable_batching(&mut self) {}
    /// The next packet and, on the inbound side, the address it was sent to; on the outbound
    /// side, the address it came from.
    fn poll_recv(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<(Buf, Destination)>>;

    fn poll_send_ready(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>>;

    /// Sends what a flow queued; the relay calls it once the other side has nothing more for
    /// now, so a flow can gather packets that arrive together into one write.
    fn poll_flush(&mut self, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    /// Sends a packet to `destination`, or on the inbound side back to the client as if it came
    /// from `destination`.
    fn send(&mut self, packet: Buf, destination: &Destination) -> io::Result<()>;
}

/// A stream that first gives back data already read from it: what sniffing read, the rest of a
/// `CONNECT` head. Once the data is out, the relay splices the stream under it or opens and seals
/// its TLS records in place.
pub struct Prefixed {
    prefix: Vec<u8>,
    read: usize,
    inner: Stream,
}

impl Prefixed {
    pub fn new(prefix: Vec<u8>, inner: Stream) -> Prefixed {
        Prefixed {
            prefix,
            read: 0,
            inner,
        }
    }
}

impl AsyncRead for Prefixed {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if self.read < self.prefix.len() {
            let n = buf.remaining().min(self.prefix.len() - self.read);
            let (start, end) = (self.read, self.read + n);
            buf.put_slice(&self.prefix[start..end]);
            self.read = end;
            if self.read == self.prefix.len() {
                self.prefix = Vec::new();
                self.read = 0;
            }
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl AsyncWrite for Prefixed {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write_vectored(cx, bufs)
    }

    fn is_write_vectored(&self) -> bool {
        self.inner.is_write_vectored()
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

impl Splice for Prefixed {
    fn copy_buffer_size(&self) -> Option<usize> {
        self.inner.copy_buffer_size()
    }

    fn read_form(&mut self) -> ReadForm<'_> {
        if self.read < self.prefix.len() {
            return ReadForm::Copy;
        }
        self.inner.read_form()
    }

    fn take_read_pending(&mut self) -> Vec<u8> {
        let mut pending = self.prefix.split_off(self.read.min(self.prefix.len()));
        self.prefix = Vec::new();
        self.read = 0;
        // Bytes the TLS under the tunnel decrypted and did not hand over yet come after these.
        pending.extend(self.inner.take_read_pending());
        pending
    }

    fn write_form(&mut self) -> WriteForm<'_> {
        self.inner.write_form()
    }

    fn take_write_head(&mut self) -> Vec<u8> {
        self.inner.take_write_head()
    }

    fn put_back(&mut self, mut data: Vec<u8>) {
        // What sniffing read goes before what the head left; the socket never saw any of it.
        let rest = self.prefix.split_off(self.read.min(self.prefix.len()));
        data.extend_from_slice(&rest);
        self.prefix = data;
        self.read = 0;
    }
}

/// A packet flow that first gives back packets already received from it, for sniffing.
pub struct Queued {
    queued: std::collections::VecDeque<(Buf, Destination)>,
    inner: Box<dyn PacketConn>,
}

impl Queued {
    pub fn new(
        queued: std::collections::VecDeque<(Buf, Destination)>,
        inner: Box<dyn PacketConn>,
    ) -> Self {
        Queued { queued, inner }
    }
}

impl PacketConn for Queued {
    fn enable_batching(&mut self) {
        self.inner.enable_batching();
    }
    fn poll_recv(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<(Buf, Destination)>> {
        match self.queued.pop_front() {
            Some(packet) => Poll::Ready(Ok(packet)),
            None => self.inner.poll_recv(cx),
        }
    }

    fn poll_send_ready(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.inner.poll_send_ready(cx)
    }

    fn poll_flush(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.inner.poll_flush(cx)
    }

    fn send(&mut self, packet: Buf, destination: &Destination) -> io::Result<()> {
        self.inner.send(packet, destination)
    }
}

/// What was read off a stream of packets and not taken yet.
#[derive(Default)]
pub struct PacketInput {
    /// Unread is `buffer[start..end]`.
    buffer: Vec<u8>,
    start: usize,
    end: usize,
    closed: bool,
}

impl PacketInput {
    const READ_CHUNK: usize = 64 * 1024;

    /// `read` is what came on the stream already.
    pub fn new(read: Vec<u8>) -> Self {
        PacketInput {
            end: read.len(),
            buffer: read,
            start: 0,
            closed: false,
        }
    }

    pub fn unread(&self) -> &[u8] {
        &self.buffer[self.start..self.end]
    }

    /// Takes the first `count` bytes of what is unread.
    pub fn consume(&mut self, count: usize) {
        self.start += count;
        debug_assert!(self.start <= self.end);
    }

    /// Reads more after what is unread, which moves to the front first; an error at the end of
    /// the stream.
    pub fn poll_fill<R: AsyncRead + Unpin>(
        &mut self,
        stream: &mut R,
        cx: &mut Context<'_>,
    ) -> Poll<io::Result<()>> {
        if self.closed {
            return Poll::Ready(Err(io::ErrorKind::UnexpectedEof.into()));
        }
        if self.start > 0 {
            self.buffer.copy_within(self.start..self.end, 0);
            self.end -= self.start;
            self.start = 0;
        }
        if self.buffer.capacity() == 0 {
            self.buffer = ours_bufpool::take_initialized(Self::READ_CHUNK);
        }
        if self.buffer.len() - self.end < Self::READ_CHUNK {
            self.buffer.resize(self.end + Self::READ_CHUNK, 0);
        }
        let mut read = ReadBuf::new(&mut self.buffer[self.end..]);
        let polled = Pin::new(stream).poll_read(cx, &mut read);
        let n = read.filled().len();
        if polled.is_pending() && self.end == 0 {
            // An idle flow holds no buffer.
            let _ = ours_bufpool::recycle_vec(std::mem::take(&mut self.buffer));
        }
        ready!(polled)?;
        if n == 0 {
            self.closed = true;
            return Poll::Ready(Err(io::ErrorKind::UnexpectedEof.into()));
        }
        self.end += n;
        Poll::Ready(Ok(()))
    }
}

/// How a protocol lays one packet into a stream.
pub trait PacketCodec: Send {
    /// The next whole packet at the front of `input`: its payload's range, its address and how
    /// much of `input` it takes; `None` while some of it is still to come.
    fn parse(&self, input: &[u8]) -> io::Result<Option<(Range<usize>, Destination, usize)>>;

    /// Appends `packet` for `to` to `out`.
    fn encode(&mut self, packet: &[u8], to: &Destination, out: &mut Vec<u8>) -> io::Result<()>;
}

/// Packets over a byte stream, laid out by `C`. Packets taken while the stream cannot write are
/// queued and go out together, so a burst fills TLS records rather than taking one each.
pub struct Framed<S, C> {
    stream: S,
    codec: C,
    out: Vec<u8>,
    out_at: usize,
    input: PacketInput,
}

impl<S: AsyncRead + AsyncWrite + Unpin, C: PacketCodec> Framed<S, C> {
    /// Queued up to this, packets wait for a flush to go out together.
    const BATCH: usize = 64 * 1024;
    /// Held beyond this, sending waits; a packet that does not fit even so is dropped.
    const QUEUE_SOFT: usize = 256 * 1024;
    const QUEUE_HARD: usize = 1024 * 1024;

    /// `read` is what came on the stream already, ahead of the packets.
    pub fn new(stream: S, codec: C, read: Vec<u8>) -> Self {
        Framed {
            stream,
            codec,
            out: Vec::new(),
            out_at: 0,
            input: PacketInput::new(read),
        }
    }

    pub fn codec(&self) -> &C {
        &self.codec
    }

    /// The destination of the first packet, which stays queued: what a flow whose packets carry
    /// their addresses is routed by.
    pub async fn first_destination(&mut self) -> io::Result<Destination> {
        std::future::poll_fn(|cx| {
            loop {
                if let Some((_, destination, _)) = self.parse()? {
                    return Poll::Ready(Ok(destination));
                }
                ready!(self.input.poll_fill(&mut self.stream, cx))?;
            }
        })
        .await
    }

    fn parse(&self) -> io::Result<Option<(Range<usize>, Destination, usize)>> {
        self.codec.parse(self.input.unread())
    }

    fn poll_send(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        ready!(poll_drain_queue(
            &mut self.stream,
            cx,
            &mut self.out,
            &mut self.out_at
        ))?;
        Pin::new(&mut self.stream).poll_flush(cx)
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin + Send, C: PacketCodec> PacketConn for Framed<S, C> {
    fn poll_recv(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<(Buf, Destination)>> {
        // The relay polls receiving whenever it wakes: queued packets go out from here too.
        if let Poll::Ready(Err(error)) = self.poll_send(cx) {
            return Poll::Ready(Err(error));
        }
        loop {
            if let Some((payload, destination, used)) = self.parse()? {
                let payload = &self.input.unread()[payload];
                let mut packet = packet_buf(payload.len());
                packet
                    .extend_from_slice(payload)
                    .expect("a packet buffer holds its size class");
                self.input.consume(used);
                return Poll::Ready(Ok((packet, destination)));
            }
            ready!(self.input.poll_fill(&mut self.stream, cx))?;
        }
    }

    fn poll_send_ready(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let queued = self.out.len() - self.out_at;
        if queued >= Self::BATCH
            && let Poll::Ready(Err(error)) = self.poll_send(cx)
        {
            return Poll::Ready(Err(error));
        }
        if self.out.len() < Self::QUEUE_SOFT {
            Poll::Ready(Ok(()))
        } else {
            Poll::Pending
        }
    }

    fn poll_flush(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.poll_send(cx)
    }

    fn send(&mut self, packet: Buf, destination: &Destination) -> io::Result<()> {
        if self.out.len() + packet.len() > Self::QUEUE_HARD {
            return Err(io::ErrorKind::WouldBlock.into());
        }
        self.codec.encode(&packet, destination, &mut self.out)
    }
}

tokio::task_local! {
    static DIALED_SOCKET: std::cell::RefCell<Option<std::os::fd::OwnedFd>>;
}

/// Runs `dial` and keeps a duplicate of the first TCP socket a dialer opens inside it: the socket
/// under whatever layers the dial puts on top, for settings that only the socket takes, such as
/// TCP Brutal on a multiplexed session.
pub async fn capture_socket<F: std::future::Future>(
    dial: F,
) -> (F::Output, Option<std::os::fd::OwnedFd>) {
    DIALED_SOCKET
        .scope(std::cell::RefCell::new(None), async {
            let output = dial.await;
            (
                output,
                DIALED_SOCKET.with(|socket| socket.borrow_mut().take()),
            )
        })
        .await
}

/// What a dialer calls for each TCP connection it opens; outside [`capture_socket`] it does
/// nothing.
pub fn offer_socket(socket: &TcpStream) {
    let _ = DIALED_SOCKET.try_with(|slot| {
        let mut slot = slot.borrow_mut();
        if slot.is_none() {
            *slot = std::os::fd::AsFd::as_fd(socket).try_clone_to_owned().ok();
        }
    });
}

/// A failure the proxy server reported in its transport, such as a gRPC status or an HTTP status
/// other than success, as opposed to a connection that broke. It is carried inside an
/// [`io::Error`] so that whoever ends the connection can tell the server's answer apart.
#[derive(Debug)]
pub struct ServerStatus(pub String);

impl ServerStatus {
    pub fn error(kind: io::ErrorKind, message: String) -> io::Error {
        io::Error::new(kind, ServerStatus(message))
    }

    /// Whether `error`, or an error it wraps, is a [`ServerStatus`].
    pub fn is_in(error: &io::Error) -> bool {
        let mut cause: Option<&(dyn std::error::Error + 'static)> =
            error.get_ref().map(|inner| inner as _);
        while let Some(error) = cause {
            if error.is::<ServerStatus>() {
                return true;
            }
            // An io::Error gives as its source the source of what it wraps, skipping that.
            cause = match error.downcast_ref::<io::Error>() {
                Some(io) => io.get_ref().map(|inner| inner as _),
                None => error.source(),
            };
        }
        false
    }
}

impl std::fmt::Display for ServerStatus {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for ServerStatus {}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[tokio::test]
    async fn the_prefix_comes_first() {
        let inner = Stream::Boxed(Box::new(tokio::io::duplex(64).0));
        let mut prefixed = Prefixed::new(b"\x16\x03\x01".to_vec(), inner);
        let mut data = [0u8; 3];
        prefixed.read_exact(&mut data).await.unwrap();
        assert_eq!(&data, b"\x16\x03\x01");
        // The prefix is dropped once given back.
        assert!(prefixed.prefix.is_empty());
    }

    /// Reads each packet after a byte of its length, writes them as they are.
    struct Lengths;

    impl PacketCodec for Lengths {
        fn parse(&self, input: &[u8]) -> io::Result<Option<(Range<usize>, Destination, usize)>> {
            let whole = input
                .first()
                .map(|&length| 1..1 + usize::from(length))
                .filter(|payload| payload.end <= input.len());
            Ok(whole.map(|payload| {
                let to = Destination::Domain("example.com".into(), 53);
                (payload.clone(), to, payload.end)
            }))
        }

        fn encode(&mut self, data: &[u8], _: &Destination, out: &mut Vec<u8>) -> io::Result<()> {
            out.extend_from_slice(data);
            Ok(())
        }
    }

    #[tokio::test]
    async fn a_packet_flow_gives_back_what_a_burst_took() {
        let (near, mut far) = tokio::io::duplex(1024 * 1024);
        let mut flow = Framed::new(near, Lengths, Vec::new());
        let to = Destination::Domain("example.com".into(), 53);
        for _ in 0..1000 {
            let mut packet = packet_buf(1024);
            packet.extend_from_slice(&[7; 1024]).unwrap();
            flow.send(packet, &to).unwrap();
        }
        std::future::poll_fn(|cx| flow.poll_flush(cx))
            .await
            .unwrap();
        let held = flow.out.capacity();
        assert!(held <= QUEUE_KEPT, "{held} bytes held by an idle flow");
        let mut wire = vec![0; 1000 * 1024];
        far.read_exact(&mut wire).await.unwrap();
        assert!(wire.iter().all(|byte| *byte == 7));
    }

    #[tokio::test]
    async fn a_saturated_packet_flow_lets_go_of_what_it_sent() {
        let (near, mut far) = tokio::io::duplex(8 * 1024);
        let mut flow = Framed::new(near, Lengths, Vec::new());
        let to = Destination::Domain("example.com".into(), 53);
        let mut cx = Context::from_waker(std::task::Waker::noop());
        let mut wire = [0; 8 * 1024];
        let (mut sent, mut received) = (0u32, 0u32);
        while received < 8 * 1024 * 1024 {
            while flow.poll_send_ready(&mut cx).is_ready() {
                let mut packet = packet_buf(1024);
                for _ in 0..256 {
                    packet.extend_from_slice(&sent.to_be_bytes()).unwrap();
                    sent += 4;
                }
                flow.send(packet, &to).unwrap();
            }
            let held = flow.out.capacity();
            assert!(held <= 1024 * 1024, "{held} bytes held after {received}");
            far.read_exact(&mut wire).await.unwrap();
            for word in wire.as_chunks().0 {
                assert_eq!(u32::from_be_bytes(*word), received);
                received += 4;
            }
            // Each round has the task's whole budget, or the pipe stops taking the packets.
            tokio::task::yield_now().await;
        }
    }

    #[tokio::test]
    async fn an_idle_packet_flow_holds_no_read_buffer() {
        let (near, mut far) = tokio::io::duplex(64);
        let mut flow = Framed::new(near, Lengths, Vec::new());
        let mut cx = Context::from_waker(std::task::Waker::noop());
        for (wire, packet) in [(&b"\x02hi"[..], &b"hi"[..]), (b"\x01!\x03a", b"!")] {
            far.write_all(wire).await.unwrap();
            let Poll::Ready(Ok((got, _))) = flow.poll_recv(&mut cx) else {
                panic!("no packet of {wire:?}")
            };
            assert_eq!(&got[..], packet);
            assert!(flow.poll_recv(&mut cx).is_pending());
            assert_eq!(
                flow.input.buffer.capacity() == 0,
                flow.input.end == 0,
                "{wire:?}"
            );
        }
        // The packet cut off by the last read is kept while the rest is waited for.
        far.write_all(b"bc").await.unwrap();
        let (got, _) = std::future::poll_fn(|cx| flow.poll_recv(cx)).await.unwrap();
        assert_eq!(&got[..], b"abc");
    }

    #[tokio::test]
    async fn a_drained_prefix_lets_the_tunnel_splice() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let (client, accepted) =
            tokio::join!(tokio::net::TcpStream::connect(address), listener.accept());
        let accepted = accepted.unwrap().0;
        let mut tunnel = Stream::Spliced(Box::new(Prefixed::new(
            b"\x16\x03\x01\x02".to_vec(),
            Stream::Tcp(accepted),
        )));
        assert!(
            tunnel.read_form().side().is_none(),
            "the socket is not the tunnel's until the prefix is out"
        );
        assert!(
            tunnel.write_form().side().is_some(),
            "nothing is written before the tunnel"
        );
        assert_eq!(tunnel.take_read_pending(), b"\x16\x03\x01\x02");
        assert!(
            tunnel.read_form().side().is_some(),
            "with the prefix drained the bytes come from the socket"
        );
        assert!(tunnel.write_form().side().is_some());
        drop(client);
    }

    #[tokio::test]
    async fn what_was_read_in_the_process_goes_first() {
        let (near, mut far) = tokio::io::duplex(64);
        let mut tunnel = Prefixed::new(b"\x16\x03\x01\x02".to_vec(), Stream::Boxed(Box::new(near)));
        let mut first = [0u8; 2];
        tunnel.read_exact(&mut first).await.unwrap();
        assert_eq!(&first, b"\x16\x03");
        far.write_all(b"body").await.unwrap();
        // The rest of the prefix, then the connection.
        tunnel.put_back(b"sniffed".to_vec());
        assert_eq!(tunnel.take_read_pending(), b"sniffed\x01\x02");
        let mut rest = [0u8; 4];
        tunnel.read_exact(&mut rest).await.unwrap();
        assert_eq!(&rest, b"body");
    }
}
