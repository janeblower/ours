//! Version 2 (`v2_hash.go`, `v2_conn.go`, `v2_client.go`): the client proves itself with a hash
//! of what the server sent during the handshake, and data travels as application data records.

use std::io;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, Waker, ready};
use subtle::ConstantTimeEq;

use hmac::Mac;
use ours_api::Stream;
use ours_api::shard::lock;
use ours_api::stream::AsyncStream;
use ours_api::tls::TlsClient;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

use crate::frame::{APPLICATION_DATA, HEADER, HmacSha1, hmac, invalid, sum};

const RECORD: usize = 16384;

/// What a client's TLS handshake runs over: everything read goes into the HMAC.
pub struct HashRead<S> {
    io: S,
    hmac: HmacSha1,
}

impl<S> HashRead<S> {
    pub fn new(io: S, password: &str) -> Self {
        HashRead {
            io,
            hmac: hmac(password),
        }
    }

    /// The connection and the hash of what the server sent.
    pub fn finish(self) -> (S, [u8; 8]) {
        let sum = sum::<8>(&self.hmac);
        (self.io, sum)
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for HashRead<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = &mut *self;
        let before = buf.filled().len();
        ready!(Pin::new(&mut this.io).poll_read(cx, buf))?;
        this.hmac.update(&buf.filled()[before..]);
        Poll::Ready(Ok(()))
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for HashRead<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.io).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.io).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.io).poll_shutdown(cx)
    }
}

/// Where in a record a connection has been read to.
#[derive(Clone, Copy, Default)]
struct Position {
    header: [u8; HEADER],
    have: usize,
    remaining: usize,
}

impl Position {
    fn between_records(&self) -> bool {
        self.have == 0 && self.remaining == 0
    }

    /// What is left of the header, or of the record after it.
    fn wanted(&self) -> usize {
        if self.remaining > 0 {
            self.remaining
        } else {
            HEADER - self.have
        }
    }

    fn advance(&mut self, mut data: &[u8]) {
        while !data.is_empty() {
            let (read, rest) = data.split_at(self.wanted().min(data.len()));
            data = rest;
            if self.remaining > 0 {
                self.remaining -= read.len();
                continue;
            }
            self.header[self.have..self.have + read.len()].copy_from_slice(read);
            self.have += read.len();
            if self.have == HEADER {
                self.have = 0;
                self.remaining = usize::from(u16::from_be_bytes([self.header[3], self.header[4]]));
            }
        }
    }
}

/// A connection lent to a TLS client for its handshake. Once it is taken back, the client reads
/// the records it is fed, and what it writes goes nowhere.
struct Lent<S> {
    io: Option<HashRead<S>>,
    read: Position,
    fed: Vec<u8>,
}

struct Handshake<S>(Arc<Mutex<Lent<S>>>);

impl<S: AsyncRead + Unpin> AsyncRead for Handshake<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let mut lent = lock(&self.0);
        let Lent { io, read, fed } = &mut *lent;
        if let Some(io) = io {
            let before = buf.filled().len();
            ready!(Pin::new(io).poll_read(cx, buf))?;
            read.advance(&buf.filled()[before..]);
            return Poll::Ready(Ok(()));
        }
        if fed.is_empty() {
            return Poll::Pending;
        }
        let n = fed.len().min(buf.remaining());
        buf.put_slice(&fed[..n]);
        fed.drain(..n);
        Poll::Ready(Ok(()))
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for Handshake<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        match &mut lock(&self.0).io {
            Some(io) => Pin::new(io).poll_write(cx, buf),
            None => Poll::Ready(Ok(buf.len())),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match &mut lock(&self.0).io {
            Some(io) => Pin::new(io).poll_flush(cx),
            None => Poll::Ready(Ok(())),
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match &mut lock(&self.0).io {
            Some(io) => Pin::new(io).poll_shutdown(cx),
            None => Poll::Ready(Ok(())),
        }
    }
}

/// The TLS a client shook hands with. The handshake server may still send of its own after that
/// (session tickets, an HTTP/2 server's settings), and the server relays it until the client has
/// proven itself. Those records look like data; that they open under the TLS keys tells them.
struct Leftover<S> {
    tls: Stream,
    lent: Arc<Mutex<Lent<S>>>,
    read: Position,
    /// TLS has the start of the record being read.
    cut: bool,
    record: Vec<u8>,
}

impl<S: AsyncRead + AsyncWrite + Unpin> Leftover<S> {
    /// Whether the record read is the handshake server's.
    fn opens(&mut self) -> bool {
        lock(&self.lent).fed = std::mem::take(&mut self.record);
        let mut cx = Context::from_waker(Waker::noop());
        let mut plain = [0u8; 4096];
        loop {
            let mut read = ReadBuf::new(&mut plain);
            match Pin::new(&mut self.tls).poll_read(&mut cx, &mut read) {
                Poll::Ready(Ok(())) if !read.filled().is_empty() => {}
                Poll::Ready(Err(_)) => return false,
                // A TLS that has ended reads no more records: this one is not its.
                Poll::Ready(Ok(())) | Poll::Pending => return lock(&self.lent).fed.is_empty(),
            }
        }
    }
}

/// Shakes hands with the server behind `io` and proves the client knows `password`.
pub(crate) async fn connect<S: AsyncStream + 'static>(
    client: &dyn TlsClient,
    io: S,
    password: &str,
) -> io::Result<ShadowStream<S>> {
    let lent = Arc::new(Mutex::new(Lent {
        io: Some(HashRead::new(io, password)),
        read: Position::default(),
        fed: Vec::new(),
    }));
    let handshake = Handshake(Arc::clone(&lent));
    let tls = client.connect(Stream::Boxed(Box::new(handshake))).await?;
    let (io, read) = {
        let mut lent = lock(&lent);
        (lent.io.take().expect("taken back once"), lent.read)
    };
    let (io, sum) = io.finish();
    let mut stream = ShadowStream::new(io, Vec::new(), Vec::new());
    stream.prefix = Some(sum);
    stream.leftover = Some(Leftover {
        tls,
        lent,
        read,
        cut: !read.between_records(),
        record: Vec::new(),
    });
    Ok(stream)
}

/// The connection after the handshake: each write a record, each read out of one.
pub(crate) struct ShadowStream<S> {
    io: S,
    /// Read of the connection before this stream had it.
    rest: Vec<u8>,
    rest_at: usize,
    /// Data already out of its record.
    first: Vec<u8>,
    first_at: usize,
    header: [u8; HEADER],
    header_have: usize,
    remaining: usize,
    /// What a client's first record starts with.
    prefix: Option<[u8; 8]>,
    /// Of a client, until the server's first data.
    leftover: Option<Leftover<S>>,
    out: Vec<u8>,
    out_at: usize,
}

impl<S> ShadowStream<S> {
    pub(crate) fn new(io: S, rest: Vec<u8>, first: Vec<u8>) -> Self {
        ShadowStream {
            io,
            rest,
            rest_at: 0,
            first,
            first_at: 0,
            header: [0; HEADER],
            header_have: 0,
            remaining: 0,
            prefix: None,
            leftover: None,
            out: Vec::new(),
            out_at: 0,
        }
    }
}

impl<S: AsyncRead + Unpin> ShadowStream<S> {
    /// Reads the connection, what was read before this stream first.
    fn poll_raw(&mut self, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        if self.rest_at < self.rest.len() {
            let n = buf.remaining().min(self.rest.len() - self.rest_at);
            buf.put_slice(&self.rest[self.rest_at..self.rest_at + n]);
            self.rest_at += n;
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut self.io).poll_read(cx, buf)
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> ShadowStream<S> {
    /// Passes over what the handshake server sent after the handshake, up to the first record of
    /// data, which goes to `first`, or the connection's end.
    fn poll_first(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        while let Some(mut leftover) = self.leftover.take() {
            let mut chunk = [0u8; 4096];
            let want = leftover.read.wanted().min(chunk.len());
            let mut read = ReadBuf::new(&mut chunk[..want]);
            let polled = self.poll_raw(cx, &mut read);
            let read = read.filled();
            if polled.is_pending() {
                self.leftover = Some(leftover);
                return Poll::Pending;
            }
            ready!(polled)?;
            if read.is_empty() {
                let between = leftover.read.between_records();
                self.leftover = Some(leftover);
                return Poll::Ready(if between {
                    Ok(())
                } else {
                    Err(io::ErrorKind::UnexpectedEof.into())
                });
            }
            leftover.read.advance(read);
            leftover.record.extend_from_slice(read);
            if leftover.read.between_records() {
                let record = leftover.record.clone();
                if !leftover.opens() {
                    if leftover.cut {
                        return Poll::Ready(Err(invalid("a broken TLS record")));
                    }
                    if record[0] != APPLICATION_DATA {
                        return Poll::Ready(Err(invalid(format!(
                            "unexpected TLS record type: {}",
                            record[0]
                        ))));
                    }
                    self.first = record;
                    self.first_at = HEADER;
                    return Poll::Ready(Ok(()));
                }
                leftover.cut = false;
            }
            self.leftover = Some(leftover);
        }
        Poll::Ready(Ok(()))
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncRead for ShadowStream<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = &mut *self;
        if this.leftover.is_some() {
            ready!(this.poll_first(cx))?;
            if this.leftover.is_some() {
                return Poll::Ready(Ok(()));
            }
        }
        if this.first_at < this.first.len() {
            let n = buf.remaining().min(this.first.len() - this.first_at);
            buf.put_slice(&this.first[this.first_at..this.first_at + n]);
            this.first_at += n;
            return Poll::Ready(Ok(()));
        }
        while this.remaining == 0 {
            let mut header = [0u8; HEADER];
            let mut read = ReadBuf::new(&mut header[..HEADER - this.header_have]);
            ready!(this.poll_raw(cx, &mut read))?;
            let got = read.filled().len();
            if got == 0 {
                return Poll::Ready(if this.header_have == 0 {
                    Ok(())
                } else {
                    Err(io::ErrorKind::UnexpectedEof.into())
                });
            }
            this.header[this.header_have..this.header_have + got].copy_from_slice(&header[..got]);
            this.header_have += got;
            if this.header_have == HEADER {
                this.header_have = 0;
                if this.header[0] != APPLICATION_DATA {
                    return Poll::Ready(Err(invalid(format!(
                        "unexpected TLS record type: {}",
                        this.header[0]
                    ))));
                }
                this.remaining = usize::from(u16::from_be_bytes([this.header[3], this.header[4]]));
            }
        }
        let mut chunk = [0u8; 16 * 1024];
        let want = buf.remaining().min(this.remaining).min(chunk.len());
        let mut read = ReadBuf::new(&mut chunk[..want]);
        ready!(this.poll_raw(cx, &mut read))?;
        if read.filled().is_empty() {
            return Poll::Ready(Err(io::ErrorKind::UnexpectedEof.into()));
        }
        this.remaining -= read.filled().len();
        buf.put_slice(read.filled());
        Poll::Ready(Ok(()))
    }
}

impl<S: AsyncWrite + Unpin> ShadowStream<S> {
    fn poll_drain(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        ready!(ours_api::stream::poll_drain(
            &mut self.io,
            cx,
            &mut self.out,
            &mut self.out_at
        ))?;
        Poll::Ready(Ok(()))
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for ShadowStream<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = &mut *self;
        ready!(this.poll_drain(cx))?;
        let prefix = this.prefix.take();
        let prefix = prefix.as_ref().map_or(&[][..], |prefix| &prefix[..]);
        let data = &buf[..buf.len().min(RECORD - prefix.len())];
        this.out.extend_from_slice(&[APPLICATION_DATA, 3, 3]);
        this.out
            .extend_from_slice(&((prefix.len() + data.len()) as u16).to_be_bytes());
        this.out.extend_from_slice(prefix);
        this.out.extend_from_slice(data);
        if let Poll::Ready(Err(error)) = this.poll_drain(cx) {
            return Poll::Ready(Err(error));
        }
        Poll::Ready(Ok(data.len()))
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        ready!(self.poll_drain(cx))?;
        Pin::new(&mut self.io).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        ready!(self.poll_drain(cx))?;
        Pin::new(&mut self.io).poll_shutdown(cx)
    }
}

/// A server's hash of what it relayed to the client: the sum now and the one before the last
/// write, either of which a client may have reached when it sent its first data.
pub struct Relayed {
    hmac: HmacSha1,
    last: Option<[u8; 8]>,
    any: bool,
}

impl Relayed {
    pub fn new(password: &str) -> Self {
        Relayed {
            hmac: hmac(password),
            last: None,
            any: false,
        }
    }

    pub fn write(&mut self, data: &[u8]) {
        if self.any {
            self.last = Some(sum::<8>(&self.hmac));
        }
        self.hmac.update(data);
        self.any = true;
    }

    pub fn matches(&self, prefix: &[u8]) -> bool {
        let now = sum::<8>(&self.hmac);
        let last = self.last.unwrap_or(now);
        // Both are compared whatever the first gives, so the time says nothing of either.
        self.any && bool::from(prefix.ct_eq(&now) | prefix.ct_eq(&last))
    }
}
