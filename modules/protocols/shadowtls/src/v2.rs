//! Version 2 (`v2_hash.go`, `v2_conn.go`, `v2_client.go`): the client proves itself with a hash
//! of what the server sent during the handshake, and data travels as application data records.

use std::io;
use std::pin::Pin;
use std::task::{Context, Poll, ready};
use subtle::ConstantTimeEq;

use hmac::Mac;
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
    out: Vec<u8>,
    out_at: usize,
}

impl<S> ShadowStream<S> {
    pub(crate) fn new(io: S, rest: Vec<u8>, first: Vec<u8>, prefix: Option<[u8; 8]>) -> Self {
        ShadowStream {
            io,
            rest,
            rest_at: 0,
            first,
            first_at: 0,
            header: [0; HEADER],
            header_have: 0,
            remaining: 0,
            prefix,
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

impl<S: AsyncRead + Unpin> AsyncRead for ShadowStream<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = &mut *self;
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
        while self.out_at < self.out.len() {
            let written = ready!(Pin::new(&mut self.io).poll_write(cx, &self.out[self.out_at..]))?;
            if written == 0 {
                return Poll::Ready(Err(io::ErrorKind::WriteZero.into()));
            }
            self.out_at += written;
        }
        self.out.clear();
        self.out_at = 0;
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
