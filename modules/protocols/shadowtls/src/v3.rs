//! Version 3 (`v3_client.go`, `v3_conn.go`): during the handshake the server signs and masks
//! the real server's application data records; after it, both sides send records each signed
//! with an HMAC that runs over everything sent before.

use std::io;
use std::pin::Pin;
use std::task::{Context, Poll, ready};
use subtle::ConstantTimeEq;

use hmac::Mac;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

use crate::frame::{
    ALERT, APPLICATION_DATA, Frames, HANDSHAKE, HEADER, HMAC, HmacSha1, RANDOM, hmac, invalid, kdf,
    selects_tls13, server_random, sum, xor,
};

const SIGNED_HEADER: usize = HEADER + HMAC;
/// The most payload one record carries.
const RECORD: usize = 16384;

/// Fills `frames` from `io` until it holds a record, which is returned.
fn poll_frame<S: AsyncRead + Unpin>(
    io: &mut S,
    frames: &mut Frames,
    cx: &mut Context<'_>,
) -> Poll<io::Result<Option<Vec<u8>>>> {
    loop {
        if let Some(frame) = frames.take() {
            return Poll::Ready(Ok(Some(frame)));
        }
        let mut chunk = [0u8; 16 * 1024];
        let mut read = ReadBuf::new(&mut chunk);
        ready!(Pin::new(&mut *io).poll_read(cx, &mut read))?;
        if read.filled().is_empty() {
            return Poll::Ready(Ok(None));
        }
        frames.extend(read.filled());
    }
}

/// What a client's TLS handshake runs over: the server's records with their signatures
/// checked and taken off, so the TLS above sees what the real server sent.
pub(crate) struct HandshakeStream<S> {
    io: S,
    password: String,
    frames: Frames,
    /// The record being handed to the TLS above.
    current: Vec<u8>,
    at: usize,
    server_random: Option<[u8; RANDOM]>,
    read_hmac: Option<HmacSha1>,
    read_key: Vec<u8>,
    tls13: bool,
    authorized: bool,
}

/// What the handshake left: the connection and what the data that follows is checked with.
pub(crate) struct Handshaken<S> {
    pub io: S,
    /// Read past the handshake already.
    pub rest: Vec<u8>,
    pub authorized: bool,
    pub server_random: Option<[u8; RANDOM]>,
    pub read_hmac: Option<HmacSha1>,
}

impl<S> HandshakeStream<S> {
    pub(crate) fn new(io: S, password: &str) -> Self {
        HandshakeStream {
            io,
            password: password.to_string(),
            frames: Frames::default(),
            current: Vec::new(),
            at: 0,
            server_random: None,
            read_hmac: None,
            read_key: Vec::new(),
            tls13: false,
            authorized: false,
        }
    }

    pub(crate) fn finish(self) -> Handshaken<S> {
        Handshaken {
            io: self.io,
            rest: self.frames.into_rest(),
            authorized: self.authorized,
            server_random: self.server_random,
            read_hmac: self.read_hmac,
        }
    }

    fn inspect(&mut self, mut frame: Vec<u8>) -> io::Result<Vec<u8>> {
        match frame[0] {
            // Only the first ServerHello seeds the chain, so a HelloRetryRequest leaves both
            // sides on the same one.
            HANDSHAKE if self.read_hmac.is_none() => {
                if let Some(random) =
                    server_random(&frame).filter(|_| frame.len() > HEADER + 1 + 3 + 2 + RANDOM)
                {
                    let mut read_hmac = hmac(&self.password);
                    read_hmac.update(&random);
                    self.read_hmac = Some(read_hmac);
                    self.read_key = kdf(&self.password, &random);
                    self.server_random = Some(random);
                    self.tls13 = selects_tls13(&frame);
                    self.authorized = !self.tls13;
                }
            }
            APPLICATION_DATA => {
                self.authorized = false;
                if let Some(read_hmac) = self
                    .read_hmac
                    .as_mut()
                    .filter(|_| frame.len() > SIGNED_HEADER)
                {
                    read_hmac.update(&frame[SIGNED_HEADER..]);
                    if !bool::from(sum::<HMAC>(read_hmac).ct_eq(&frame[HEADER..SIGNED_HEADER])) {
                        return Err(invalid(
                            "shadow-tls v3: hmac mismatch, possible data corruption",
                        ));
                    }
                    xor(&mut frame[SIGNED_HEADER..], &self.read_key);
                    frame.drain(HEADER..SIGNED_HEADER);
                    let length = (frame.len() - HEADER) as u16;
                    frame[3..HEADER].copy_from_slice(&length.to_be_bytes());
                    self.authorized = true;
                }
            }
            _ => {}
        }
        Ok(frame)
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for HandshakeStream<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = &mut *self;
        if this.at == this.current.len() {
            let Some(frame) = ready!(poll_frame(&mut this.io, &mut this.frames, cx))? else {
                return Poll::Ready(Ok(()));
            };
            this.current = this.inspect(frame)?;
            this.at = 0;
        }
        let n = buf.remaining().min(this.current.len() - this.at);
        buf.put_slice(&this.current[this.at..this.at + n]);
        this.at += n;
        Poll::Ready(Ok(()))
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for HandshakeStream<S> {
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

/// The connection after the handshake.
pub struct VerifiedStream<S> {
    io: S,
    frames: Frames,
    hmac_add: HmacSha1,
    hmac_verify: HmacSha1,
    /// The chain of the real server's records: one that still arrives is dropped.
    hmac_ignore: Option<HmacSha1>,
    plain: Vec<u8>,
    plain_at: usize,
    out: Vec<u8>,
    out_at: usize,
    failed: bool,
}

impl<S> VerifiedStream<S> {
    /// `rest` is what was read of the connection and not used; `first` is data already
    /// verified.
    pub fn new(
        io: S,
        rest: Vec<u8>,
        first: Vec<u8>,
        hmac_add: HmacSha1,
        hmac_verify: HmacSha1,
        hmac_ignore: Option<HmacSha1>,
    ) -> Self {
        VerifiedStream {
            io,
            frames: Frames::with(rest),
            hmac_add,
            hmac_verify,
            hmac_ignore,
            plain: first,
            plain_at: 0,
            out: Vec::new(),
            out_at: 0,
            failed: false,
        }
    }
}

/// Checks a record's signature against `hmac`, which takes the record in either way.
fn verify(frame: &[u8], hmac: &mut HmacSha1, update: bool) -> bool {
    if frame[1] != 3 || frame[2] != 3 || frame.len() < SIGNED_HEADER {
        return false;
    }
    hmac.update(&frame[SIGNED_HEADER..]);
    let signature = sum::<HMAC>(hmac);
    if update {
        hmac.update(&signature);
    }
    bool::from(signature.ct_eq(&frame[HEADER..SIGNED_HEADER]))
}

impl<S: AsyncRead + AsyncWrite + Unpin> VerifiedStream<S> {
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

    /// Fails the connection as the reference does: with an alert of random bytes, so the
    /// stream still looks like TLS to whoever watches it end.
    fn fail(&mut self, cx: &mut Context<'_>, message: &str) -> io::Error {
        if !self.failed {
            self.failed = true;
            let mut alert = [0u8; 31];
            alert[..HEADER].copy_from_slice(&[ALERT, 3, 3, 0, 26]);
            rand_core::Rng::fill_bytes(
                &mut rand_core::UnwrapErr(getrandom::SysRng),
                &mut alert[HEADER..],
            );
            self.out.extend_from_slice(&alert);
            let _ = self.poll_drain(cx);
        }
        invalid(message)
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncRead for VerifiedStream<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = &mut *self;
        while this.plain_at == this.plain.len() {
            let Some(mut frame) = ready!(poll_frame(&mut this.io, &mut this.frames, cx))? else {
                return Poll::Ready(Ok(()));
            };
            match frame[0] {
                // The peer's way of closing.
                ALERT => return Poll::Ready(Ok(())),
                APPLICATION_DATA => {
                    if let Some(ignore) = &mut this.hmac_ignore {
                        if verify(&frame, ignore, false) {
                            continue;
                        }
                        this.hmac_ignore = None;
                    }
                    if !verify(&frame, &mut this.hmac_verify, true) {
                        return Poll::Ready(Err(
                            this.fail(cx, "application data verification failed")
                        ));
                    }
                    frame.drain(..SIGNED_HEADER);
                    this.plain = frame;
                    this.plain_at = 0;
                }
                kind => {
                    return Poll::Ready(Err(
                        this.fail(cx, &format!("unexpected TLS record type: {kind}"))
                    ));
                }
            }
        }
        let n = buf.remaining().min(this.plain.len() - this.plain_at);
        buf.put_slice(&this.plain[this.plain_at..this.plain_at + n]);
        this.plain_at += n;
        Poll::Ready(Ok(()))
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncWrite for VerifiedStream<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = &mut *self;
        ready!(this.poll_drain(cx))?;
        let data = &buf[..buf.len().min(RECORD)];
        this.hmac_add.update(data);
        let signature = sum::<HMAC>(&this.hmac_add);
        this.hmac_add.update(&signature);
        this.out.extend_from_slice(&[APPLICATION_DATA, 3, 3]);
        this.out
            .extend_from_slice(&((HMAC + data.len()) as u16).to_be_bytes());
        this.out.extend_from_slice(&signature);
        this.out.extend_from_slice(data);
        // The record is taken; what the socket does not take now goes with the next call.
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

/// The two chains of the data phase: what this side signs with and what it checks with.
pub fn chains(password: &str, server_random: &[u8; RANDOM], client: bool) -> (HmacSha1, HmacSha1) {
    let chain = |side: &[u8]| {
        let mut chain = hmac(password);
        chain.update(server_random);
        chain.update(side);
        chain
    };
    if client {
        (chain(b"C"), chain(b"S"))
    } else {
        (chain(b"S"), chain(b"C"))
    }
}
