//! Version 3 (`v3_client.go`, `v3_conn.go`): during the handshake the server signs and masks
//! the real server's application data records; after it, both sides send records each signed
//! with an HMAC that runs over everything sent before.

use std::io::{self, IoSlice};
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
            let Some(frame) = ready!(this.frames.poll_next(&mut this.io, cx))? else {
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

/// What one read of the socket has room for at least: a few records, not one.
const READ: usize = 64 * 1024;
/// The most records one write signs and hands the socket at once.
const RECORDS_PER_WRITE: usize = 16;

/// The connection after the handshake.
pub struct VerifiedStream<S> {
    io: S,
    /// Read from `io` up to `end`. The plaintext being handed out is `at..plain_end`, and the
    /// next record starts at `plain_end`.
    input: Vec<u8>,
    at: usize,
    plain_end: usize,
    end: usize,
    hmac_add: HmacSha1,
    hmac_verify: HmacSha1,
    /// The chain of the real server's records: one that still arrives is dropped.
    hmac_ignore: Option<HmacSha1>,
    out: Vec<u8>,
    out_at: usize,
    /// Why the stream failed; reads end with it once the records verified before are handed out.
    failed: Option<String>,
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
        let mut input = first;
        let plain_end = input.len();
        input.extend_from_slice(&rest);
        VerifiedStream {
            io,
            end: input.len(),
            input,
            at: 0,
            plain_end,
            hmac_add,
            hmac_verify,
            hmac_ignore,
            out: Vec::new(),
            out_at: 0,
            failed: None,
        }
    }

    /// The length of the record at `plain_end`, header included, once it is read whole.
    fn record(&self) -> Option<usize> {
        let header = self.input.get(self.plain_end..self.end)?.get(..HEADER)?;
        let length = HEADER + usize::from(u16::from_be_bytes([header[3], header[4]]));
        (self.end - self.plain_end >= length).then_some(length)
    }

    /// Moves what is unread to the front and makes room after it for the record begun and more.
    fn make_room(&mut self) {
        if self.at > 0 {
            self.input.copy_within(self.at..self.end, 0);
            self.end -= self.at;
            self.at = 0;
        }
        self.plain_end = 0;
        let needed = match self.input.get(..HEADER).filter(|_| self.end >= HEADER) {
            Some(header) => HEADER + usize::from(u16::from_be_bytes([header[3], header[4]])),
            None => HEADER,
        };
        let wanted = needed.max(READ);
        if self.input.is_empty() {
            self.input = ours_bufpool::take_initialized(wanted);
        }
        if self.input.len() < wanted {
            self.input.resize(wanted, 0);
        }
    }

    /// Gives the read buffer back while nothing in it is unread, so an idle connection holds
    /// none.
    fn release_if_empty(&mut self) {
        if self.at == self.end && !self.input.is_empty() {
            let _ = ours_bufpool::recycle_vec(std::mem::take(&mut self.input));
            (self.at, self.plain_end, self.end) = (0, 0, 0);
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

/// Signs `data` as the next record of `hmac`'s chain: its header and signature.
fn sign(data: &[u8], hmac: &mut HmacSha1) -> [u8; SIGNED_HEADER] {
    hmac.update(data);
    let signature = sum::<HMAC>(hmac);
    hmac.update(&signature);
    let mut head = [APPLICATION_DATA, 3, 3, 0, 0, 0, 0, 0, 0];
    head[3..HEADER].copy_from_slice(&((HMAC + data.len()) as u16).to_be_bytes());
    head[HEADER..].copy_from_slice(&signature);
    head
}

impl<S: AsyncRead + AsyncWrite + Unpin> VerifiedStream<S> {
    fn poll_drain(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        ready!(ours_api::stream::poll_drain(
            &mut self.io,
            cx,
            &mut self.out,
            &mut self.out_at
        ))?;
        Poll::Ready(Ok(()))
    }

    /// Fails the connection as the reference does: with an alert of random bytes, so the
    /// stream still looks like TLS to whoever watches it end.
    fn fail(&mut self, cx: &mut Context<'_>, message: String) {
        if self.failed.is_none() {
            self.failed = Some(message);
            let mut alert = [0u8; 31];
            alert[..HEADER].copy_from_slice(&[ALERT, 3, 3, 0, 26]);
            rand_core::Rng::fill_bytes(
                &mut rand_core::UnwrapErr(getrandom::SysRng),
                &mut alert[HEADER..],
            );
            self.out.extend_from_slice(&alert);
            let _ = self.poll_drain(cx);
        }
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncRead for VerifiedStream<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = &mut *self;
        let start = buf.filled().len();
        loop {
            if this.at < this.plain_end {
                let n = buf.remaining().min(this.plain_end - this.at);
                buf.put_slice(&this.input[this.at..this.at + n]);
                this.at += n;
                if buf.remaining() == 0 {
                    return Poll::Ready(Ok(()));
                }
                continue;
            }
            if let Some(message) = &this.failed {
                return Poll::Ready(if buf.filled().len() > start {
                    Ok(())
                } else {
                    Err(invalid(message.clone()))
                });
            }
            if let Some(length) = this.record() {
                let record = this.plain_end;
                let frame = &this.input[record..record + length];
                match frame[0] {
                    // The peer's way of closing; it stays to end every read after this one.
                    ALERT => return Poll::Ready(Ok(())),
                    APPLICATION_DATA => {
                        if let Some(ignore) = &mut this.hmac_ignore {
                            if verify(frame, ignore, false) {
                                (this.at, this.plain_end) = (record + length, record + length);
                                continue;
                            }
                            this.hmac_ignore = None;
                        }
                        if !verify(frame, &mut this.hmac_verify, true) {
                            this.fail(cx, "application data verification failed".into());
                            continue;
                        }
                        (this.at, this.plain_end) = (record + SIGNED_HEADER, record + length);
                    }
                    kind => {
                        this.fail(cx, format!("unexpected TLS record type: {kind}"));
                        continue;
                    }
                }
                continue;
            }
            if buf.filled().len() > start {
                return Poll::Ready(Ok(()));
            }
            this.make_room();
            let mut read = ReadBuf::new(&mut this.input[this.end..]);
            match Pin::new(&mut this.io).poll_read(cx, &mut read) {
                Poll::Ready(result) => result?,
                Poll::Pending => {
                    this.release_if_empty();
                    return Poll::Pending;
                }
            }
            if read.filled().is_empty() {
                return Poll::Ready(Ok(()));
            }
            this.end += read.filled().len();
        }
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
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        if !this.io.is_write_vectored() {
            let data = &buf[..buf.len().min(RECORD)];
            this.out.extend_from_slice(&sign(data, &mut this.hmac_add));
            this.out.extend_from_slice(data);
            // The record is taken; what the socket does not take now goes with the next call.
            if let Poll::Ready(Err(error)) = this.poll_drain(cx) {
                return Poll::Ready(Err(error));
            }
            return Poll::Ready(Ok(data.len()));
        }
        // Each record's chain before it: one the socket takes none of is taken back unsent.
        let mut chains: [Option<HmacSha1>; RECORDS_PER_WRITE] = Default::default();
        let mut heads = [[0u8; SIGNED_HEADER]; RECORDS_PER_WRITE];
        let records: Vec<&[u8]> = buf.chunks(RECORD).take(RECORDS_PER_WRITE).collect();
        for (index, data) in records.iter().enumerate() {
            chains[index] = Some(this.hmac_add.clone());
            heads[index] = sign(data, &mut this.hmac_add);
        }
        let mut slices = [IoSlice::new(&[]); 2 * RECORDS_PER_WRITE];
        for (index, data) in records.iter().enumerate() {
            slices[2 * index] = IoSlice::new(&heads[index]);
            slices[2 * index + 1] = IoSlice::new(data);
        }
        let written =
            match Pin::new(&mut this.io).poll_write_vectored(cx, &slices[..2 * records.len()]) {
                Poll::Ready(Ok(0)) => return Poll::Ready(Err(io::ErrorKind::WriteZero.into())),
                Poll::Ready(Ok(written)) => written,
                Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                Poll::Pending => {
                    this.hmac_add = chains[0].take().expect("a record was signed");
                    return Poll::Pending;
                }
            };
        let (mut sent, mut taken) = (0, 0);
        for (index, data) in records.iter().enumerate() {
            let length = SIGNED_HEADER + data.len();
            taken += data.len();
            if written < sent + length {
                let from = written - sent;
                if from == 0 {
                    taken -= data.len();
                    this.hmac_add = chains[index].take().expect("the record was signed");
                    break;
                }
                // The record is taken; its rest goes before anything else.
                this.out
                    .extend_from_slice(&heads[index][from.min(SIGNED_HEADER)..]);
                this.out
                    .extend_from_slice(&data[from.saturating_sub(SIGNED_HEADER)..]);
                if let Some(chain) = chains.get_mut(index + 1).and_then(Option::take) {
                    this.hmac_add = chain;
                }
                break;
            }
            sent += length;
        }
        Poll::Ready(Ok(taken))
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

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    /// Takes at most `limit` bytes a write and is not ready every third time; reads `input` in
    /// pieces of `chunk` bytes.
    struct Pipe {
        written: Vec<u8>,
        limit: usize,
        vectored: bool,
        turn: usize,
        input: Vec<u8>,
        at: usize,
        chunk: usize,
    }

    impl Pipe {
        fn new(limit: usize, vectored: bool, input: Vec<u8>, chunk: usize) -> Pipe {
            Pipe {
                written: Vec::new(),
                limit,
                vectored,
                turn: 0,
                input,
                at: 0,
                chunk,
            }
        }

        fn stalls(&mut self, cx: &mut Context<'_>) -> bool {
            self.turn += 1;
            if self.turn.is_multiple_of(3) {
                cx.waker().wake_by_ref();
                return true;
            }
            false
        }
    }

    impl AsyncRead for Pipe {
        fn poll_read(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            if self.stalls(cx) {
                return Poll::Pending;
            }
            let n = buf
                .remaining()
                .min(self.chunk)
                .min(self.input.len() - self.at);
            buf.put_slice(&self.input[self.at..self.at + n]);
            self.at += n;
            Poll::Ready(Ok(()))
        }
    }

    impl AsyncWrite for Pipe {
        fn poll_write(
            self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            self.poll_write_vectored(cx, &[IoSlice::new(buf)])
        }

        fn poll_write_vectored(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            bufs: &[IoSlice<'_>],
        ) -> Poll<io::Result<usize>> {
            if self.stalls(cx) {
                return Poll::Pending;
            }
            let mut left = self.limit;
            for buf in bufs {
                let n = left.min(buf.len());
                self.written.extend_from_slice(&buf[..n]);
                left -= n;
            }
            Poll::Ready(Ok(self.limit - left))
        }

        fn is_write_vectored(&self) -> bool {
            self.vectored
        }

        fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }

        fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    fn payload(length: usize) -> Vec<u8> {
        (0..length)
            .map(|index| (index * 7 + index / 251) as u8)
            .collect()
    }

    /// What one side writes, however the socket takes it, the other reads whole and in order,
    /// however it arrives: records the socket took none of are signed again, not skipped.
    #[tokio::test]
    async fn data_crosses_whatever_the_socket_takes() {
        let random = [5; RANDOM];
        let data = payload(5 * RECORDS_PER_WRITE * RECORD + 123);
        for (limit, vectored, chunk) in [
            (1, true, 1),
            (7, true, 9),
            (RECORD + 3, true, 4096),
            (3 * (RECORD + SIGNED_HEADER), true, 100_000),
            (usize::MAX, true, 65_536),
            (5000, false, 70_000),
        ] {
            let (add, verify) = chains("pw", &random, true);
            let mut client = VerifiedStream::new(
                Pipe::new(limit, vectored, Vec::new(), 0),
                Vec::new(),
                Vec::new(),
                add,
                verify,
                None,
            );
            let size = if limit == 1 { 4096 } else { data.len() };
            client.write_all(&data[..size]).await.unwrap();
            client.flush().await.unwrap();
            let wire = std::mem::take(&mut client.io.written);
            let (add, verify) = chains("pw", &random, false);
            let mut server = VerifiedStream::new(
                Pipe::new(0, true, wire, chunk),
                Vec::new(),
                Vec::new(),
                add,
                verify,
                None,
            );
            let mut read = Vec::new();
            server.read_to_end(&mut read).await.unwrap();
            assert!(
                read == data[..size],
                "limit {limit}, vectored {vectored}, chunk {chunk}: read {} of {size}",
                read.len()
            );
        }
    }

    /// Records longer than a TLS one, as sing-box's buffer writes sign them, are read; the
    /// handshake server's records before them are dropped, and data verified during the
    /// handshake comes first.
    #[tokio::test]
    async fn long_records_and_the_servers_own_are_read() {
        let random = [9; RANDOM];
        let (mut add, _) = chains("pw", &random, false);
        let mut ignore = hmac("pw");
        ignore.update(&random);
        let mut wire = Vec::new();
        let mut ignored = ignore.clone();
        for data in [
            &payload(100)[..],
            &payload(60_000)[..],
            &[][..],
            &payload(70)[..],
        ] {
            let chain = if wire.is_empty() {
                // The real server's record: signed with its chain, and not updated after.
                let mut chain = ignored.clone();
                chain.update(data);
                let head = sign(data, &mut ignored);
                wire.extend_from_slice(&head[..HEADER]);
                wire.extend_from_slice(&sum::<HMAC>(&chain));
                wire.extend_from_slice(data);
                continue;
            } else {
                &mut add
            };
            wire.extend_from_slice(&sign(data, chain));
            wire.extend_from_slice(data);
        }
        let (_, verify) = chains("pw", &random, true);
        let split = 7;
        let mut client = VerifiedStream::new(
            Pipe::new(0, true, wire[split..].to_vec(), 1000),
            wire[..split].to_vec(),
            b"first".to_vec(),
            hmac("unused"),
            verify,
            Some(ignore),
        );
        let mut read = Vec::new();
        client.read_to_end(&mut read).await.unwrap();
        let mut expected = b"first".to_vec();
        expected.extend_from_slice(&payload(60_000));
        expected.extend_from_slice(&payload(70));
        assert!(
            read == expected,
            "read {} of {}",
            read.len(),
            expected.len()
        );
    }

    /// A ServerHello, of TLS 1.3 or without the extension that says so.
    fn server_hello(random: &[u8; RANDOM], tls13: bool) -> Vec<u8> {
        let mut body = vec![2, 0, 0, 0, 3, 3];
        body.extend_from_slice(random);
        body.push(0);
        body.extend_from_slice(&[0x13, 0x01, 0]);
        if tls13 {
            body.extend_from_slice(&[0, 6, 0, 43, 0, 2, 3, 4]);
        }
        body[3] = body.len() as u8 - 4;
        [&[HANDSHAKE, 3, 3, 0, body.len() as u8][..], &body].concat()
    }

    /// The handshake proves the server knows the password: its records come to the TLS above as
    /// the real server sent them, a forged one ends the connection, and none at all, which is
    /// what a server that only relays gives, leaves a TLS 1.3 handshake unauthorized.
    #[tokio::test]
    async fn a_handshake_is_authorized_by_its_signed_records() {
        let random = [3; RANDOM];
        let hello = server_hello(&random, true);
        let sent = [payload(300), payload(40)];
        let (mut signed, mut plain) = (hello.clone(), hello.clone());
        let mut chain = hmac("pw");
        chain.update(&random);
        for data in &sent {
            let mut masked = data.clone();
            xor(&mut masked, &kdf("pw", &random));
            chain.update(&masked);
            let length = (HMAC + data.len()) as u16;
            signed.extend_from_slice(&[APPLICATION_DATA, 3, 3]);
            signed.extend_from_slice(&length.to_be_bytes());
            signed.extend_from_slice(&sum::<HMAC>(&chain));
            signed.extend_from_slice(&masked);
            plain.extend_from_slice(&[APPLICATION_DATA, 3, 3]);
            plain.extend_from_slice(&(data.len() as u16).to_be_bytes());
            plain.extend_from_slice(data);
        }
        let mut forged = signed.clone();
        *forged.last_mut().unwrap() ^= 1;
        let short = [APPLICATION_DATA, 3, 3, 0, 2, 1, 2];
        let relayed = [&hello[..], &short].concat();
        let (mixed, mixed_plain) = (
            [&signed[..], &short].concat(),
            [&plain[..], &short].concat(),
        );
        for (case, wire, password, expected) in [
            ("signed", &signed, "pw", Some((plain.clone(), true))),
            ("forged", &forged, "pw", None),
            ("another password", &signed, "guess", None),
            ("no records", &hello, "pw", Some((hello.clone(), false))),
            ("unsigned", &relayed, "pw", Some((relayed.clone(), false))),
            ("unsigned last", &mixed, "pw", Some((mixed_plain, false))),
            (
                "TLS 1.2",
                &server_hello(&random, false),
                "pw",
                Some((server_hello(&random, false), true)),
            ),
        ] {
            let mut stream = HandshakeStream::new(&wire[..], password);
            let mut read = Vec::new();
            let result = stream.read_to_end(&mut read).await;
            assert_eq!(result.is_ok(), expected.is_some(), "{case}: {result:?}");
            if let Some((expected, authorized)) = expected {
                assert!(
                    read == expected,
                    "{case}: the TLS above reads other records"
                );
                let done = stream.finish();
                assert_eq!(done.authorized, authorized, "{case}");
                assert_eq!(done.server_random, Some(random), "{case}");
            }
        }
    }

    /// A record changed, dropped or repeated on the way ends the stream after those before it,
    /// with an alert to the peer.
    #[tokio::test]
    async fn a_broken_chain_ends_the_stream() {
        let random = [5; RANDOM];
        let (mut add, _) = chains("pw", &random, true);
        let records: Vec<Vec<u8>> = [&b"one"[..], b"two", b"three"]
            .iter()
            .map(|data| [&sign(data, &mut add)[..], data].concat())
            .collect();
        let mut changed = records[1].clone();
        *changed.last_mut().unwrap() ^= 1;
        for (case, wire) in [
            ("changed", [&records[0][..], &changed, &records[2]].concat()),
            ("dropped", [&records[0][..], &records[2]].concat()),
            (
                "repeated",
                [&records[0][..], &records[0], &records[1]].concat(),
            ),
        ] {
            let (add, verify) = chains("pw", &random, false);
            let pipe = Pipe::new(usize::MAX, true, wire, usize::MAX);
            let mut stream = VerifiedStream::new(pipe, Vec::new(), Vec::new(), add, verify, None);
            let mut read = Vec::new();
            let error = stream.read_to_end(&mut read).await.unwrap_err();
            assert_eq!(error.kind(), io::ErrorKind::InvalidData, "{case}");
            assert_eq!(read, b"one", "{case}");
            let _ = stream.flush().await;
            let alert = &stream.io.written;
            assert_eq!((alert.len(), alert[0]), (31, ALERT), "{case}");
        }
    }
}
