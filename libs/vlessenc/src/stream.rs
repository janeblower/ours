use crate::{
    Aead, Ctr, Io, Ticket, bad,
    crypto::{ctr, mask},
};

use ours_bufpool::{Buf, RecordRoom};
use ours_net_sys::ReadInto;
use ours_net_sys::stream::{WriteFrom, WriteRecords};
use std::{
    io,
    ops::Range,
    pin::Pin,
    sync::{Arc, Mutex},
    task::{Context, Poll, ready},
};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

/// The most plaintext a record carries as Xray writes them.
const RECORD: usize = 8192;
/// A sealed record as large as a peer may send: Xray reads up to 16640 bytes of body.
const MAX_SEALED: usize = 5 + 16640;
/// Records one write seals and sends together.
const RECORDS_PER_WRITE: usize = 8;
/// Plaintext one write takes, and what a relay should copy at a time.
pub const COPY_SIZE: usize = RECORD * RECORDS_PER_WRITE;
/// A record with room for its header and tag.
const SLOT: usize = 5 + RECORD + 16;
/// Ciphertext read from the socket at once.
const INPUT: usize = 64 * 1024;

pub struct Encrypted<S> {
    pub inner: S,
    united: Vec<u8>,
    tx: Aead,
    rx: Option<Aead>,
    tc: Option<Ctr>,
    rc: Option<Ctr>,
    lazy: Option<bool>,
    random: bool,
    resume: Option<Arc<Mutex<Option<Ticket>>>>,
    /// Bytes read from the socket; `start..end` not yet opened, `plain` opened and not yet
    /// returned.
    input: Vec<u8>,
    start: usize,
    end: usize,
    plain: Range<usize>,
    opened: Vec<Range<usize>>,
    /// Body length of the record whose header at `start` is already unmasked; 0 for none.
    need: usize,
    output: Vec<u8>,
    written: usize,
    /// Records sealed in a buffer of the pool, sent after `output`.
    lent: Option<Buf>,
    failed: bool,
    raw_tx: MaskState,
    raw_rx: MaskState,
}
impl<S: Io> Encrypted<S> {
    pub(crate) fn new(
        inner: S,
        united: Vec<u8>,
        tx: Aead,
        rx: Option<Aead>,
        tc: Option<Ctr>,
        rc: Option<Ctr>,
        lazy: Option<bool>,
    ) -> Self {
        Self {
            inner,
            united,
            tx,
            rx,
            tc,
            rc,
            lazy,
            random: false,
            resume: None,
            input: Vec::new(),
            start: 0,
            end: 0,
            plain: 0..0,
            opened: Vec::new(),
            need: 0,
            output: Vec::new(),
            written: 0,
            lent: None,
            failed: false,
            raw_tx: MaskState::default(),
            raw_rx: MaskState::default(),
        }
    }
    pub(crate) fn with_resume(mut self, t: Arc<Mutex<Option<Ticket>>>, random: bool) -> Self {
        self.resume = Some(t);
        self.random = random;
        self
    }
    /// What was read and not returned, once the peer stopped sending records (Vision): the
    /// rest of the last record, then the raw bytes read past it.
    pub fn take_pending(&mut self) -> Vec<u8> {
        let mut pending = self.input[self.plain.clone()].to_vec();
        let at = pending.len();
        pending.extend_from_slice(&self.input[self.start..self.end]);
        if let Err(e) = self.raw_rx.apply(&mut self.rc, &mut pending[at..], true) {
            debug_assert!(false, "{e}");
        }
        self.plain = 0..0;
        self.start = 0;
        self.end = 0;
        release(&mut self.input);
        pending
    }
    pub fn can_splice(&self) -> bool {
        self.tc.is_none()
            && self.rc.is_none()
            && self.output.is_empty()
            && self.lent.is_none()
            && self.plain.is_empty()
            && self.start == self.end
    }
    pub fn poll_raw_read(
        &mut self,
        cx: &mut Context<'_>,
        b: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let start = b.filled().len();
        ready!(Pin::new(&mut self.inner).poll_read(cx, b))?;
        self.raw_rx
            .apply(&mut self.rc, &mut b.filled_mut()[start..], true)?;
        Poll::Ready(Ok(()))
    }
    pub fn poll_raw_write(&mut self, cx: &mut Context<'_>, b: &[u8]) -> Poll<io::Result<usize>> {
        ready!(self.drain(cx))?;
        let n = b.len().min(65536);
        self.output.extend_from_slice(&b[..n]);
        self.raw_tx.apply(&mut self.tc, &mut self.output, false)?;
        if let Poll::Ready(Err(e)) = self.drain(cx) {
            return Poll::Ready(Err(e));
        }
        Poll::Ready(Ok(n))
    }
    pub fn poll_raw_shutdown(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        ready!(self.drain(cx))?;
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
    fn drain(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        while self.written < self.output.len() {
            let n = ready!(Pin::new(&mut self.inner).poll_write(cx, &self.output[self.written..]))?;
            if n == 0 {
                return Poll::Ready(Err(io::ErrorKind::WriteZero.into()));
            }
            self.written += n;
        }
        self.output.clear();
        self.written = 0;
        if let Some(lent) = &mut self.lent {
            while !lent.is_empty() {
                let n = ready!(Pin::new(&mut self.inner).poll_write(cx, lent))?;
                if n == 0 {
                    return Poll::Ready(Err(io::ErrorKind::WriteZero.into()));
                }
                lent.advance(n);
            }
            self.lent = None;
        }
        Poll::Ready(Ok(()))
    }
    /// Seals `data`, at most [`RECORD`] bytes, as the next record at the end of `output`.
    fn seal_record(&mut self, data: &[u8]) -> io::Result<()> {
        let at = self.output.len();
        self.output.extend([0; 5]);
        self.output.extend_from_slice(data);
        self.output.extend([0; 16]);
        let mut output = std::mem::take(&mut self.output);
        let sealed = self.seal_in_place(&mut output[at..]);
        self.output = output;
        sealed
    }
    /// Seals the plaintext of `record`, which lies between room for its header and its tag.
    fn seal_in_place(&mut self, record: &mut [u8]) -> io::Result<()> {
        let len = (record.len() - 5) as u16;
        let header = [23, 3, 3, (len >> 8) as u8, len as u8];
        let last = self.tx.last();
        record[..5].copy_from_slice(&header);
        let (body, tag) = record[5..].split_at_mut(len as usize - 16);
        tag.copy_from_slice(&self.tx.seal_slice(body, &header)?);
        if last {
            self.tx = Aead::new(record, &self.united, self.tx.aes);
        }
        mask(&mut self.tc, &mut record[..5]);
        Ok(())
    }
    /// A read failed: the stream is done, and a ticket it resumed is not offered again.
    fn fail(&mut self) {
        self.failed = true;
        if let Some(t) = self.resume.take() {
            let mut t = t.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
            if t.as_ref().is_some_and(|t| self.united.starts_with(&t.pfs)) {
                *t = None;
            }
        }
    }
    /// Opens the record at `buf[*at..filled]` in place, if it is all there.
    fn open_next(
        &mut self,
        buf: &mut [u8],
        at: &mut usize,
        filled: usize,
    ) -> io::Result<Option<Range<usize>>> {
        if self.need == 0 {
            if filled - *at < 5 {
                return Ok(None);
            }
            let header = &mut buf[*at..*at + 5];
            mask(&mut self.rc, header);
            let need = u16::from_be_bytes([header[3], header[4]]) as usize;
            if header[..3] != [23, 3, 3] || !(17..=MAX_SEALED - 5).contains(&need) {
                return Err(bad(
                    "invalid encrypted record header; new handshake required",
                ));
            }
            self.need = need;
        }
        let end = *at + 5 + self.need;
        if filled < end {
            return Ok(None);
        }
        let rx = self
            .rx
            .as_mut()
            .expect("the peer's key is known before its records");
        let next = rx
            .last()
            .then(|| Aead::new(&buf[*at..end], &self.united, rx.aes));
        let (header, body) = buf[*at..end].split_at_mut(5);
        let len = rx.open_slice(body, header)?;
        if let Some(next) = next {
            self.rx = Some(next);
        }
        self.resume = None;
        let plain = *at + 5..*at + 5 + len;
        *at = end;
        self.need = 0;
        Ok(Some(plain))
    }
    /// Opens the records in `buf[*at..*filled]`, reading more after them as `buf` has room,
    /// and pushes the ranges of their plaintext to `data`; `one` stops at the first. Ready
    /// without a record only at the end of the stream. `buf` must hold `MAX_SEALED + 16`.
    fn poll_open(
        &mut self,
        cx: &mut Context<'_>,
        buf: &mut [u8],
        at: &mut usize,
        filled: &mut usize,
        data: &mut Vec<Range<usize>>,
        one: bool,
    ) -> Poll<io::Result<()>> {
        let first = data.len();
        let mut end = None;
        loop {
            loop {
                if let Some(aes) = self.lazy {
                    if *filled - *at < 16 {
                        break;
                    }
                    let random = &buf[*at..*at + 16];
                    self.rx = Some(Aead::new(random, &self.united, aes));
                    if self.random {
                        self.rc = Some(ctr(&self.united, random));
                    }
                    self.lazy = None;
                    *at += 16;
                }
                match self.open_next(buf, at, *filled)? {
                    Some(plain) => data.push(plain),
                    None => break,
                }
                if one {
                    return Poll::Ready(Ok(()));
                }
            }
            if data.len() > first {
                if end.is_some() || buf.len() - *filled < MAX_SEALED {
                    return Poll::Ready(Ok(()));
                }
            } else if let Some(end) = end {
                return end;
            } else if buf.len() - *filled < MAX_SEALED {
                buf.copy_within(*at..*filled, 0);
                *filled -= *at;
                *at = 0;
            }
            let mut spare = ReadBuf::new(&mut buf[*filled..]);
            end = match Pin::new(&mut self.inner).poll_read(cx, &mut spare) {
                Poll::Ready(Ok(())) if spare.filled().is_empty() => {
                    if *at == *filled && self.need == 0 && self.lazy.is_none() {
                        Some(Poll::Ready(Ok(())))
                    } else {
                        Some(Poll::Ready(Err(io::ErrorKind::UnexpectedEof.into())))
                    }
                }
                Poll::Ready(Ok(())) => {
                    *filled += spare.filled().len();
                    None
                }
                Poll::Ready(Err(e)) => Some(Poll::Ready(Err(e))),
                Poll::Pending => Some(Poll::Pending),
            };
        }
    }
    fn poll_record(&mut self, cx: &mut Context<'_>, out: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        if out.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        if self.failed {
            return Poll::Ready(Err(bad("failed encrypted stream")));
        }
        if self.plain.is_empty() {
            if self.input.is_empty() {
                self.input = ours_bufpool::take_initialized(INPUT);
                self.input.resize(INPUT, 0);
            }
            let mut buf = std::mem::take(&mut self.input);
            let mut opened = std::mem::take(&mut self.opened);
            let (mut at, mut filled) = (self.start, self.end);
            let polled = self.poll_open(cx, &mut buf, &mut at, &mut filled, &mut opened, true);
            (self.start, self.end) = (at, filled);
            self.input = buf;
            let plain = opened.pop();
            self.opened = opened;
            ready!(polled)?;
            match plain {
                Some(plain) => self.plain = plain,
                None => return Poll::Ready(Ok(())),
            }
        }
        let n = out.remaining().min(self.plain.len());
        out.put_slice(&self.input[self.plain.start..self.plain.start + n]);
        self.plain.start += n;
        Poll::Ready(Ok(()))
    }

    /// Reads records into `buf` and opens them there, pushing the ranges of their plaintext to
    /// `data`; ready with how much of `buf` was used, 0 at the end. Only a record cut off by
    /// the end of `buf` is copied, to be finished at the front of the next one.
    pub fn poll_read_ranges(
        &mut self,
        cx: &mut Context<'_>,
        buf: &mut [u8],
        data: &mut Vec<Range<usize>>,
    ) -> Poll<io::Result<usize>> {
        // What `poll_read` left unopened has to fit in front of a whole record.
        if !self.plain.is_empty()
            || self.end - self.start + MAX_SEALED + 16 > buf.len()
            || self.failed
        {
            let mut read = ReadBuf::new(buf);
            ready!(Pin::new(&mut *self).poll_read(cx, &mut read))?;
            let n = read.filled().len();
            if n > 0 {
                data.push(0..n);
            }
            return Poll::Ready(Ok(n));
        }
        let mut filled = self.end - self.start;
        buf[..filled].copy_from_slice(&self.input[self.start..self.end]);
        let mut at = 0;
        let first = data.len();
        let polled = self.poll_open(cx, buf, &mut at, &mut filled, data, false);
        if let Poll::Ready(Err(e)) = polled {
            self.fail();
            return Poll::Ready(Err(e));
        }
        let rest = filled - at;
        (self.start, self.end) = (0, rest);
        if rest > 0 {
            if self.input.is_empty() {
                self.input = ours_bufpool::take_initialized(INPUT);
                self.input.resize(INPUT, 0);
            }
            self.input[..rest].copy_from_slice(&buf[at..filled]);
        }
        if polled.is_pending() {
            self.release_read();
            return Poll::Pending;
        }
        Poll::Ready(Ok(if data.len() > first { at } else { 0 }))
    }
}
impl<S: Io> WriteRecords for Encrypted<S> {
    fn record_room(&mut self) -> RecordRoom {
        RecordRoom {
            head: 5,
            max: RECORD,
            tail: 16,
            count: RECORDS_PER_WRITE,
        }
    }

    /// A layer over this stream that lays out records is sealed as a write is, by copy: the
    /// relay itself only fills them from a socket.
    fn poll_write_records(
        &mut self,
        cx: &mut Context<'_>,
        buf: &mut Option<Buf>,
        records: &[Range<usize>],
    ) -> Poll<io::Result<()>> {
        if self.failed {
            return Poll::Ready(Err(bad("failed encrypted stream")));
        }
        ready!(self.drain(cx))?;
        let lent = buf.take().expect("a buffer to write");
        for record in records {
            for data in lent[record.clone()].chunks(RECORD) {
                self.seal_record(data)?;
            }
        }
        if let Poll::Ready(Err(e)) = self.drain(cx) {
            return Poll::Ready(Err(e));
        }
        Poll::Ready(Ok(()))
    }

    fn write_from(&mut self) -> Option<&mut dyn WriteFrom> {
        Some(self)
    }
}

impl<S: Io> WriteFrom for Encrypted<S> {
    /// Reads a socket straight into records laid out in a buffer of the pool and seals them
    /// there, sparing the copy of the plaintext into `output`.
    fn poll_write_from(
        &mut self,
        cx: &mut Context<'_>,
        source: &mut dyn ReadInto,
    ) -> Poll<io::Result<Option<usize>>> {
        if self.failed {
            return Poll::Ready(Err(bad("failed encrypted stream")));
        }
        ready!(self.drain(cx))?;
        loop {
            match source.poll_read_ready(cx) {
                Poll::Ready(ready) => ready?,
                Poll::Pending => return Poll::Ready(Ok(None)),
            }
            let mut buf = ours_bufpool::huge_stream_pool().get();
            let read = {
                let mut slots = buf.spare_mut().as_chunks_mut::<SLOT>().0.iter_mut();
                let mut slices: [io::IoSliceMut<'_>; RECORDS_PER_WRITE] =
                    std::array::from_fn(|_| match slots.next() {
                        Some(slot) => io::IoSliceMut::new(&mut slot[5..5 + RECORD]),
                        None => io::IoSliceMut::new(&mut []),
                    });
                source.read_into(&mut slices)
            };
            let read = match read {
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => continue,
                read => read?,
            };
            if read == 0 {
                return Poll::Ready(Ok(Some(0)));
            }
            // Every slot but the last is full, so the records lie one after another.
            let spare = buf.spare_mut();
            let (mut at, mut left) = (0, read);
            while left > 0 {
                let len = left.min(RECORD);
                self.seal_in_place(&mut spare[at..at + 5 + len + 16])?;
                at += 5 + len + 16;
                left -= len;
            }
            buf.commit(at);
            self.lent = Some(buf);
            if let Poll::Ready(Err(e)) = self.drain(cx) {
                return Poll::Ready(Err(e));
            }
            return Poll::Ready(Ok(Some(read)));
        }
    }
}

impl<S: Io> AsyncRead for Encrypted<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let s = self.get_mut();
        let result = s.poll_record(cx, buf);
        if result.is_pending() {
            s.release_read();
        }
        if matches!(result, Poll::Ready(Err(_))) {
            s.fail();
        }
        result
    }
}
impl<S: Io> AsyncWrite for Encrypted<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let s = self.get_mut();
        if s.failed {
            return Poll::Ready(Err(bad("failed encrypted stream")));
        }
        ready!(s.drain(cx))?;
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let n = buf.len().min(COPY_SIZE);
        if s.output.capacity() == 0 {
            s.output = ours_bufpool::take_vec(RECORDS_PER_WRITE * (5 + RECORD + 16));
        }
        for record in buf[..n].chunks(RECORD) {
            s.seal_record(record)?;
        }
        if let Poll::Ready(Err(e)) = s.drain(cx) {
            return Poll::Ready(Err(e));
        }
        Poll::Ready(Ok(n))
    }
    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let s = self.get_mut();
        ready!(s.drain(cx))?;
        // A flush is where a relay goes idle; the record buffer is not kept across waits.
        release(&mut s.output);
        Pin::new(&mut s.inner).poll_flush(cx)
    }
    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let s = self.get_mut();
        ready!(s.drain(cx))?;
        Pin::new(&mut s.inner).poll_shutdown(cx)
    }
}

impl<S: Io> Encrypted<S> {
    /// Lets go of the record buffers while a read waits, so an idle connection holds none; a
    /// partly read record stays.
    fn release_read(&mut self) {
        if self.plain.is_empty() && self.start == self.end {
            release(&mut self.input);
            (self.start, self.end, self.plain) = (0, 0, 0..0);
        }
    }
}

/// Wipes a buffer that held plaintext, all of its capacity, and returns it to the worker's
/// cache, so no record outlives its connection there.
///
/// A cached buffer stays reachable, so a plain memset is not elided and runs vectorized, unlike
/// the byte-wise volatile writes of `zeroize`. Those are still used for a buffer the cache does
/// not keep, as `Drop` does, since a store right before a free can be elided.
fn release(buffer: &mut Vec<u8>) {
    if buffer.capacity() == 0 {
        return;
    }
    wipe(buffer);
    if let Some(mut freed) = ours_bufpool::recycle_vec(std::mem::take(buffer)) {
        use zeroize::Zeroize;
        freed.zeroize();
    }
}

/// Zeroes the whole capacity, leaving it all as the buffer's contents.
fn wipe(buffer: &mut Vec<u8>) {
    let capacity = buffer.capacity();
    buffer.clear();
    buffer.resize(capacity, 0);
}

#[derive(Default)]
struct MaskState {
    skip: usize,
    header: Vec<u8>,
}
impl MaskState {
    fn apply(&mut self, ctr: &mut Option<Ctr>, mut data: &mut [u8], read: bool) -> io::Result<()> {
        if ctr.is_none() {
            return Ok(());
        }
        while !data.is_empty() {
            let n = self.skip.min(data.len());
            self.skip -= n;
            data = &mut data[n..];
            if data.is_empty() {
                break;
            }
            let n = (5 - self.header.len()).min(data.len());
            let (h, rest) = data.split_at_mut(n);
            if read {
                mask(ctr, h);
                self.header.extend_from_slice(h);
            } else {
                self.header.extend_from_slice(h);
                mask(ctr, h);
            }
            if self.header.len() == 5 {
                self.skip = if self.header[..3] == [23, 3, 3] {
                    u16::from_be_bytes(self.header[3..5].try_into().unwrap()) as usize
                } else {
                    0
                };
                self.header.clear();
            }
            data = rest;
        }
        Ok(())
    }
}

impl<S> Drop for Encrypted<S> {
    fn drop(&mut self) {
        use zeroize::Zeroize;
        self.united.zeroize();
        self.input.zeroize();
        self.output.zeroize();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ours_net_sys::stream::WriteFrom;
    use std::time::Duration;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[tokio::test]
    async fn idle_streams_release_record_buffers() {
        let key = b"test secret";
        let (a, b) = tokio::io::duplex(1 << 20);
        let mut w = Encrypted::new(
            a,
            key.to_vec(),
            Aead::new(b"ctx", key, true),
            None,
            None,
            None,
            None,
        );
        let mut r = Encrypted::new(
            b,
            key.to_vec(),
            Aead::new(b"other", key, true),
            Some(Aead::new(b"ctx", key, true)),
            None,
            None,
            None,
        );
        for round in 0..2u8 {
            let data: Vec<u8> = (0..20_000u32).map(|i| (i as u8) ^ round).collect();
            w.write_all(&data).await.unwrap();
            w.flush().await.unwrap();
            assert_eq!(
                w.output.capacity(),
                0,
                "round {round}: a flushed writer keeps its record buffer"
            );
            let mut got = vec![0; data.len()];
            r.read_exact(&mut got).await.unwrap();
            assert!(got == data, "round {round}: payload differs");
            let mut more = [0u8; 1];
            let waited = tokio::time::timeout(Duration::from_millis(50), r.read(&mut more)).await;
            assert!(
                waited.is_err(),
                "round {round}: a read with nothing sent did not wait"
            );
            assert_eq!(
                r.input.capacity(),
                0,
                "round {round}: a waiting reader keeps its buffer"
            );
        }
    }

    fn pair<A: Io, B: Io>(a: A, b: B, masked: bool) -> (Encrypted<A>, Encrypted<B>) {
        let key = b"test secret";
        let iv = [9u8; 16];
        let w = Encrypted::new(
            a,
            key.to_vec(),
            Aead::new(b"ctx", key, true),
            None,
            masked.then(|| ctr(key, &iv)),
            None,
            None,
        );
        let r = Encrypted::new(
            b,
            key.to_vec(),
            Aead::new(b"other", key, true),
            Some(Aead::new(b"ctx", key, true)),
            None,
            masked.then(|| ctr(key, &iv)),
            None,
        );
        (w, r)
    }

    #[tokio::test]
    async fn records_cross_whatever_the_socket_gives() {
        let data: Vec<u8> = (0..150_000u32).map(|i| (i * 7 + i / 251) as u8).collect();
        for masked in [false, true] {
            for pipe in [1, 7, 16 * 1024 + 3, 1 << 20] {
                // 0: through `AsyncRead`; a buffer under a whole record also falls back to it.
                for size in [0, 1000, MAX_SEALED + 16, 20_000, 100_000] {
                    let case = format!("masked={masked} pipe={pipe} size={size}");
                    let (a, b) = tokio::io::duplex(pipe);
                    let (mut w, mut r) = pair(a, b, masked);
                    let sent = data.clone();
                    let writer = tokio::spawn(async move {
                        for piece in sent.chunks(70_001).flat_map(|c| c.chunks(8193)) {
                            w.write_all(piece).await.unwrap();
                            assert!(
                                w.output.capacity() <= RECORDS_PER_WRITE * (5 + RECORD + 16),
                                "a write held more than its batch of records"
                            );
                        }
                        w.write_all(&sent[..1]).await.unwrap();
                        w.shutdown().await.unwrap();
                    });
                    let mut got = Vec::new();
                    if size == 0 {
                        r.read_to_end(&mut got).await.unwrap();
                    } else {
                        // A first read, as of a request, may leave more unopened than `buf`
                        // holds.
                        let mut first = [0u8; 1];
                        r.read_exact(&mut first).await.unwrap();
                        got.push(first[0]);
                        let mut buf = vec![0u8; size];
                        let mut ranges = Vec::new();
                        loop {
                            ranges.clear();
                            let used = std::future::poll_fn(|cx| {
                                r.poll_read_ranges(cx, &mut buf, &mut ranges)
                            })
                            .await
                            .unwrap();
                            if used == 0 {
                                break;
                            }
                            for range in &ranges {
                                assert!(range.end <= used, "{case}: range past what was used");
                                got.extend_from_slice(&buf[range.clone()]);
                            }
                        }
                    }
                    writer.await.unwrap();
                    assert_eq!(got.len(), data.len() + 1, "{case}: length");
                    assert!(got[..data.len()] == data[..], "{case}: payload differs");
                    assert!(
                        r.input.capacity() <= 128 * 1024,
                        "{case}: read buffer of {}",
                        r.input.capacity()
                    );
                }
            }
        }
    }

    #[tokio::test]
    async fn records_filled_from_a_socket_read_back() {
        let data: Vec<u8> = (0..150_000u32).map(|i| (i * 13 + i / 97) as u8).collect();
        for masked in [false, true] {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let mut source_peer = tokio::net::TcpStream::connect(listener.local_addr().unwrap())
                .await
                .unwrap();
            let (mut source, _) = listener.accept().await.unwrap();
            let (a, b) = tokio::io::duplex(1 << 16);
            let (mut w, mut r) = pair(a, b, masked);
            let sent = data.clone();
            let feeding = tokio::spawn(async move {
                for piece in sent.chunks(9_000) {
                    source_peer.write_all(piece).await.unwrap();
                }
                source_peer.shutdown().await.unwrap();
                source_peer
            });
            let reading = tokio::spawn(async move {
                let mut got = Vec::new();
                r.read_to_end(&mut got).await.unwrap();
                got
            });
            loop {
                let read = std::future::poll_fn(|cx| w.poll_write_from(cx, &mut source)).await;
                match read.unwrap() {
                    Some(0) => break,
                    Some(_) => {}
                    None => source.readable().await.unwrap(),
                }
            }
            w.shutdown().await.unwrap();
            drop(feeding.await.unwrap());
            let got = reading.await.unwrap();
            assert_eq!(got.len(), data.len(), "masked={masked}: length");
            assert!(got == data, "masked={masked}: payload differs");
        }
    }

    /// Vision: past the record that ends them, the peer sends raw bytes, which a read may
    /// already hold; they come back unmasked after the rest of that record.
    #[tokio::test]
    async fn take_pending_returns_raw_bytes_read_past_the_records() {
        for masked in [false, true] {
            let (a, b) = tokio::io::duplex(1 << 20);
            let (mut w, mut r) = pair(a, b, masked);
            w.write_all(b"first").await.unwrap();
            w.write_all(b"last record").await.unwrap();
            let raw = [&[23u8, 3, 3, 0, 4, 1, 2, 3, 4][..], b"more raw"].concat();
            let mut n = 0;
            while n < raw.len() {
                n += std::future::poll_fn(|cx| w.poll_raw_write(cx, &raw[n..]))
                    .await
                    .unwrap();
            }
            w.flush().await.unwrap();
            let mut first = [0u8; 5];
            r.read_exact(&mut first).await.unwrap();
            assert_eq!(&first, b"first");
            let mut last = [0u8; 4];
            r.read_exact(&mut last).await.unwrap();
            assert_eq!(&last, b"last");
            let pending = r.take_pending();
            assert_eq!(pending, [&b" record"[..], &raw].concat(), "masked={masked}");
            assert!(r.can_splice() || masked);
        }
    }

    #[test]
    fn wipe_clears_bytes_past_the_length() {
        let mut buffer = Vec::with_capacity(4096);
        buffer.extend_from_slice(&[0x5a; 3000]);
        buffer.truncate(10);
        wipe(&mut buffer);
        assert_eq!(buffer.len(), buffer.capacity());
        assert_eq!(
            buffer.iter().filter(|b| **b != 0).count(),
            0,
            "record bytes left after a wipe"
        );
    }
}
