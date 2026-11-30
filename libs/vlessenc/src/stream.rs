use crate::{
    Aead, Ctr, Io, Ticket, bad,
    crypto::{ctr, mask},
};

use std::{
    io,
    pin::Pin,
    sync::{Arc, Mutex},
    task::{Context, Poll, ready},
};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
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
    input: Vec<u8>,
    at: usize,
    header: Vec<u8>,
    body: Vec<u8>,
    need: usize,
    output: Vec<u8>,
    written: usize,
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
            at: 0,
            header: Vec::new(),
            body: Vec::new(),
            need: 0,
            output: Vec::new(),
            written: 0,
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
    pub fn take_pending(&mut self) -> Vec<u8> {
        let b = self.input.split_off(self.at);
        self.input.clear();
        self.at = 0;
        b
    }
    pub fn can_splice(&self) -> bool {
        self.tc.is_none() && self.rc.is_none() && self.output.is_empty()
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
        Poll::Ready(Ok(()))
    }
}
fn fill(
    inner: &mut impl Io,
    data: &mut Vec<u8>,
    n: usize,
    cx: &mut Context<'_>,
) -> Poll<io::Result<bool>> {
    // Record bodies come from the pool; the few header bytes would only pin a pooled buffer.
    if data.capacity() == 0 && n > 64 {
        *data = ours_bufpool::take_vec(n);
    }
    while data.len() < n {
        let mut b = [0; 8192];
        let len = b.len().min(n - data.len());
        let mut rb = ReadBuf::new(&mut b[..len]);
        ready!(Pin::new(&mut *inner).poll_read(cx, &mut rb))?;
        if rb.filled().is_empty() {
            if data.is_empty() {
                return Poll::Ready(Ok(false));
            }
            return Poll::Ready(Err(io::ErrorKind::UnexpectedEof.into()));
        }
        data.extend_from_slice(rb.filled());
    }
    Poll::Ready(Ok(true))
}
impl<S: Io> Encrypted<S> {
    fn poll_record(&mut self, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        let s = self;
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        if s.failed {
            return Poll::Ready(Err(bad("failed encrypted stream")));
        }
        if s.at < s.input.len() {
            let n = buf.remaining().min(s.input.len() - s.at);
            buf.put_slice(&s.input[s.at..s.at + n]);
            s.at += n;
            return Poll::Ready(Ok(()));
        }
        if let Some(aes) = s.lazy {
            if !ready!(fill(&mut s.inner, &mut s.header, 16, cx))? {
                return Poll::Ready(Err(io::ErrorKind::UnexpectedEof.into()));
            }
            s.rx = Some(Aead::new(&s.header, &s.united, aes));
            if s.random {
                s.rc = Some(ctr(&s.united, &s.header));
            }
            s.lazy = None;
            s.header.clear();
        }
        if s.need == 0 {
            if !ready!(fill(&mut s.inner, &mut s.header, 5, cx))? {
                return Poll::Ready(Ok(()));
            }
            mask(&mut s.rc, &mut s.header);
            s.need = u16::from_be_bytes(s.header[3..5].try_into().unwrap()) as usize;
            if s.header[..3] != [23, 3, 3] || !(17..=16640).contains(&s.need) {
                s.failed = true;
                if let Some(t) = &s.resume {
                    let mut t = t.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
                    if t.as_ref().is_some_and(|t| s.united.starts_with(&t.pfs)) {
                        *t = None;
                    }
                }
                return Poll::Ready(Err(bad(
                    "invalid encrypted record header; new handshake required",
                )));
            }
        }
        if !ready!(fill(&mut s.inner, &mut s.body, s.need, cx))? {
            s.failed = true;
            return Poll::Ready(Err(io::ErrorKind::UnexpectedEof.into()));
        }
        let rx = s.rx.as_mut().unwrap();
        let next = if rx.last() {
            let mut ctx = s.header.clone();
            ctx.extend(&s.body);
            Some(Aead::new(&ctx, &s.united, rx.aes))
        } else {
            None
        };
        if let Err(e) = rx.open(&mut s.body, &s.header) {
            s.failed = true;
            return Poll::Ready(Err(e));
        }
        if let Some(next) = next {
            s.rx = Some(next);
        }
        s.resume = None;
        std::mem::swap(&mut s.input, &mut s.body);
        s.body.clear();
        s.at = 0;
        s.need = 0;
        s.header.clear();
        let n = buf.remaining().min(s.input.len());
        buf.put_slice(&s.input[..n]);
        s.at = n;
        Poll::Ready(Ok(()))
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
            s.failed = true;
            if let Some(t) = s.resume.take() {
                let mut t = t.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
                if t.as_ref().is_some_and(|t| s.united.starts_with(&t.pfs)) {
                    *t = None;
                }
            }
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
        let n = buf.len().min(8192);
        let len = (n + 16) as u16;
        let header = [23, 3, 3, (len >> 8) as u8, len as u8];
        let last = s.tx.last();
        if s.output.capacity() == 0 {
            s.output = ours_bufpool::take_vec(5 + 8192 + 16);
        }
        s.output.extend(header);
        s.output.extend_from_slice(&buf[..n]);
        let tag = s.tx.seal_slice(&mut s.output[5..], &header)?;
        s.output.extend(tag);
        if last {
            s.tx = Aead::new(&s.output, &s.united, s.tx.aes);
        }
        mask(&mut s.tc, &mut s.output[..5]);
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
        if self.at >= self.input.len() {
            release(&mut self.input);
            self.at = 0;
        }
        if self.body.is_empty() {
            release(&mut self.body);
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
        self.body.zeroize();
        self.output.zeroize();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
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
                (r.input.capacity(), r.body.capacity()),
                (0, 0),
                "round {round}: a waiting reader keeps its buffers"
            );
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
