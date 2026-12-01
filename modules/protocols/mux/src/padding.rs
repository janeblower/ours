//! The padding sing-box puts under a multiplexed connection when a configuration asks for it.
//!
//! The first 16 writes each carry a 4-byte header of the payload length and a random 256..767
//! bytes of padding, and the first 16 reads each begin with that header. After them the
//! connection carries the same bytes as without padding. The framing is sing-mux `padding.go`.

use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};

use getrandom::SysRng;
use rand_core::{Rng, UnwrapErr};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

/// Frames that carry padding, as sing-box pads.
pub const PADDED_FRAMES: u8 = 16;
const MAX_PAYLOAD: usize = u16::MAX as usize;
const MIN_PADDING: usize = 256;
const MAX_PADDING: usize = 256 + 511;

/// Wraps a connection in sing-box's padding framing.
pub struct Padded<T> {
    inner: T,
    frames_written: u8,
    frames_read: u8,
    /// The rest of a padded frame whose write came up short.
    write_pending: Vec<u8>,
    header: [u8; 4],
    header_read: usize,
    data_left: usize,
    pad_left: usize,
    skip: [u8; 512],
}

impl<T> Padded<T> {
    pub fn new(inner: T) -> Padded<T> {
        Padded {
            inner,
            frames_written: 0,
            frames_read: 0,
            write_pending: Vec::new(),
            header: [0; 4],
            header_read: 0,
            data_left: 0,
            pad_left: 0,
            skip: [0; 512],
        }
    }
}

/// Writes as much of `buf` as the connection takes now; returns the rest, if any.
fn write_once<T: AsyncWrite + Unpin>(
    writer: &mut Pin<&mut T>,
    cx: &mut Context<'_>,
    buf: &[u8],
) -> Poll<io::Result<Option<Vec<u8>>>> {
    match writer.as_mut().poll_write(cx, buf) {
        Poll::Ready(Ok(0)) => Poll::Ready(Err(io::ErrorKind::WriteZero.into())),
        Poll::Ready(Ok(n)) => Poll::Ready(Ok(if n < buf.len() {
            Some(buf[n..].to_vec())
        } else {
            None
        })),
        Poll::Ready(Err(error)) => Poll::Ready(Err(error)),
        // Nothing was taken, so the whole frame waits for the next call.
        Poll::Pending => Poll::Ready(Ok(Some(buf.to_vec()))),
    }
}

impl<T: AsyncWrite + Unpin> AsyncWrite for Padded<T> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        // A frame left over from an earlier call goes first. Only when it is fully out does this
        // poll go on to frame the caller's bytes: dropping them while ticking off the previous
        // call's length is how a write disappears from the wire.
        while !self.write_pending.is_empty() {
            let pending = std::mem::take(&mut self.write_pending);
            match write_once(&mut Pin::new(&mut self.inner), cx, &pending) {
                Poll::Ready(Ok(Some(rest))) if rest.len() < pending.len() => {
                    self.write_pending = rest
                }
                Poll::Ready(Ok(Some(rest))) => {
                    self.write_pending = rest;
                    return Poll::Pending;
                }
                Poll::Ready(Ok(None)) => {}
                Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                Poll::Pending => return Poll::Pending,
            }
        }
        if self.frames_written >= PADDED_FRAMES || buf.is_empty() {
            return Pin::new(&mut self.inner).poll_write(cx, buf);
        }
        let payload = &buf[..buf.len().min(MAX_PAYLOAD)];
        let padding =
            MIN_PADDING + (UnwrapErr(SysRng).next_u32() as usize) % (MAX_PADDING - MIN_PADDING + 1);
        let mut frame = Vec::with_capacity(4 + payload.len() + padding);
        frame.extend_from_slice(&(payload.len() as u16).to_be_bytes());
        frame.extend_from_slice(&(padding as u16).to_be_bytes());
        frame.extend_from_slice(payload);
        frame.resize(frame.len() + padding, 0);
        self.frames_written += 1;
        match write_once(&mut Pin::new(&mut self.inner), cx, &frame) {
            // The whole frame is kept, so every payload byte counts as written.
            Poll::Ready(Ok(rest)) => {
                self.write_pending = rest.unwrap_or_default();
                Poll::Ready(Ok(payload.len()))
            }
            Poll::Ready(Err(error)) => Poll::Ready(Err(error)),
            other => other.map(|result| result.map(|_| 0)),
        }
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        while !self.write_pending.is_empty() {
            let pending = std::mem::take(&mut self.write_pending);
            match write_once(&mut Pin::new(&mut self.inner), cx, &pending) {
                // One write per poll: a writer that is not ready must end the poll, not spin.
                Poll::Ready(Ok(Some(rest))) if rest.len() < pending.len() => {
                    self.write_pending = rest
                }
                Poll::Ready(Ok(Some(rest))) => {
                    self.write_pending = rest;
                    return Poll::Pending;
                }
                Poll::Ready(Ok(None)) => {}
                Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                Poll::Pending => return Poll::Pending,
            }
        }
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.as_mut().poll_flush(cx) {
            Poll::Ready(Ok(())) => {}
            other => return other,
        }
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

impl<T: AsyncRead + Unpin> AsyncRead for Padded<T> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        loop {
            if self.data_left > 0 {
                let filled = {
                    let Padded {
                        inner, data_left, ..
                    } = &mut *self;
                    let unfilled = buf.initialize_unfilled();
                    let want = unfilled.len().min(*data_left);
                    let mut limited = ReadBuf::new(&mut unfilled[..want]);
                    match Pin::new(inner).poll_read(cx, &mut limited) {
                        Poll::Ready(Ok(())) => {}
                        other => return other,
                    }
                    limited.filled().len()
                };
                if filled == 0 {
                    return Poll::Ready(Err(io::ErrorKind::UnexpectedEof.into()));
                }
                buf.advance(filled);
                self.data_left -= filled;
                return Poll::Ready(Ok(()));
            }
            if self.pad_left > 0 {
                let skipped = {
                    let Padded {
                        inner,
                        skip,
                        pad_left,
                        ..
                    } = &mut *self;
                    let want = skip.len().min(*pad_left);
                    let mut skipped = ReadBuf::new(&mut skip[..want]);
                    match Pin::new(inner).poll_read(cx, &mut skipped) {
                        Poll::Ready(Ok(())) => {}
                        other => return other,
                    }
                    skipped.filled().len()
                };
                if skipped == 0 {
                    return Poll::Ready(Err(io::ErrorKind::UnexpectedEof.into()));
                }
                self.pad_left -= skipped;
                continue;
            }
            if self.frames_read >= PADDED_FRAMES {
                return Pin::new(&mut self.inner).poll_read(cx, buf);
            }
            while self.header_read < 4 {
                let filled = {
                    let Padded {
                        inner,
                        header,
                        header_read,
                        ..
                    } = &mut *self;
                    let mut head = ReadBuf::new(&mut header[*header_read..]);
                    match Pin::new(inner).poll_read(cx, &mut head) {
                        Poll::Ready(Ok(())) => {}
                        other => return other,
                    }
                    head.filled().len()
                };
                if filled == 0 {
                    return Poll::Ready(Err(io::ErrorKind::UnexpectedEof.into()));
                }
                self.header_read += filled;
            }
            self.header_read = 0;
            self.data_left = u16::from_be_bytes([self.header[0], self.header[1]]) as usize;
            self.pad_left = u16::from_be_bytes([self.header[2], self.header[3]]) as usize;
            self.frames_read += 1;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tokio::io::{AsyncReadExt, AsyncWriteExt, duplex};

    /// A writer that takes a few bytes per poll, or none at all.
    struct Throttled {
        inner: tokio::io::DuplexStream,
        chunk: usize,
        polled: Arc<AtomicUsize>,
    }

    impl AsyncWrite for Throttled {
        fn poll_write(
            self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            let this = self.get_mut();
            this.polled.fetch_add(1, Ordering::SeqCst);
            if this.chunk == 0 {
                return Poll::Pending;
            }
            Pin::new(&mut this.inner).poll_write(cx, &buf[..buf.len().min(this.chunk)])
        }

        fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Pin::new(&mut self.get_mut().inner).poll_flush(cx)
        }

        fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Pin::new(&mut self.get_mut().inner).poll_shutdown(cx)
        }
    }

    fn throttled(inner: tokio::io::DuplexStream, chunk: usize) -> (Throttled, Arc<AtomicUsize>) {
        let polled = Arc::new(AtomicUsize::new(0));
        (
            Throttled {
                inner,
                chunk,
                polled: Arc::clone(&polled),
            },
            polled,
        )
    }

    #[tokio::test]
    async fn a_short_write_does_not_drop_the_next_one() {
        // Eight bytes a call: every padded frame comes up short, which used to make the next
        // write vanish while its length was still reported.
        let (inner, mut peer) = duplex(1 << 16);
        let (inner, _polled) = throttled(inner, 8);
        let mut writer = Padded::new(inner);
        writer.write_all(b"AAAAA").await.unwrap();
        writer.write_all(b"BBBBB").await.unwrap();
        writer.shutdown().await.unwrap();
        let mut wire = Vec::new();
        peer.read_to_end(&mut wire).await.unwrap();
        let mut payloads = Vec::new();
        let mut rest = &wire[..];
        while rest.len() >= 4 {
            let len = u16::from_be_bytes([rest[0], rest[1]]) as usize;
            let padding = u16::from_be_bytes([rest[2], rest[3]]) as usize;
            payloads.push(rest[4..4 + len].to_vec());
            rest = &rest[4 + len + padding..];
        }
        assert_eq!(payloads, vec![b"AAAAA".to_vec(), b"BBBBB".to_vec()]);
    }

    #[tokio::test]
    async fn flush_waits_once_instead_of_spinning() {
        let (inner, _peer) = duplex(1 << 16);
        let (inner, polled) = throttled(inner, 0);
        let mut writer = Padded::new(inner);
        // The first write is `Pending`, so its frame stays queued and the flush has to drain it.
        let first = std::future::poll_fn(|cx| Pin::new(&mut writer).poll_write(cx, b"held")).await;
        assert!(
            matches!(first, Ok(n) if n > 0),
            "a buffered write counts its bytes as taken"
        );
        let mut flush = std::pin::pin!(std::future::poll_fn(
            |cx| Pin::new(&mut writer).poll_flush(cx)
        ));
        let waker = std::task::Waker::noop();
        let mut cx = Context::from_waker(waker);
        assert!(
            flush.as_mut().poll(&mut cx).is_pending(),
            "a held frame must hold the flush"
        );
        assert!(
            polled.load(Ordering::SeqCst) <= 4,
            "flush re-polled the writer without progress"
        );
    }

    #[tokio::test]
    async fn an_empty_read_does_not_touch_the_frames() {
        let (client, server) = duplex(4096);
        let mut writer = Padded::new(client);
        writer.write_all(b"data").await.unwrap();
        writer.shutdown().await.unwrap();
        let mut reader = Padded::new(server);
        let mut empty: [u8; 0] = [];
        assert_eq!(reader.read(&mut empty).await.unwrap(), 0);
        let mut data = [0u8; 4];
        reader.read_exact(&mut data).await.unwrap();
        assert_eq!(&data, b"data");
    }

    #[tokio::test]
    async fn pads_the_first_frames_and_hides_them() {
        let (raw_writer, mut raw_reader) = duplex(8192);
        let mut writer = Padded::new(raw_writer);
        writer.write_all(b"hello").await.unwrap();
        writer.shutdown().await.unwrap();
        let mut wire = Vec::new();
        raw_reader.read_to_end(&mut wire).await.unwrap();
        assert_eq!(u16::from_be_bytes([wire[0], wire[1]]), 5);
        let padding = u16::from_be_bytes([wire[2], wire[3]]) as usize;
        assert!((256..=767).contains(&padding), "{padding}");
        assert_eq!(&wire[4..9], b"hello");
        assert_eq!(wire.len(), 4 + 5 + padding);
    }

    #[tokio::test]
    async fn round_trips_across_the_padded_frames() {
        let (client, server) = duplex(1 << 16);
        let mut writer = Padded::new(client);
        let mut reader = Padded::new(server);
        let (_, received) = tokio::join!(
            async {
                // More writes than padded frames, so the unpadded path runs too.
                for _ in 0..20 {
                    writer.write_all(b"payload-").await.unwrap();
                }
                writer.shutdown().await.unwrap();
            },
            async {
                let mut received = Vec::new();
                let mut chunk = [0u8; 3];
                loop {
                    match reader.read(&mut chunk).await.unwrap() {
                        0 => break,
                        n => received.extend_from_slice(&chunk[..n]),
                    }
                }
                received
            }
        );
        assert_eq!(received, b"payload-".repeat(20));
    }
}
