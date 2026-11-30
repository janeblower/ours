//! First-ClientHello fragmentation. Encrypted records and subsequent hellos pass unchanged.
use std::io;
use std::pin::Pin;
use std::task::{Context, Poll, ready};
use std::time::Duration;

use getrandom::SysRng;
use rand_core::{Rng, UnwrapErr};
use tokio::io::AsyncWrite;
use tokio::time::Sleep;

#[derive(Clone, Copy, Default)]
pub struct Options {
    pub packet: bool,
    pub record: bool,
    pub delay: Duration,
}

impl Options {
    pub fn enabled(self) -> bool {
        self.packet || self.record
    }
}

/// Bounded storage, allocated only until the first record has been sent.
pub struct Writer {
    options: Options,
    input: Vec<u8>,
    output: Vec<u8>,
    ends: Vec<usize>,
    at: usize,
    part: usize,
    sleep: Option<Pin<Box<Sleep>>>,
    prepared: bool,
}

impl Writer {
    pub fn new(options: Options) -> Self {
        Self {
            options,
            input: Vec::new(),
            output: Vec::new(),
            ends: Vec::new(),
            at: 0,
            part: 0,
            sleep: None,
            prepared: false,
        }
    }

    pub fn complete(&self) -> bool {
        self.prepared && self.part == self.ends.len()
    }

    pub fn poll_write<S: AsyncWrite + Unpin>(
        &mut self,
        io: &mut S,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if self.prepared {
            ready!(self.poll_drain(io, cx))?;
            return Pin::new(io).poll_write(cx, buf);
        }
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        // Accept only one record, including callers that supply a header byte at a time.
        let wanted = if self.input.len() < 5 {
            5
        } else {
            5 + usize::from(u16::from_be_bytes([self.input[3], self.input[4]]))
        };
        let count = buf.len().min(wanted - self.input.len());
        self.input.extend_from_slice(&buf[..count]);
        if self.input.len() >= 5 {
            let size = 5 + usize::from(u16::from_be_bytes([self.input[3], self.input[4]]));
            if self.input.len() == size {
                self.prepare();
            }
        }
        Poll::Ready(Ok(count))
    }

    fn prepare(&mut self) {
        self.prepared = true;
        let split = sni_range(&self.input)
            .filter(|range| range.len() > 1)
            .map(|range| {
                range.start + 1 + (UnwrapErr(SysRng).next_u32() as usize % (range.len() - 1))
            });
        if let Some(split) = split {
            if self.options.record {
                for payload in [&self.input[5..split], &self.input[split..]] {
                    self.output.extend_from_slice(&self.input[..3]);
                    self.output
                        .extend_from_slice(&(payload.len() as u16).to_be_bytes());
                    self.output.extend_from_slice(payload);
                    if self.options.packet {
                        self.ends.push(self.output.len());
                    }
                }
            } else {
                self.output = std::mem::take(&mut self.input);
                self.ends.push(split);
            }
        } else {
            self.output = std::mem::take(&mut self.input);
        }
        if self.ends.last().copied() != Some(self.output.len()) {
            self.ends.push(self.output.len());
        }
        self.input = Vec::new();
    }

    pub fn poll_drain<S: AsyncWrite + Unpin>(
        &mut self,
        io: &mut S,
        cx: &mut Context<'_>,
    ) -> Poll<io::Result<()>> {
        // A flush of a partial/non-TLS record must never stall the transport.
        if !self.prepared {
            self.prepared = true;
            self.output = std::mem::take(&mut self.input);
            self.ends.push(self.output.len());
        }
        while self.part < self.ends.len() {
            if let Some(sleep) = &mut self.sleep {
                ready!(std::future::Future::poll(sleep.as_mut(), cx));
                self.sleep = None;
            }
            let end = self.ends[self.part];
            while self.at < end {
                let count = ready!(Pin::new(&mut *io).poll_write(cx, &self.output[self.at..end]))?;
                if count == 0 {
                    return Poll::Ready(Err(io::ErrorKind::WriteZero.into()));
                }
                self.at += count;
            }
            ready!(Pin::new(&mut *io).poll_flush(cx))?;
            self.part += 1;
            if self.options.packet && self.part < self.ends.len() {
                self.sleep = Some(Box::pin(tokio::time::sleep(self.options.delay)));
            }
        }
        self.output = Vec::new();
        Poll::Ready(Ok(()))
    }
}

/// Strictly bounded parser: returns an offset into the first complete, single-record hello.
fn sni_range(record: &[u8]) -> Option<std::ops::Range<usize>> {
    fn u16_at(data: &[u8], at: usize) -> Option<usize> {
        Some(usize::from(u16::from_be_bytes(
            data.get(at..at + 2)?.try_into().ok()?,
        )))
    }
    if record.first() != Some(&22) || record.get(5) != Some(&1) {
        return None;
    }
    let end = 5 + u16_at(record, 3)?;
    let record = record.get(..end)?;
    let size = record.get(6..9)?;
    if 9 + ((usize::from(size[0]) << 16) | (usize::from(size[1]) << 8) | usize::from(size[2]))
        != end
    {
        return None;
    }
    let mut at = 44 + usize::from(*record.get(43)?);
    at += 2 + u16_at(record, at)?;
    at += 1 + usize::from(*record.get(at)?);
    let extensions_end = at + 2 + u16_at(record, at)?;
    if extensions_end != end {
        return None;
    }
    at += 2;
    while at < end {
        let kind = u16_at(record, at)?;
        let next = at + 4 + u16_at(record, at + 2)?;
        let payload = record.get(at + 4..next)?;
        if kind == 0 {
            if u16_at(payload, 0)? + 2 != payload.len() || payload.get(2) != Some(&0) {
                return None;
            }
            let length = u16_at(payload, 3)?;
            if length + 5 != payload.len() {
                return None;
            }
            return Some(at + 9..at + 9 + length);
        }
        at = next;
    }
    None
}

pub async fn write_hello<S: AsyncWrite + Unpin>(
    io: &mut S,
    data: &[u8],
    options: Options,
) -> io::Result<()> {
    use tokio::io::AsyncWriteExt;
    if !options.enabled() {
        return io.write_all(data).await;
    }
    let mut writer = Writer::new(options);
    let mut at = 0;
    while at < data.len() {
        at += std::future::poll_fn(|cx| writer.poll_write(io, cx, &data[at..])).await?;
    }
    std::future::poll_fn(|cx| writer.poll_drain(io, cx)).await
}

// Direct TCP writes must not be coalesced by Nagle. Other transports use the delay.
pub fn nodelay<S: 'static>(io: &S, value: bool) -> io::Result<Option<bool>> {
    let Some(tcp) = (io as &dyn std::any::Any).downcast_ref::<tokio::net::TcpStream>() else {
        return Ok(None);
    };
    let old = tcp.nodelay()?;
    tcp.set_nodelay(value)?;
    Ok(Some(old))
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::AsyncWriteExt;

    fn hello() -> Vec<u8> {
        let mut body = vec![3, 3];
        body.extend_from_slice(&[0; 32]);
        body.extend_from_slice(&[0, 0, 2, 0x13, 1, 1, 0]);
        let name = b"www.example.com";
        let mut ext = vec![0, 0];
        ext.extend_from_slice(&((name.len() + 5) as u16).to_be_bytes());
        ext.extend_from_slice(&((name.len() + 3) as u16).to_be_bytes());
        ext.push(0);
        ext.extend_from_slice(&(name.len() as u16).to_be_bytes());
        ext.extend_from_slice(name);
        body.extend_from_slice(&(ext.len() as u16).to_be_bytes());
        body.extend_from_slice(&ext);
        let mut out = vec![22, 3, 1];
        out.extend_from_slice(&((body.len() + 4) as u16).to_be_bytes());
        out.extend_from_slice(&[1, 0, 0, body.len() as u8]);
        out.extend_from_slice(&body);
        out
    }

    #[test]
    fn parser_bounds_and_truncation() {
        let hello = hello();
        let range = sni_range(&hello).unwrap();
        assert_eq!(&hello[range], b"www.example.com");
        for end in 0..hello.len() {
            assert_eq!(sni_range(&hello[..end]), None, "end={end}");
        }
        for at in 0..hello.len() {
            let mut malformed = hello.clone();
            malformed[at] = 255;
            let _ = sni_range(&malformed); // Malformed lengths must never panic.
        }
    }

    #[derive(Default)]
    struct ShortWriter {
        data: Vec<u8>,
        pending: bool,
        flushes: Vec<usize>,
    }
    impl AsyncWrite for ShortWriter {
        fn poll_write(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            self.pending = !self.pending;
            if self.pending {
                cx.waker().wake_by_ref();
                return Poll::Pending;
            }
            let count = buf.len().min(3);
            self.data.extend_from_slice(&buf[..count]);
            Poll::Ready(Ok(count))
        }
        fn poll_flush(mut self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            let length = self.data.len();
            self.flushes.push(length);
            Poll::Ready(Ok(()))
        }
        fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    #[tokio::test]
    async fn short_writes_pending_and_record_boundaries_preserve_handshake() {
        for (packet, record) in [(true, false), (false, true), (true, true)] {
            let input = hello();
            let mut sink = ShortWriter::default();
            write_hello(
                &mut sink,
                &input,
                Options {
                    packet,
                    record,
                    delay: Duration::from_millis(1),
                },
            )
            .await
            .unwrap();
            if record {
                let mut restored = Vec::new();
                let mut at = 0;
                let mut records = 0;
                while at < sink.data.len() {
                    assert_eq!(&sink.data[at..at + 3], &input[..3]);
                    let length =
                        usize::from(u16::from_be_bytes([sink.data[at + 3], sink.data[at + 4]]));
                    restored.extend_from_slice(&sink.data[at + 5..at + 5 + length]);
                    at += 5 + length;
                    records += 1;
                }
                assert_eq!(restored, input[5..], "packet={packet} record={record}");
                assert_eq!(records, 2);
            } else {
                assert_eq!(sink.data, input);
            }
            assert_eq!(sink.flushes.len(), if packet { 2 } else { 1 });
        }
    }

    #[tokio::test]
    async fn bytewise_input_and_later_records_pass_through() {
        let input = hello();
        let mut sink = ShortWriter::default();
        let mut writer = Writer::new(Options {
            record: true,
            ..Default::default()
        });
        for byte in &input {
            let count = std::future::poll_fn(|cx| writer.poll_write(&mut sink, cx, &[*byte]))
                .await
                .unwrap();
            assert_eq!(count, 1);
        }
        std::future::poll_fn(|cx| writer.poll_drain(&mut sink, cx))
            .await
            .unwrap();
        assert!(writer.complete());
        assert_eq!(writer.output.capacity(), 0);
        let before = sink.data.len();
        let mut rest = input.as_slice();
        while !rest.is_empty() {
            let count = std::future::poll_fn(|cx| writer.poll_write(&mut sink, cx, rest))
                .await
                .unwrap();
            rest = &rest[count..];
        }
        assert_eq!(&sink.data[before..], input);
        sink.flush().await.unwrap();
    }
}
