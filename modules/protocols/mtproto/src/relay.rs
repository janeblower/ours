//! The client's connection as the datacenter sees it: reads are what the client sends, under the
//! datacenter's cipher, and writes go back to the client under its own. Between two sockets
//! nothing is copied: the client's records are opened and both ciphers run in the relay's
//! buffer, and the datacenter's data is read straight into records framed for the client.

use std::io;
use std::ops::Range;
use std::pin::Pin;
use std::task::{Context, Poll, ready};

use ours_api::stream::{ReadForm, ReadRanges, Splice, WriteForm, WriteFrom, WriteRecords};
use ours_bufpool::{Buf, RecordRoom, huge_stream_pool};
use ours_net_sys::ReadInto;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

use crate::faketls::{HEADER, MAX_PLAINTEXT, Records, record_header};
use crate::obfs::{Ctr, apply_both};

/// A record's place in a buffer read into from the datacenter.
const SLOT: usize = HEADER + MAX_PLAINTEXT;

pub struct Relay {
    pub records: Records,
    /// What reads give before the client's data: the datacenter's handshake, or data put back.
    pub pending: Vec<u8>,
    pub from_client: Ctr,
    pub to_client: Ctr,
    pub to_dc: Ctr,
    pub from_dc: Ctr,
}

impl AsyncRead for Relay {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if !this.pending.is_empty() {
            let n = this.pending.len().min(buf.remaining());
            buf.put_slice(&this.pending[..n]);
            this.pending.drain(..n);
            return Poll::Ready(Ok(()));
        }
        let before = buf.filled().len();
        ready!(Pin::new(&mut this.records).poll_read(cx, buf))?;
        let data = &mut buf.filled_mut()[before..];
        apply_both(&mut this.from_client, &mut this.to_dc, data);
        Poll::Ready(Ok(()))
    }
}

impl AsyncWrite for Relay {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        ready!(this.records.poll_send(cx))?;
        let n = buf.len().min(MAX_PLAINTEXT);
        if n == 0 {
            return Poll::Ready(Ok(0));
        }
        let data = this.records.push(&buf[..n]);
        apply_both(&mut this.from_dc, &mut this.to_client, data);
        // The record is taken: what does not go out now goes before the next write or a flush.
        let _ = this.records.poll_send(cx);
        Poll::Ready(Ok(n))
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.get_mut().records.poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.get_mut().records.poll_shutdown(cx)
    }
}

impl Splice for Relay {
    fn copy_buffer_size(&self) -> Option<usize> {
        Some(256 * 1024)
    }

    fn read_form(&mut self) -> ReadForm<'_> {
        if self.pending.is_empty() {
            ReadForm::Ranges(self)
        } else {
            ReadForm::Copy
        }
    }

    fn write_form(&mut self) -> WriteForm<'_> {
        if self.records.unsent() {
            WriteForm::Copy
        } else {
            WriteForm::Records(self)
        }
    }

    fn take_read_pending(&mut self) -> Vec<u8> {
        std::mem::take(&mut self.pending)
    }

    fn take_write_head(&mut self) -> Vec<u8> {
        self.records.take_unsent()
    }

    fn put_back(&mut self, mut data: Vec<u8>) {
        data.append(&mut self.pending);
        self.pending = data;
    }
}

impl ReadRanges for Relay {
    fn poll_read_ranges(
        &mut self,
        cx: &mut Context<'_>,
        buf: &mut [u8],
        data: &mut Vec<Range<usize>>,
    ) -> Poll<io::Result<usize>> {
        let mut raw = ReadBuf::new(buf);
        ready!(Pin::new(&mut self.records.inner).poll_read(cx, &mut raw))?;
        let n = raw.filled().len();
        if n == 0 {
            return Poll::Ready(self.records.end().map(|()| 0));
        }
        let first = data.len();
        self.records.open(&buf[..n], data)?;
        for range in &data[first..] {
            let payload = &mut buf[range.clone()];
            apply_both(&mut self.from_client, &mut self.to_dc, payload);
        }
        Poll::Ready(Ok(n))
    }
}

impl WriteRecords for Relay {
    fn record_room(&mut self) -> RecordRoom {
        RecordRoom {
            head: HEADER,
            max: MAX_PLAINTEXT,
            tail: 0,
            count: 15,
        }
    }

    /// The relay hands records over only to be filled from a socket, which
    /// [`WriteFrom::poll_write_from`] does.
    fn poll_write_records(
        &mut self,
        _cx: &mut Context<'_>,
        _buf: &mut Option<Buf>,
        _records: &[Range<usize>],
    ) -> Poll<io::Result<()>> {
        Poll::Ready(Err(io::ErrorKind::Unsupported.into()))
    }

    fn write_from(&mut self) -> Option<&mut dyn WriteFrom> {
        Some(self)
    }
}

impl WriteFrom for Relay {
    fn poll_write_from(
        &mut self,
        cx: &mut Context<'_>,
        source: &mut dyn ReadInto,
    ) -> Poll<io::Result<Option<usize>>> {
        ready!(self.records.poll_send(cx))?;
        loop {
            match source.poll_read_ready(cx) {
                Poll::Ready(ready) => ready?,
                Poll::Pending => return Poll::Ready(Ok(None)),
            }
            let mut buf = huge_stream_pool().get();
            let read = {
                let mut slots: Vec<io::IoSliceMut<'_>> = buf
                    .spare_mut()
                    .as_chunks_mut::<SLOT>()
                    .0
                    .iter_mut()
                    .map(|slot| io::IoSliceMut::new(&mut slot[HEADER..]))
                    .collect();
                source.read_into(&mut slots)
            };
            let read = match read {
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => continue,
                read => read?,
            };
            if read == 0 {
                return Poll::Ready(Ok(Some(0)));
            }
            // Every slot but the last is full, so the records lie one after another.
            let spare = buf.spare_mut();
            let (mut at, mut left) = (0, read);
            while left > 0 {
                let length = left.min(MAX_PLAINTEXT);
                spare[at..at + HEADER].copy_from_slice(&record_header(length));
                let payload = &mut spare[at + HEADER..at + HEADER + length];
                apply_both(&mut self.from_dc, &mut self.to_client, payload);
                at += HEADER + length;
                left -= length;
            }
            buf.commit(at);
            self.records.lend(buf);
            if let Poll::Ready(Err(error)) = self.records.poll_send(cx) {
                return Poll::Ready(Err(error));
            }
            return Poll::Ready(Ok(Some(read)));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ctr::cipher::{KeyIvInit, StreamCipher};
    use ours_api::Stream;
    use std::future::poll_fn;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, TcpStream};

    fn ctr(key: u8) -> Ctr {
        Ctr::new(&[key; 32].into(), &[key; 16].into())
    }

    async fn sockets() -> (TcpStream, TcpStream) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let near = TcpStream::connect(listener.local_addr().unwrap())
            .await
            .unwrap();
        (near, listener.accept().await.unwrap().0)
    }

    /// Between two sockets: the client's records, cut anywhere, reach the datacenter's cipher
    /// whole, and the datacenter's data comes back in records no longer than TLS allows.
    #[tokio::test]
    async fn fast_paths_carry_records_both_ways() {
        let (client, server) = sockets().await;
        let mut relay = Relay {
            records: Records::new(Stream::Tcp(server)),
            pending: Vec::new(),
            from_client: ctr(1),
            to_client: ctr(2),
            to_dc: ctr(3),
            from_dc: ctr(4),
        };
        let (mut client_read, mut client_write) = client.into_split();

        let upload: Vec<u8> = (0..50_000u32).map(|i| i as u8).collect();
        let mut sealed = upload.clone();
        ctr(1).apply_keystream(&mut sealed);
        let mut wire = vec![0x14, 3, 3, 0, 1, 1];
        for chunk in sealed.chunks(7000) {
            wire.extend_from_slice(&record_header(chunk.len()));
            wire.extend_from_slice(chunk);
        }
        ours_api::task::spawn(async move {
            for piece in wire.chunks(3001) {
                client_write.write_all(piece).await.unwrap();
            }
            client_write
        });
        let mut to_dc = Vec::new();
        let mut buf = vec![0u8; 8192];
        while to_dc.len() < upload.len() {
            let mut data = Vec::new();
            let used = poll_fn(|cx| relay.poll_read_ranges(cx, &mut buf, &mut data))
                .await
                .unwrap();
            assert!(used > 0, "end after {} bytes", to_dc.len());
            for range in data {
                to_dc.extend_from_slice(&buf[range]);
            }
        }
        let mut expected = upload;
        ctr(3).apply_keystream(&mut expected);
        assert!(to_dc == expected, "upload differs");

        let (mut dc, mut from_dc) = sockets().await;
        let download: Vec<u8> = (0..300_000u32).map(|i| (i * 7) as u8).collect();
        let mut sent = download.clone();
        ctr(4).apply_keystream(&mut sent);
        ours_api::task::spawn(async move {
            dc.write_all(&sent).await.unwrap();
        });
        let reader = ours_api::task::spawn(async move {
            let mut received = Vec::new();
            while received.len() < 300_000 {
                let mut header = [0u8; HEADER];
                client_read.read_exact(&mut header).await.unwrap();
                let length = usize::from(u16::from_be_bytes([header[3], header[4]]));
                assert!(header[0] == 0x17 && length <= MAX_PLAINTEXT, "{header:?}");
                let start = received.len();
                received.resize(start + length, 0);
                client_read
                    .read_exact(&mut received[start..])
                    .await
                    .unwrap();
            }
            received
        });
        let mut written = 0;
        while written < download.len() {
            match poll_fn(|cx| relay.poll_write_from(cx, &mut from_dc))
                .await
                .unwrap()
            {
                Some(n) => written += n,
                None => from_dc.readable().await.unwrap(),
            }
        }
        poll_fn(|cx| relay.records.poll_send(cx)).await.unwrap();
        let mut received = reader.await.unwrap();
        ctr(2).apply_keystream(&mut received);
        assert!(received == download, "download differs");
    }
}
