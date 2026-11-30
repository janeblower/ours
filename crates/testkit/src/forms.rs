//! Streams in memory that give and take data in each buffer form a relay knows, counting the
//! calls of each form, so a test can tell which path the relay took.

use std::collections::VecDeque;
use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::task::{Context, Poll, ready};

use bytes::Bytes;
use ours_api::Stream;
use ours_api::stream::{
    ReadForm, ReadInto, ReadPieces, ReadRanges, Side, Splice, WriteForm, WriteFrom, WriteOwned,
    WriteRecords,
};
use ours_bufpool::{Buf, RecordRoom};
use tokio::io::{AsyncRead, AsyncWrite, DuplexStream, ReadBuf};
use tokio::net::TcpStream;

/// The form a fake stream reads in.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Reads {
    /// Pieces; after every fifth piece, one read declines and goes through `AsyncRead`.
    Pieces,
    /// Ranges between five-byte headers, as records opened in place lie.
    Ranges,
    Copy,
}

/// The form a fake stream writes in.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Writes {
    Owned { fill: bool },
    Records { fill: bool },
    Copy,
}

/// The calls a fake stream took, by form.
#[derive(Debug, Default)]
pub struct Calls {
    pub pieces: AtomicUsize,
    pub ranges: AtomicUsize,
    pub reads: AtomicUsize,
    pub owned: AtomicUsize,
    pub fills: AtomicUsize,
    pub records: AtomicUsize,
    pub writes: AtomicUsize,
    pub vectored: AtomicUsize,
}

fn count(counter: &AtomicUsize) {
    counter.fetch_add(1, Ordering::Relaxed);
}

/// Room a buffer taken whole needs in front of its data.
pub const HEADROOM: usize = 7;
const HEADER: usize = 5;
const PIECE: usize = 1000;
/// Pieces vary from a byte to this, enough for a few to make a zerocopy send.
const LARGEST_PIECE: usize = 16 * 1024;
/// The most a fake stream holds of what it was written before it waits for its peer.
const QUEUED: usize = 64 * 1024;

/// A stream that reads in `reads` and writes in `writes`, over memory; the other end of the pair
/// is what it reads and writes, and the counts tell which forms were used.
pub fn stream(reads: Reads, writes: Writes, capacity: usize) -> (Stream, DuplexStream, Arc<Calls>) {
    let (io, peer) = tokio::io::duplex(capacity);
    let calls = Arc::new(Calls::default());
    let stream = Formed {
        io,
        reads,
        writes,
        calls: Arc::clone(&calls),
        queued: VecDeque::new(),
        pieces: 0,
        declined: false,
    };
    (Stream::Spliced(Box::new(stream)), peer, calls)
}

/// A protocol stream over `tcp` that has nothing more to do in either direction: both raw.
pub fn raw(tcp: TcpStream) -> (Stream, Arc<Calls>) {
    let calls = Arc::new(Calls::default());
    let stream = Raw {
        tcp,
        calls: Arc::clone(&calls),
    };
    (Stream::Spliced(Box::new(stream)), calls)
}

struct Formed {
    io: DuplexStream,
    reads: Reads,
    writes: Writes,
    calls: Arc<Calls>,
    /// What was taken and not yet passed to the peer.
    queued: VecDeque<u8>,
    /// Pieces handed out; after every fifth one, a call declines once.
    pieces: usize,
    declined: bool,
}

impl Formed {
    fn poll_queued(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        while !self.queued.is_empty() {
            let (front, _) = self.queued.as_slices();
            let written = ready!(Pin::new(&mut self.io).poll_write(cx, front))?;
            if written == 0 {
                return Poll::Ready(Err(io::ErrorKind::WriteZero.into()));
            }
            self.queued.drain(..written);
        }
        Poll::Ready(Ok(()))
    }

    /// Ready once there is room to take more.
    fn poll_room(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if self.queued.len() >= QUEUED {
            ready!(self.poll_queued(cx))?;
        }
        Poll::Ready(Ok(()))
    }

    fn take(&mut self, data: &[u8], cx: &mut Context<'_>) {
        self.queued.extend(data);
        let _ = self.poll_queued(cx);
    }
}

impl AsyncRead for Formed {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        count(&this.calls.reads);
        Pin::new(&mut this.io).poll_read(cx, buf)
    }
}

impl AsyncWrite for Formed {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        count(&this.calls.writes);
        ready!(this.poll_queued(cx))?;
        Pin::new(&mut this.io).poll_write(cx, data)
    }

    fn poll_write_vectored(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        count(&this.calls.vectored);
        ready!(this.poll_queued(cx))?;
        Pin::new(&mut this.io).poll_write_vectored(cx, bufs)
    }

    fn is_write_vectored(&self) -> bool {
        true
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        ready!(this.poll_queued(cx))?;
        Pin::new(&mut this.io).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        ready!(this.poll_queued(cx))?;
        Pin::new(&mut this.io).poll_shutdown(cx)
    }
}

impl Splice for Formed {
    fn read_form(&mut self) -> ReadForm<'_> {
        match self.reads {
            Reads::Pieces => ReadForm::Pieces(self),
            Reads::Ranges => ReadForm::Ranges(self),
            Reads::Copy => ReadForm::Copy,
        }
    }

    fn write_form(&mut self) -> WriteForm<'_> {
        match self.writes {
            Writes::Owned { .. } => WriteForm::Owned(self),
            Writes::Records { .. } => WriteForm::Records(self),
            Writes::Copy => WriteForm::Copy,
        }
    }

    fn take_read_pending(&mut self) -> Vec<u8> {
        Vec::new()
    }

    fn take_write_head(&mut self) -> Vec<u8> {
        Vec::new()
    }

    fn put_back(&mut self, _data: Vec<u8>) {
        unimplemented!("nothing is sniffed from a fake stream")
    }
}

impl ReadPieces for Formed {
    fn poll_read_piece(&mut self, cx: &mut Context<'_>) -> Option<Poll<io::Result<Bytes>>> {
        if self.pieces % 5 == 4 && !self.declined {
            self.declined = true;
            return None;
        }
        count(&self.calls.pieces);
        let mut piece = vec![0; 1 + self.pieces * 3701 % LARGEST_PIECE];
        let mut read = ReadBuf::new(&mut piece);
        Some(match Pin::new(&mut self.io).poll_read(cx, &mut read) {
            Poll::Ready(Ok(())) => {
                let filled = read.filled().len();
                piece.truncate(filled);
                self.pieces += 1;
                self.declined = false;
                Poll::Ready(Ok(Bytes::from(piece)))
            }
            Poll::Ready(Err(error)) => Poll::Ready(Err(error)),
            Poll::Pending => Poll::Pending,
        })
    }
}

impl ReadRanges for Formed {
    fn poll_read_ranges(
        &mut self,
        cx: &mut Context<'_>,
        buf: &mut [u8],
        data: &mut Vec<std::ops::Range<usize>>,
    ) -> Poll<io::Result<usize>> {
        count(&self.calls.ranges);
        let records = buf.len() / (HEADER + PIECE);
        assert!(
            records > 0,
            "a buffer of {} bytes holds no record",
            buf.len()
        );
        let mut plain = vec![0; records * PIECE];
        let mut read = ReadBuf::new(&mut plain);
        ready!(Pin::new(&mut self.io).poll_read(cx, &mut read))?;
        let mut at = 0;
        for piece in read.filled().chunks(PIECE) {
            buf[at..at + HEADER].fill(0xee);
            at += HEADER;
            buf[at..at + piece.len()].copy_from_slice(piece);
            data.push(at..at + piece.len());
            at += piece.len();
        }
        Poll::Ready(Ok(at))
    }
}

impl WriteOwned for Formed {
    fn headroom(&self) -> usize {
        HEADROOM
    }

    fn poll_write_owned(
        &mut self,
        cx: &mut Context<'_>,
        buf: &mut Option<Buf>,
    ) -> Poll<io::Result<()>> {
        ready!(self.poll_room(cx))?;
        let buf = buf.take().expect("a buffer to write");
        assert!(
            buf.headroom() >= HEADROOM,
            "a buffer taken whole has {} bytes of room",
            buf.headroom()
        );
        count(&self.calls.owned);
        self.take(&buf, cx);
        Poll::Ready(Ok(()))
    }

    fn write_from(&mut self) -> Option<&mut dyn WriteFrom> {
        match self.writes {
            Writes::Owned { fill: true } => Some(self),
            _ => None,
        }
    }
}

impl WriteRecords for Formed {
    fn record_room(&mut self) -> RecordRoom {
        RecordRoom {
            head: HEADER,
            max: PIECE,
            tail: 0,
            count: 4,
        }
    }

    fn poll_write_records(
        &mut self,
        cx: &mut Context<'_>,
        buf: &mut Option<Buf>,
        records: &[std::ops::Range<usize>],
    ) -> Poll<io::Result<()>> {
        ready!(self.poll_room(cx))?;
        let buf = buf.take().expect("a buffer to write");
        count(&self.calls.records);
        for record in records {
            self.take(&buf[record.clone()], cx);
        }
        Poll::Ready(Ok(()))
    }

    fn write_from(&mut self) -> Option<&mut dyn WriteFrom> {
        match self.writes {
            Writes::Records { fill: true } => Some(self),
            _ => None,
        }
    }
}

impl WriteFrom for Formed {
    fn poll_write_from(
        &mut self,
        cx: &mut Context<'_>,
        read: &mut dyn ReadInto,
    ) -> Poll<io::Result<Option<usize>>> {
        ready!(self.poll_room(cx))?;
        let mut own = [0u8; 4 * PIECE];
        let read = loop {
            match read.poll_read_ready(cx) {
                Poll::Ready(ready) => ready?,
                Poll::Pending => return Poll::Ready(Ok(None)),
            }
            let (first, second) = own.split_at_mut(PIECE);
            match read.read_into(&mut [io::IoSliceMut::new(first), io::IoSliceMut::new(second)]) {
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => continue,
                read => break read?,
            }
        };
        count(&self.calls.fills);
        self.take(&own[..read], cx);
        Poll::Ready(Ok(Some(read)))
    }
}

struct Raw {
    tcp: TcpStream,
    calls: Arc<Calls>,
}

impl AsyncRead for Raw {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        count(&this.calls.reads);
        Pin::new(&mut this.tcp).poll_read(cx, buf)
    }
}

impl AsyncWrite for Raw {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        count(&this.calls.writes);
        Pin::new(&mut this.tcp).poll_write(cx, data)
    }

    fn poll_write_vectored(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        count(&this.calls.vectored);
        Pin::new(&mut this.tcp).poll_write_vectored(cx, bufs)
    }

    fn is_write_vectored(&self) -> bool {
        true
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().tcp).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().tcp).poll_shutdown(cx)
    }
}

impl Splice for Raw {
    fn read_form(&mut self) -> ReadForm<'_> {
        ReadForm::Raw(Side::Tcp(&self.tcp))
    }

    fn write_form(&mut self) -> WriteForm<'_> {
        WriteForm::Raw(Side::Tcp(&self.tcp))
    }

    fn take_read_pending(&mut self) -> Vec<u8> {
        Vec::new()
    }

    fn take_write_head(&mut self) -> Vec<u8> {
        Vec::new()
    }

    fn put_back(&mut self, _data: Vec<u8>) {
        unimplemented!("nothing is sniffed from a fake stream")
    }
}
