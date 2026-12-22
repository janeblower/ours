//! Version 2 (`v2_hash.go`, `v2_conn.go`, `v2_client.go`): the client proves itself with a hash
//! of what the server sent during the handshake, and data travels as application data records.

use std::collections::VecDeque;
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
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, ReadBuf};

use crate::frame::{APPLICATION_DATA, HEADER, HmacSha1, hmac, invalid, sum};

const RECORD: usize = 16384;
/// Ends of the handshake server's last records a client may have hashed up to.
const SUMS: usize = 16;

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
    record: Vec<u8>,
}

impl<S: AsyncRead + AsyncWrite + Unpin> Leftover<S> {
    /// Whether what was read, whole records, is the handshake server's.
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
    let (mut io, mut read) = {
        let mut lent = lock(&lent);
        (lent.io.take().expect("taken back once"), lent.read)
    };
    // The server knows the sum at the end of a record, wherever the network cut it. sing-box's knows
    // only those at the ends of its last two writes, so what came along with that end counts too.
    let mut records = Vec::new();
    while !read.between_records() {
        let at = records.len();
        records.reserve(RECORD);
        if io.read_buf(&mut records).await? == 0 {
            return Err(io::ErrorKind::UnexpectedEof.into());
        }
        read.advance(&records[at..]);
    }
    let (io, sum) = io.finish();
    let mut leftover = Leftover {
        tls,
        lent,
        read,
        record: records,
    };
    if !leftover.record.is_empty() && !leftover.opens() {
        return Err(invalid("a broken TLS record"));
    }
    let mut stream = ShadowStream::new(io, Vec::new(), Vec::new());
    stream.prefix = Some(sum);
    stream.leftover = Some(leftover);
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
            if self.rest_at == self.rest.len() {
                self.rest = Vec::new();
            }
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
            if this.first_at == this.first.len() {
                this.first = Vec::new();
            }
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

/// A server's hash of what it relayed to the client: the sum now and those at the ends of the
/// last records. A client has the sum of where its handshake ended, and the handshake server may
/// have sent more before the client's first data.
pub struct Relayed {
    hmac: HmacSha1,
    read: Position,
    records: VecDeque<[u8; 8]>,
    any: bool,
}

impl Relayed {
    pub fn new(password: &str) -> Self {
        Relayed {
            hmac: hmac(password),
            read: Position::default(),
            records: VecDeque::with_capacity(SUMS),
            any: false,
        }
    }

    pub fn write(&mut self, mut data: &[u8]) {
        self.any |= !data.is_empty();
        while !data.is_empty() {
            let (piece, rest) = data.split_at(self.read.wanted().min(data.len()));
            data = rest;
            self.hmac.update(piece);
            self.read.advance(piece);
            if self.read.between_records() {
                if self.records.len() == SUMS {
                    self.records.pop_front();
                }
                self.records.push_back(sum::<8>(&self.hmac));
            }
        }
    }

    pub fn matches(&self, prefix: &[u8]) -> bool {
        // All are compared whatever the first gives, so the time says nothing of any.
        let known = self
            .records
            .iter()
            .fold(prefix.ct_eq(&sum::<8>(&self.hmac)), |known, sum| {
                known | prefix.ct_eq(sum)
            });
        self.any && bool::from(known)
    }

    /// How much of the record being relayed the client whose `prefix` matched has yet to get. One
    /// that hashed all there is has taken the record's start for the handshake's, and reads on
    /// from there.
    pub(crate) fn owed(&self, prefix: &[u8]) -> usize {
        if self.read.between_records() || bool::from(prefix.ct_eq(&sum::<8>(&self.hmac))) {
            0
        } else {
            self.read.wanted()
        }
    }
}

#[cfg(test)]
mod tests {
    use ours_api::BoxFuture;
    use ours_api::tls::{Inner, Secured};
    use tokio::io::AsyncWriteExt;
    use tokio::net::TcpStream;

    use super::*;

    fn record(length: usize) -> Vec<u8> {
        let mut record = vec![APPLICATION_DATA, 3, 3];
        record.extend_from_slice(&(length as u16).to_be_bytes());
        record.resize(HEADER + length, 7);
        record
    }

    /// The sum of a client that read `data` in its handshake.
    fn proof(data: &[u8]) -> [u8; 8] {
        let mut hmac = hmac("secret");
        hmac.update(data);
        sum::<8>(&hmac)
    }

    #[test]
    fn a_client_is_known_by_the_end_of_any_late_record() {
        let records: Vec<Vec<u8>> = (0..SUMS + 1).map(|index| record(index * 3)).collect();
        let sent = records.concat();
        for chunk in [1, 7, sent.len()] {
            let mut relayed = Relayed::new("secret");
            assert!(!relayed.matches(&proof(&[])), "nothing was relayed");
            sent.chunks(chunk).for_each(|chunk| relayed.write(chunk));
            let mut end = 0;
            for (index, record) in records.iter().enumerate() {
                end += record.len();
                assert_eq!(
                    relayed.matches(&proof(&sent[..end])),
                    index > 0,
                    "chunks of {chunk}, record {index}"
                );
            }
            assert!(!relayed.matches(&proof(&sent[..end - 1])));
            assert!(!relayed.matches(&[0; 8]));
        }
    }

    #[test]
    fn a_client_is_owed_the_rest_of_a_record_it_has_not_read() {
        let (first, second) = (record(3), record(100));
        let mut relayed = Relayed::new("secret");
        relayed.write(&first);
        relayed.write(&second[..40]);
        assert_eq!(relayed.owed(&proof(&first)), second.len() - 40);
        let all = [&first[..], &second[..40]].concat();
        assert!(relayed.matches(&proof(&all)));
        assert_eq!(relayed.owed(&proof(&all)), 0);
        relayed.write(&second[40..]);
        assert_eq!(relayed.owed(&proof(&first)), 0);
    }

    /// A TLS client whose handshake ends with this many bytes read.
    struct Reads(usize);

    impl TlsClient for Reads {
        fn connect(&self, mut stream: Stream) -> BoxFuture<'_, io::Result<Stream>> {
            Box::pin(async move {
                stream.read_exact(&mut vec![0; self.0]).await?;
                Ok(stream)
            })
        }

        fn secure<'a>(
            &'a self,
            _: Stream,
            _: Option<&'a str>,
        ) -> BoxFuture<'a, io::Result<Secured>> {
            unimplemented!()
        }

        fn connect_tcp(&self, _: TcpStream, _: bool) -> BoxFuture<'_, io::Result<Stream>> {
            unimplemented!()
        }

        fn connect_inner(&self, _: Box<dyn Inner>) -> BoxFuture<'_, io::Result<Box<dyn Inner>>> {
            unimplemented!()
        }

        fn kernel(&self) -> (bool, bool) {
            (false, false)
        }
    }

    /// The reference's server knows a client by the sum at the end of its last write or of the one
    /// before, wherever in a record those are.
    #[tokio::test]
    async fn a_cut_record_is_read_with_what_came_along() {
        let sent = [record(3), record(100), record(50)].concat();
        let (cut, end) = (40, sent.len() - record(50).len());
        let client = Reads(cut);
        for (second, expected) in [
            (sent.len(), sent.len()),
            (end, end),
            (sent.len() - 20, sent.len()),
        ] {
            let (mut server, io) = tokio::io::duplex(1024);
            server.write_all(&sent[..cut]).await.unwrap();
            let connecting = connect(&client, io, "secret");
            let writing = async {
                for piece in [&sent[cut..second], &sent[second..expected]] {
                    tokio::task::yield_now().await;
                    server.write_all(piece).await.unwrap();
                }
            };
            let (stream, ()) = tokio::join!(connecting, writing);
            assert_eq!(
                stream.unwrap().prefix,
                Some(proof(&sent[..expected])),
                "the second write ends at {second}"
            );
        }
    }

    #[tokio::test]
    async fn what_was_read_before_is_let_go_once_delivered() {
        let (first, rest) = (vec![1; 9000], record(9000));
        let mut stream = ShadowStream::new(tokio::io::empty(), rest, first);
        let mut got = Vec::new();
        stream.read_to_end(&mut got).await.unwrap();
        assert_eq!(got.len(), 18000);
        assert_eq!((stream.first.capacity(), stream.rest.capacity()), (0, 0));
    }
}
