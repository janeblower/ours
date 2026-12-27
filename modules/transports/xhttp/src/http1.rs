//! HTTP/1.1 message bodies; lengths and chunk lines are bounded independently.
use ours_api::Stream;
use ours_bufpool::Buf;
use ours_proto::http1::{Head, bad, content_length};
use ours_wire::chunked::{Chunked, Next};
use std::{
    io,
    pin::Pin,
    task::{Context, Poll, ready},
};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite};
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Framing {
    Empty,
    Length(u64),
    Chunked,
    Close,
}
/// Go's `transfer.go`: one coding, and that `chunked`, which overrides a length; HTTP/1.0 has
/// none, whatever its head says. `close` is what a head without either means.
pub fn framing(h: &Head, close: bool) -> io::Result<Framing> {
    let lengths = h.headers.get_all("content-length").iter();
    let length = content_length(lengths).map_err(|error| bad(&error))?;
    let mut words = h.first.split(' ');
    let version = words.next().filter(|word| word.starts_with("HTTP/"));
    let version = version.or(words.next_back());
    let mut codings = h.headers.get_all("transfer-encoding").iter();
    if version != Some("HTTP/1.0")
        && let Some(coding) = codings.next()
    {
        if codings.next().is_some() || !coding.as_bytes().eq_ignore_ascii_case(b"chunked") {
            return Err(bad("unsupported transfer encoding"));
        }
        return Ok(Framing::Chunked);
    }
    Ok(match length {
        Some(n) => Framing::Length(n),
        None if close => Framing::Close,
        None => Framing::Empty,
    })
}
/// A whole request or response body of at most `limit` bytes, and the connection after it.
pub async fn read_body(io: Stream, f: Framing, limit: u64) -> io::Result<(Vec<u8>, Stream)> {
    let mut data = Vec::new();
    if let Framing::Length(n) = f {
        if n > limit {
            return Err(bad("HTTP body exceeds limit"));
        }
        data.reserve(n as usize);
    }
    let mut body = server(io, f);
    (&mut body).take(limit + 1).read_to_end(&mut data).await?;
    if data.len() as u64 > limit {
        return Err(bad("HTTP body exceeds limit"));
    }
    Ok((data, body.into_io()))
}
/// The request headers are already on the wire. The response head is read on the first read,
/// independently of uploads, because an HTTP proxy may delay it until the first upload bytes.
pub fn client(io: Stream, send: bool) -> Body {
    Body::new(io, Read::Head, send)
}
/// The response head is already on the wire; the request body is read with `framing`.
pub fn server(io: Stream, framing: Framing) -> Body {
    Body::new(io, reading(framing), true)
}
fn reading(framing: Framing) -> Read {
    match framing {
        Framing::Empty => Read::Done,
        Framing::Length(n) => Read::Length(n),
        Framing::Chunked => Read::Chunked(Chunked::default()),
        Framing::Close => Read::Close,
    }
}
/// Framing bytes read at once.
const FILL: usize = 4096;
/// Largest chunk a copied write makes.
const MAX_CHUNK: usize = 16384;
/// Room in front of a buffer written whole for its chunk-size line, and behind it for the
/// chunk's end.
const HEADROOM: usize = 8;
const TAILROOM: usize = 2;
enum Read {
    Head,
    Length(u64),
    Close,
    Chunked(Chunked),
    Done,
}
/// A stream-one body in both directions over one connection, decoded and encoded in place.
/// Payload is read straight into the caller's buffer; the read and write buffers hold only
/// framing and one chunk, and are let go while the connection waits.
pub struct Body {
    io: Stream,
    read: Read,
    buffered: Vec<u8>,
    start: usize,
    send: bool,
    out: Vec<u8>,
    out_at: usize,
    /// A chunk written whole, framed in the buffer it came in.
    owned: Option<Buf>,
    finished: bool,
}
impl Body {
    fn new(io: Stream, read: Read, send: bool) -> Self {
        Self {
            io,
            read,
            buffered: Vec::new(),
            start: 0,
            send,
            out: Vec::new(),
            out_at: 0,
            owned: None,
            finished: false,
        }
    }
    /// The connection, with what was read past the body in front of it.
    pub fn into_io(self) -> Stream {
        let rest = self.buffered[self.start..].to_vec();
        ours_proto::http1::Prefixed::wrap(self.io, rest)
    }
    fn pending(&self) -> &[u8] {
        &self.buffered[self.start..]
    }
    fn consume(&mut self, n: usize) {
        self.start += n;
        if self.start == self.buffered.len() {
            self.buffered.clear();
            self.start = 0;
        }
    }
    /// Reads more framing bytes; `false` at the end of the connection.
    fn poll_fill(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<bool>> {
        let mut chunk = [0u8; FILL];
        let mut read = tokio::io::ReadBuf::new(&mut chunk);
        ready!(Pin::new(&mut self.io).poll_read(cx, &mut read))?;
        if read.filled().is_empty() {
            return Poll::Ready(Ok(false));
        }
        if self.start > 0 {
            self.buffered.drain(..self.start);
            self.start = 0;
        }
        if self.buffered.capacity() == 0 {
            self.buffered = ours_bufpool::take_vec(FILL);
        }
        self.buffered.extend_from_slice(read.filled());
        Poll::Ready(Ok(true))
    }
    /// Copies up to `limit` payload bytes, buffered ones first; `0` at the end of the connection.
    fn poll_data(
        &mut self,
        cx: &mut Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
        limit: u64,
    ) -> Poll<io::Result<usize>> {
        let want = (buf.remaining() as u64).min(limit) as usize;
        if !self.pending().is_empty() {
            let n = want.min(self.pending().len());
            buf.put_slice(&self.pending()[..n]);
            self.consume(n);
            return Poll::Ready(Ok(n));
        }
        let mut direct = tokio::io::ReadBuf::new(buf.initialize_unfilled_to(want));
        ready!(Pin::new(&mut self.io).poll_read(cx, &mut direct))?;
        let n = direct.filled().len();
        buf.advance(n);
        Poll::Ready(Ok(n))
    }
    fn poll_body(
        &mut self,
        cx: &mut Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        loop {
            let need_more = match &mut self.read {
                Read::Done | Read::Length(0) => {
                    self.read = Read::Done;
                    return Poll::Ready(Ok(()));
                }
                Read::Length(n) => {
                    let n = *n;
                    let got = ready!(self.poll_data(cx, buf, n))? as u64;
                    if got == 0 {
                        return Poll::Ready(Err(io::ErrorKind::UnexpectedEof.into()));
                    }
                    self.read = Read::Length(n - got);
                    return Poll::Ready(Ok(()));
                }
                Read::Chunked(chunked) => match chunked.next() {
                    Next::End => {
                        self.read = Read::Done;
                        return Poll::Ready(Ok(()));
                    }
                    Next::Data(n) => {
                        let mut chunked = *chunked;
                        let got = ready!(self.poll_data(cx, buf, n))? as u64;
                        if got == 0 {
                            return Poll::Ready(Err(io::ErrorKind::UnexpectedEof.into()));
                        }
                        chunked.took(got);
                        self.read = Read::Chunked(chunked);
                        return Poll::Ready(Ok(()));
                    }
                    Next::Framing => {
                        let used = chunked.feed(&self.buffered[self.start..]).map_err(bad)?;
                        let more = chunked.next() == Next::Framing;
                        self.consume(used);
                        more
                    }
                },
                Read::Close => {
                    if ready!(self.poll_data(cx, buf, u64::MAX))? == 0 {
                        self.read = Read::Done;
                    }
                    return Poll::Ready(Ok(()));
                }
                Read::Head => {
                    let search = self.pending().windows(4).position(|w| w == b"\r\n\r\n");
                    match search {
                        Some(end) if end + 4 > ours_proto::http1::MAX_HEAD => {
                            return Poll::Ready(Err(bad("HTTP head exceeds 64 KiB")));
                        }
                        Some(end) => {
                            let head = ours_proto::http1::parse_head(&self.pending()[..end + 4])?;
                            match head.status() {
                                Some(200) => {}
                                Some(status) => {
                                    return Poll::Ready(Err(
                                        ours_api::stream::ServerStatus::error(
                                            std::io::ErrorKind::InvalidData,
                                            format!("XHTTP response with status {status}"),
                                        ),
                                    ));
                                }
                                None => {
                                    return Poll::Ready(Err(bad(
                                        "XHTTP response without a status",
                                    )));
                                }
                            }
                            self.read = reading(framing(&head, true)?);
                            self.consume(end + 4);
                            false
                        }
                        None if self.pending().len() >= ours_proto::http1::MAX_HEAD => {
                            return Poll::Ready(Err(bad("HTTP head exceeds 64 KiB")));
                        }
                        None => true,
                    }
                }
            };
            if need_more && !ready!(self.poll_fill(cx))? {
                let error = if matches!(self.read, Read::Head) {
                    "EOF in HTTP head"
                } else {
                    "EOF in HTTP body"
                };
                return Poll::Ready(Err(io::Error::new(io::ErrorKind::UnexpectedEof, error)));
            }
        }
    }
    /// Ready once the peer closed the connection of a request whose body has ended.
    pub fn poll_closed(&mut self, cx: &mut Context<'_>) -> Poll<()> {
        if !matches!(self.read, Read::Done) {
            return Poll::Pending;
        }
        loop {
            let mut scratch = [0u8; 64];
            let mut read = tokio::io::ReadBuf::new(&mut scratch);
            match Pin::new(&mut self.io).poll_read(cx, &mut read) {
                Poll::Ready(Ok(())) if !read.filled().is_empty() => {}
                Poll::Ready(_) => return Poll::Ready(()),
                Poll::Pending => return Poll::Pending,
            }
        }
    }
    pub fn copy_buffer_size(&self) -> Option<usize> {
        Some(64 * 1024 - HEADROOM - TAILROOM)
    }
    pub fn write_headroom(&self) -> Option<usize> {
        self.send.then_some(HEADROOM)
    }
    /// Sends `buf` as one chunk, its framing written around the data where it lies.
    pub fn poll_write_owned(
        &mut self,
        cx: &mut Context<'_>,
        buf: &mut Option<Buf>,
    ) -> Poll<io::Result<()>> {
        if !self.send {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "XHTTP download stream is read-only",
            )));
        }
        if self.finished {
            return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
        }
        ready!(self.poll_drain(cx))?;
        let mut data = buf.take().expect("a buffer to write");
        if data.is_empty() {
            return Poll::Ready(Ok(()));
        }
        use std::io::Write;
        let mut line = [0u8; HEADROOM];
        let mut left = &mut line[..];
        let framed = write!(left, "{:x}\r\n", data.len()).is_ok() && {
            let used = HEADROOM - left.len();
            data.prepend(&line[..used]).is_ok()
        };
        if framed && data.extend_from_slice(b"\r\n").is_ok() {
            self.owned = Some(data);
        } else {
            if self.out.capacity() == 0 {
                self.out = ours_bufpool::take_vec(data.len() + 12);
            }
            if !framed {
                let _ = write!(self.out, "{:x}\r\n", data.len());
            }
            self.out.extend_from_slice(&data);
            self.out.extend_from_slice(b"\r\n");
        }
        if let Poll::Ready(Err(error)) = self.poll_drain(cx) {
            return Poll::Ready(Err(error));
        }
        Poll::Ready(Ok(()))
    }
    fn poll_drain(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if let Some(owned) = &mut self.owned {
            while !owned.is_empty() {
                let n = ready!(Pin::new(&mut self.io).poll_write(cx, owned))?;
                if n == 0 {
                    return Poll::Ready(Err(io::ErrorKind::WriteZero.into()));
                }
                owned.advance(n);
            }
            self.owned = None;
        }
        ready!(ours_api::stream::poll_drain(
            &mut self.io,
            cx,
            &mut self.out,
            &mut self.out_at
        ))?;
        Poll::Ready(Ok(()))
    }
}
impl AsyncRead for Body {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let s = self.get_mut();
        let result = s.poll_body(cx, buf);
        if result.is_pending() && s.pending().is_empty() {
            let _ = ours_bufpool::recycle_vec(std::mem::take(&mut s.buffered));
            s.start = 0;
        }
        result
    }
}
impl AsyncWrite for Body {
    fn poll_write(self: Pin<&mut Self>, cx: &mut Context<'_>, b: &[u8]) -> Poll<io::Result<usize>> {
        let s = self.get_mut();
        if !s.send {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "XHTTP download stream is read-only",
            )));
        }
        if s.finished {
            return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
        }
        ready!(s.poll_drain(cx))?;
        if b.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let n = b.len().min(MAX_CHUNK);
        if s.out.capacity() == 0 {
            s.out = ours_bufpool::take_vec(n + 12);
        }
        use std::io::Write;
        let _ = write!(s.out, "{n:x}\r\n");
        s.out.extend_from_slice(&b[..n]);
        s.out.extend_from_slice(b"\r\n");
        if let Poll::Ready(Err(error)) = s.poll_drain(cx) {
            return Poll::Ready(Err(error));
        }
        Poll::Ready(Ok(n))
    }
    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let s = self.get_mut();
        ready!(s.poll_drain(cx))?;
        let _ = ours_bufpool::recycle_vec(std::mem::take(&mut s.out));
        Pin::new(&mut s.io).poll_flush(cx)
    }
    /// Ends the upload with the last chunk; the connection stays open for the download.
    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let s = self.get_mut();
        if s.send && !s.finished {
            ready!(s.poll_drain(cx))?;
            s.out.extend_from_slice(b"0\r\n\r\n");
            s.finished = true;
        }
        ready!(s.poll_drain(cx))?;
        let _ = ours_bufpool::recycle_vec(std::mem::take(&mut s.out));
        Pin::new(&mut s.io).poll_flush(cx)
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;
    use tokio::io::AsyncWriteExt;

    async fn drip(
        mut peer: tokio::io::DuplexStream,
        bytes: Vec<u8>,
        step: usize,
    ) -> tokio::io::DuplexStream {
        for part in bytes.chunks(step) {
            peer.write_all(part).await.unwrap();
            tokio::task::yield_now().await;
        }
        peer
    }

    #[tokio::test]
    async fn client_reads_a_chunked_response_split_anywhere() {
        let payload: Vec<u8> = (0..40_000u32).map(|i| (i % 251) as u8).collect();
        for step in [1, 3, 4096] {
            let mut wire = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n".to_vec();
            for part in payload.chunks(9000) {
                wire.extend(format!("{:x};ext=1\r\n", part.len()).as_bytes());
                wire.extend(part);
                wire.extend(b"\r\n");
            }
            wire.extend(b"0\r\nX-Trailer: 1\r\n\r\n");
            let (io, peer) = tokio::io::duplex(1 << 20);
            let writer = ours_api::task::spawn(drip(peer, wire, step));
            let mut stream = client(Stream::Boxed(Box::new(io)), true);
            let mut got = Vec::new();
            stream.read_to_end(&mut got).await.unwrap();
            assert!(
                got == payload,
                "step {step}: {} bytes read, {} sent",
                got.len(),
                payload.len()
            );
            writer.await.unwrap();
        }
    }

    #[tokio::test]
    async fn client_writes_chunks_and_a_final_chunk() {
        let (io, mut peer) = tokio::io::duplex(1 << 20);
        let mut stream = client(Stream::Boxed(Box::new(io)), true);
        stream.write_all(&[7u8; 20_000]).await.unwrap();
        stream.shutdown().await.unwrap();
        drop(stream);
        let mut wire = Vec::new();
        peer.read_to_end(&mut wire).await.unwrap();
        let mut expected = b"4000\r\n".to_vec();
        expected.extend([7u8; 16384]);
        expected.extend(b"\r\ne20\r\n");
        expected.extend([7u8; 3616]);
        expected.extend(b"\r\n0\r\n\r\n");
        assert!(
            wire == expected,
            "{} bytes on the wire, {} expected",
            wire.len(),
            expected.len()
        );
    }

    #[tokio::test]
    async fn a_whole_buffer_is_framed_where_it_lies_or_copied_without_room() {
        for (case, mut buf, len) in [
            ("room", ours_bufpool::large_stream_pool().get(), 40_000),
            ("no room", Buf::new(100, 0), 100),
        ] {
            let (io, mut peer) = tokio::io::duplex(1 << 20);
            let mut body = client(Stream::Boxed(Box::new(io)), true);
            if case == "room" {
                buf.reset(body.write_headroom().unwrap());
            }
            buf.extend_from_slice(&vec![7u8; len]).unwrap();
            let mut buf = Some(buf);
            std::future::poll_fn(|cx| body.poll_write_owned(cx, &mut buf))
                .await
                .unwrap();
            body.shutdown().await.unwrap();
            drop(body);
            let mut wire = Vec::new();
            peer.read_to_end(&mut wire).await.unwrap();
            let mut expected = format!("{len:x}\r\n").into_bytes();
            expected.extend(vec![7u8; len]);
            expected.extend(b"\r\n0\r\n\r\n");
            assert!(
                wire == expected,
                "{case}: {} bytes on the wire, {} expected",
                wire.len(),
                expected.len()
            );
        }
    }

    #[tokio::test]
    async fn server_rejects_malformed_and_truncated_bodies() {
        for (case, body) in [
            ("bad delimiter", &b"3\r\nabcXY"[..]),
            ("bad size", b"zz\r\nabc\r\n"),
            ("eof in chunk", b"5\r\nab"),
            ("long line", &[b'1'; 9000][..]),
            ("signed size", b"+3\r\nabc\r\n0\r\n\r\n"),
            ("space before an extension", b"3 ;a\r\nabc\r\n0\r\n\r\n"),
            ("LF in an extension", b"3;a\nb\r\nabc\r\n0\r\n\r\n"),
            ("LF in a trailer", b"0\r\nA: b\n\r\n\r\n"),
        ] {
            let (io, mut peer) = tokio::io::duplex(1 << 16);
            peer.write_all(body).await.unwrap();
            peer.shutdown().await.unwrap();
            let mut stream = server(Stream::Boxed(Box::new(io)), Framing::Chunked);
            let mut got = Vec::new();
            assert!(
                stream.read_to_end(&mut got).await.is_err(),
                "{case}: accepted, read {got:?}"
            );
        }
    }

    #[tokio::test]
    async fn a_request_after_a_chunked_body_stays_in_the_connection() {
        let wire = b"5;a=b\r\nhello\r\n1\r\n!\r\n0\r\nA: b\r\n\r\nGET / HTTP/1.1\r\n\r\n";
        for step in 1..=wire.len() {
            let (io, peer) = tokio::io::duplex(1 << 16);
            let writer = ours_api::task::spawn(drip(peer, wire.to_vec(), step));
            let (body, mut rest) = read_body(Stream::Boxed(Box::new(io)), Framing::Chunked, 6)
                .await
                .unwrap();
            assert_eq!(body, b"hello!", "step {step}");
            drop(writer.await.unwrap());
            let mut next = Vec::new();
            rest.read_to_end(&mut next).await.unwrap();
            assert_eq!(next, b"GET / HTTP/1.1\r\n\r\n", "step {step}");
        }
    }

    #[test]
    fn heads_are_framed_as_go_frames_them() {
        const TE: &str = "Transfer-Encoding: chunked\r\n";
        for (version, headers, expected) in [
            ("1.1", "Content-Length: 5\r\n", Some(Framing::Length(5))),
            ("1.1", "Content-Length: +5\r\n", None),
            ("1.1", "Content-Length: \r\n", None),
            ("1.1", "Content-Length: 5, 5\r\n", None),
            (
                "1.1",
                "Content-Length: 5\r\nContent-Length: 5\r\n",
                Some(Framing::Length(5)),
            ),
            ("1.1", "Content-Length: 5\r\nContent-Length: 6\r\n", None),
            ("1.1", TE, Some(Framing::Chunked)),
            (
                "1.1",
                &format!("{TE}Content-Length: 5\r\n"),
                Some(Framing::Chunked),
            ),
            ("1.1", &format!("{TE}Content-Length: +5\r\n"), None),
            ("1.1", &format!("{TE}{TE}"), None),
            ("1.1", "Transfer-Encoding: gzip\r\n", None),
            ("1.0", TE, Some(Framing::Close)),
            ("1.0", "Transfer-Encoding: gzip\r\n", Some(Framing::Close)),
            (
                "1.0",
                &format!("{TE}Content-Length: 5\r\n"),
                Some(Framing::Length(5)),
            ),
        ] {
            let response = format!("HTTP/{version} 200 OK\r\n{headers}\r\n");
            let request = format!("POST / HTTP/{version}\r\n{headers}\r\n");
            for (head, close) in [(response, true), (request, false)] {
                let expected = match expected {
                    Some(Framing::Close) if !close => Some(Framing::Empty),
                    expected => expected,
                };
                let parsed = ours_proto::http1::parse_head(head.as_bytes()).unwrap();
                assert_eq!(framing(&parsed, close).ok(), expected, "{head:?}");
            }
        }
    }

    #[tokio::test]
    async fn a_non_200_response_is_an_error() {
        let (io, mut peer) = tokio::io::duplex(1024);
        peer.write_all(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n")
            .await
            .unwrap();
        let mut stream = client(Stream::Boxed(Box::new(io)), false);
        let mut byte = [0u8; 1];
        assert!(stream.read(&mut byte).await.is_err());
        assert_eq!(
            stream.write(b"x").await.unwrap_err().kind(),
            io::ErrorKind::Unsupported
        );
    }

    /// A server's head is held up to 64 KiB, whether or not it ends.
    #[tokio::test]
    async fn a_response_head_without_end_is_not_gathered() {
        let start = "HTTP/1.1 200 OK\r\nX: ";
        for (filler, end, taken) in [
            (60 * 1024, "\r\nContent-Length: 2\r\n\r\nok", true),
            (70 * 1024, "\r\nContent-Length: 2\r\n\r\nok", false),
            (1 << 20, "", false),
        ] {
            let (io, mut peer) = tokio::io::duplex(2 << 20);
            let wire = format!("{start}{}{end}", "a".repeat(filler));
            peer.write_all(wire.as_bytes()).await.unwrap();
            drop(peer);
            let mut stream = client(Stream::Boxed(Box::new(io)), false);
            let mut got = Vec::new();
            let read = stream.read_to_end(&mut got).await;
            match taken {
                true => assert_eq!((read.unwrap(), &got[..]), (2, &b"ok"[..])),
                false => assert_eq!(
                    read.unwrap_err().to_string(),
                    "HTTP head exceeds 64 KiB",
                    "{filler}"
                ),
            }
        }
    }

    #[tokio::test]
    async fn a_waiting_body_keeps_no_buffers() {
        let (io, mut peer) = tokio::io::duplex(1 << 16);
        let mut body = Body::new(
            Stream::Boxed(Box::new(io)),
            Read::Chunked(Chunked::default()),
            true,
        );
        peer.write_all(b"5\r\nhello\r\n").await.unwrap();
        let mut got = [0u8; 5];
        body.read_exact(&mut got).await.unwrap();
        assert_eq!(&got, b"hello");
        body.write_all(b"answer").await.unwrap();
        body.flush().await.unwrap();
        let mut more = [0u8; 1];
        assert!(
            tokio::time::timeout(Duration::from_millis(50), body.read(&mut more))
                .await
                .is_err()
        );
        assert_eq!((body.buffered.capacity(), body.out.capacity()), (0, 0));
        let mut wire = [0u8; 11];
        peer.read_exact(&mut wire).await.unwrap();
        assert_eq!(&wire, b"6\r\nanswer\r\n");
    }
}
