//! HTTP/1.1 over a stream, as the download client and the lower version of an HTTP/2 client
//! speak it: one request and its response head, then a body framed by `Content-Length`, by
//! chunked coding, or by the end of the connection.

use crate::error::Error;
use ours_wire::chunked::{Chunked, Next};
use std::io;
use std::pin::Pin;
use std::task::{Context, Poll, ready};
use tokio::io::{
    AsyncBufRead, AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, BufReader, ReadBuf,
};

/// How long the status line and the headers may be.
pub const MAX_HEAD: u64 = 1 << 20;

/// A response head.
#[derive(Debug)]
pub struct Head {
    pub status: u16,
    /// The status line after the code, as Go's `Response.Status` has it: `404 Not Found`.
    pub status_text: String,
    pub headers: Vec<(String, Vec<u8>)>,
}

impl Head {
    /// The first value of a header, named in any case.
    pub fn header(&self, name: &str) -> Option<&[u8]> {
        self.values(name).next()
    }

    fn values(&self, name: &str) -> impl Iterator<Item = &[u8]> {
        self.headers
            .iter()
            .filter(move |(key, _)| key.eq_ignore_ascii_case(name))
            .map(|(_, value)| value.as_slice())
    }
}

/// Reads a response head.
pub async fn read_head(reader: &mut (impl AsyncBufRead + Unpin)) -> Result<Head, Error> {
    let mut head = reader.take(MAX_HEAD);
    let mut field = Vec::new();
    read_line(&mut head, &mut field).await?;
    let line = String::from_utf8_lossy(&field).into_owned();
    let mut parts = line.splitn(3, ' ');
    let (version, code) = (
        parts.next().unwrap_or_default(),
        parts.next().unwrap_or_default(),
    );
    let codings = version != "HTTP/1.0";
    if !version.starts_with("HTTP/1.") {
        return Err(Error::Failed(format!("malformed HTTP response {line:?}")));
    }
    let status: u16 = code
        .parse()
        .map_err(|_| Error::Failed(format!("malformed HTTP status code {code:?}")))?;
    let status_text = line
        .split_once(' ')
        .map_or(String::new(), |(_, text)| text.to_string());
    let mut headers = Vec::new();
    loop {
        read_line(&mut head, &mut field).await?;
        if field.is_empty() {
            break;
        }
        ours_wire::field::push(&mut headers, &field).map_err(Error::Failed)?;
    }
    if !codings {
        // As Go: HTTP/1.0 has no transfer codings, whatever its head says.
        headers.retain(|(name, _)| !name.eq_ignore_ascii_case("Transfer-Encoding"));
    }
    Ok(Head {
        status,
        status_text,
        headers,
    })
}

/// Reads the body the head frames, in full, bounded by `max`: the test path, and what a caller
/// that has no use for the stream would do. A `101` or a `CONNECT`'s `200` has none, its stream
/// carrying on as the body itself.
#[cfg(test)]
pub async fn read_body<U: AsyncRead + Unpin>(
    reader: BufReader<U>,
    head: &Head,
    max: u64,
) -> Result<Vec<u8>, Error> {
    let mut body = Body::new(reader, head, max)?;
    let mut out = Vec::new();
    tokio::io::AsyncReadExt::read_to_end(&mut body, &mut out)
        .await
        .map_err(|error| Error::Failed(error.to_string()))?;
    Ok(out)
}

/// What frames the rest of the stream.
enum Framing {
    /// `Content-Length` bytes to go.
    Length(u64),
    /// Chunked coding.
    Chunked(Chunked),
    /// Until the connection ends.
    Close,
    /// Nothing left.
    Done,
}

/// The body of an HTTP/1.1 response as it arrives: a reader over the connection and the framing
/// the head gave it, so a large body is not collected before the caller sees it. `max` bounds
/// the whole body, so a hostile `Content-Length` or chunk size cannot choose the allocation.
pub struct Body<R> {
    reader: BufReader<R>,
    framing: Framing,
    max: u64,
    /// How many body bytes have been returned so far.
    read: u64,
}

impl<R: AsyncRead + Unpin> Body<R> {
    pub fn empty(reader: BufReader<R>, max: u64) -> Body<R> {
        Body {
            reader,
            framing: Framing::Done,
            max,
            read: 0,
        }
    }

    pub fn new(reader: BufReader<R>, head: &Head, max: u64) -> Result<Body<R>, Error> {
        let framing = framing(head, max)?;
        Ok(Body {
            reader,
            framing,
            max,
            read: 0,
        })
    }
}

/// Go's `transfer.go`: one coding, and that `chunked`, which overrides a length; lengths that
/// differ or carry a sign are refused, whatever frames the body.
fn framing(head: &Head, max: u64) -> Result<Framing, Error> {
    let codings: Vec<_> = head
        .values("Transfer-Encoding")
        .map(String::from_utf8_lossy)
        .collect();
    let chunked = match &codings[..] {
        [] => false,
        [coding] if coding.eq_ignore_ascii_case("chunked") => true,
        [coding] => {
            return Err(Error::Failed(format!(
                "unsupported transfer encoding: {coding:?}"
            )));
        }
        _ => {
            return Err(Error::Failed(format!(
                "too many transfer encodings: {codings:?}"
            )));
        }
    };
    let length = head.header("Content-Length").map(|value| {
        let text = String::from_utf8_lossy(value);
        text.parse::<u64>()
            .ok()
            .filter(|&length| length <= i64::MAX as u64 && !text.starts_with('+'))
            .filter(|_| head.values("Content-Length").all(|v| v == value))
            .ok_or_else(|| Error::Failed(format!("bad Content-Length {text:?}")))
    });
    let length = length.transpose()?;
    if matches!(head.status, 100..=199 | 204 | 304) {
        return Ok(Framing::Done);
    }
    if chunked {
        return Ok(Framing::Chunked(Chunked::default()));
    }
    let Some(length) = length else {
        return Ok(Framing::Close);
    };
    if length > max {
        return Err(Error::Failed(format!(
            "response body of {length} bytes exceeds the {max}-byte limit"
        )));
    }
    Ok(Framing::Length(length))
}

fn invalid(text: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, text.into())
}

impl<R: AsyncRead + Unpin> AsyncRead for Body<R> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        let eof = || io::Error::new(io::ErrorKind::UnexpectedEof, "unexpected EOF");
        let over = |max| invalid(format!("response body exceeds the {max}-byte limit"));
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        let left = loop {
            match &mut this.framing {
                Framing::Done | Framing::Length(0) => return Poll::Ready(Ok(())),
                Framing::Length(left) => break *left,
                Framing::Close => break u64::MAX,
                Framing::Chunked(chunked) => match chunked.next() {
                    Next::End => return Poll::Ready(Ok(())),
                    // `read` never exceeds `max`; adding a size the peer chose could overflow.
                    Next::Data(left) if left > this.max - this.read => {
                        return Poll::Ready(Err(over(this.max)));
                    }
                    Next::Data(left) => break left,
                    Next::Framing => {
                        let input = ready!(Pin::new(&mut this.reader).poll_fill_buf(cx))?;
                        if input.is_empty() {
                            return Poll::Ready(Err(eof()));
                        }
                        let used = chunked.feed(input).map_err(invalid)?;
                        Pin::new(&mut this.reader).consume(used);
                    }
                },
            }
        };
        let want = left.min(buf.remaining() as u64) as usize;
        let mut part = ReadBuf::new(buf.initialize_unfilled_to(want));
        ready!(Pin::new(&mut this.reader).poll_read(cx, &mut part))?;
        let n = part.filled().len();
        match &mut this.framing {
            Framing::Close if n == 0 => this.framing = Framing::Done,
            Framing::Close if n as u64 > this.max - this.read => {
                return Poll::Ready(Err(over(this.max)));
            }
            _ if n == 0 => return Poll::Ready(Err(eof())),
            Framing::Length(left) => *left -= n as u64,
            Framing::Chunked(chunked) => chunked.took(n as u64),
            Framing::Close | Framing::Done => {}
        }
        this.read += n as u64;
        buf.advance(n);
        Poll::Ready(Ok(()))
    }
}

/// A line without its line ending; an error at the end of the stream.
pub async fn read_line(
    reader: &mut (impl AsyncBufRead + Unpin),
    line: &mut Vec<u8>,
) -> Result<(), Error> {
    line.clear();
    if reader
        .read_until(b'\n', line)
        .await
        .map_err(|error| Error::Failed(error.to_string()))?
        == 0
    {
        return Err(Error::Failed("unexpected EOF".to_string()));
    }
    if line.pop() != Some(b'\n') {
        return Err(Error::Failed("header too long or cut short".to_string()));
    }
    line.pop_if(|byte| *byte == b'\r');
    Ok(())
}

impl<R: AsyncRead + Unpin> AsyncWrite for Body<R> {
    fn poll_write(
        self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        _data: &[u8],
    ) -> Poll<io::Result<usize>> {
        Poll::Ready(Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "a response body is read-only",
        )))
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncWriteExt, duplex};
    async fn response(text: &str) -> Result<(Head, Vec<u8>), Error> {
        let (mut near, far) = duplex(4096);
        near.write_all(text.as_bytes()).await.unwrap();
        near.shutdown().await.unwrap();
        let mut reader = BufReader::new(far);
        let head = read_head(&mut reader).await?;
        let body = read_body(reader, &head, 1 << 20).await?;
        Ok((head, body))
    }

    #[tokio::test]
    async fn bodies_are_framed_either_way() {
        let (head, body) =
            response("HTTP/1.1 200 OK\r\nContent-Length: 5\r\nETag: \"v1\"\r\n\r\nhello")
                .await
                .unwrap();
        assert_eq!(
            (head.status, &*body, head.header("etag")),
            (200, &b"hello"[..], Some(&b"\"v1\""[..]))
        );
        let (_, body) = response(
            "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5;ext=1\r\nhello\r\n6\r\n world\r\n0\r\nX: y\r\n\r\n",
        )
        .await
        .unwrap();
        assert_eq!(body, b"hello world");
        let (head, body) = response("HTTP/1.0 200 OK\r\n\r\nuntil the end")
            .await
            .unwrap();
        assert_eq!(
            (head.status_text.as_str(), &*body),
            ("200 OK", &b"until the end"[..])
        );
        for (headers, expected) in [
            ("chunked\r\n", "5\r\nhello"),
            ("chunked\r\nContent-Length: 4\r\n", "5\r\nh"),
            ("identity\r\n", "5\r\nhello"),
            ("gzip, chunked\r\nContent-Length: 4\r\n", "5\r\nh"),
        ] {
            let (_, body) = response(&format!(
                "HTTP/1.0 200 OK\r\nTransfer-Encoding: {headers}\r\n5\r\nhello"
            ))
            .await
            .unwrap();
            assert_eq!(body, expected.as_bytes(), "{headers:?}");
        }
        let (head, body) = response("HTTP/1.1 304 Not Modified\r\nETag: \"v1\"\r\n\r\n")
            .await
            .unwrap();
        assert_eq!((head.status, body.len()), (304, 0));
    }

    #[tokio::test]
    async fn broken_responses_fail() {
        assert_eq!(
            response("garbage\r\n\r\n").await.unwrap_err().message(),
            "malformed HTTP response \"garbage\""
        );
        assert_eq!(
            response("HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\nshort")
                .await
                .unwrap_err()
                .message(),
            "unexpected EOF"
        );
        assert_eq!(
            response("HTTP/1.1 200 OK\r\nContent-Length: x\r\n\r\n")
                .await
                .unwrap_err()
                .message(),
            "bad Content-Length \"x\""
        );
    }

    /// As Go's `ReadResponse` and its body refuse them.
    #[tokio::test]
    async fn ambiguous_framing_is_refused() {
        for (rest, error) in [
            (
                "Content-Length: +5\r\n\r\nhello",
                "bad Content-Length \"+5\"",
            ),
            (
                "Content-Length: 5\r\nContent-Length: 6\r\n\r\nhello",
                "bad Content-Length \"5\"",
            ),
            (
                "Transfer-Encoding: gzip, chunked\r\n\r\n0\r\n\r\n",
                "unsupported transfer encoding: \"gzip, chunked\"",
            ),
            (
                "Transfer-Encoding: chunked\r\nTransfer-Encoding: gzip\r\n\r\n0\r\n\r\n",
                "too many transfer encodings: [\"chunked\", \"gzip\"]",
            ),
            (
                "Transfer-Encoding: chunked\r\nContent-Length: +5\r\n\r\n0\r\n\r\n",
                "bad Content-Length \"+5\"",
            ),
            (
                "Transfer-Encoding: chunked\r\nContent-Length: 5\r\nContent-Length: 6\r\n\r\n0\r\n\r\n",
                "bad Content-Length \"5\"",
            ),
            (
                "Transfer-Encoding: chunked\r\n\r\n+5\r\nhello\r\n0\r\n\r\n",
                "invalid byte in chunk length",
            ),
            (
                "Transfer-Encoding: chunked\r\n\r\n5\r\nhello\n0\r\n\r\n",
                "malformed chunked encoding",
            ),
        ] {
            let got = response(&format!("HTTP/1.1 200 OK\r\n{rest}")).await;
            assert_eq!(got.unwrap_err().message(), error, "{rest:?}");
        }
        let no_body = "HTTP/1.1 204 No Content\r\nContent-Length: +5\r\n\r\n";
        assert_eq!(
            response(no_body).await.unwrap_err().message(),
            "bad Content-Length \"+5\""
        );
        let (_, body) = response(
            "HTTP/1.1 200 OK\r\nContent-Length: 9\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n",
        )
        .await
        .unwrap();
        assert_eq!(body, b"hello");
    }

    /// As Go's `ReadResponse` reads them, a field with a space before its colon frames nothing.
    #[tokio::test]
    async fn field_lines_are_read_as_go_reads_them() {
        for (field, expected) in [
            ("Transfer-Encoding : chunked", Some("5\r\nhello")),
            ("Content-Length : 3", Some("5\r\nhello")),
            ("X: a\r\n Content-Length: 3", Some("5\r\nhello")),
            ("Content-Length:\r\n 3", Some("5\r\n")),
            ("Transfer-Encoding: \x0bchunked", None),
            ("Content-Length: 3\x0c", None),
            (" Content-Length: 3", None),
            ("Content-Length\t: 3", None),
        ] {
            let got = response(&format!("HTTP/1.1 200 OK\r\n{field}\r\n\r\n5\r\nhello")).await;
            let body = got.ok().map(|(_, body)| String::from_utf8(body).unwrap());
            assert_eq!(body.as_deref(), expected, "{field:?}");
        }
    }

    #[tokio::test]
    async fn field_values_are_bytes() {
        let wire = b"HTTP/1.1 200 \xe9t\xe9\r\nX: \xe9\r\nY: \xc3\xa9\r\n\r\nok";
        let mut reader = BufReader::new(&wire[..]);
        let head = read_head(&mut reader).await.unwrap();
        assert_eq!(head.header("x"), Some(&b"\xe9"[..]));
        assert_eq!(head.header("y"), Some("é".as_bytes()));
        let wire = b"HTTP/1.1 200 OK\r\nContent-Length: 2\xa0\r\n\r\nok";
        let head = read_head(&mut &wire[..]).await.unwrap();
        assert!(framing(&head, 9).is_err());
    }

    /// Every read of the connection cut to `step` bytes gives the same body.
    #[tokio::test]
    async fn a_chunked_body_is_read_whatever_the_reads_cut() {
        let wire = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5;a=b\r\nhello\r\n6 \r\n world\r\n0\r\nA: b\r\n\r\n";
        for step in 1..=wire.len() {
            let (mut near, far) = duplex(step);
            let write = async {
                near.write_all(wire).await.unwrap();
                near.shutdown().await.unwrap();
            };
            let read = async {
                let mut reader = BufReader::with_capacity(step, far);
                let head = read_head(&mut reader).await.unwrap();
                read_body(reader, &head, 11).await.unwrap()
            };
            let (body, ()) = tokio::join!(read, write);
            assert_eq!(body, b"hello world", "step {step}");
        }
    }

    #[tokio::test]
    async fn bodies_are_bounded() {
        let error = response("HTTP/1.1 200 OK\r\nContent-Length: 1048577\r\n\r\n")
            .await
            .unwrap_err();
        assert_eq!(
            error.message(),
            "response body of 1048577 bytes exceeds the 1048576-byte limit"
        );
        let error = response("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n100001\r\n")
            .await
            .unwrap_err();
        assert_eq!(
            error.message(),
            "response body exceeds the 1048576-byte limit"
        );
    }

    /// Neither a head nor a body without a length may grow for as long as the server sends.
    #[tokio::test]
    async fn heads_and_bodies_without_a_length_are_bounded() {
        let head = |fill: usize| {
            let mut wire = b"HTTP/1.1 200 OK\r\n".to_vec();
            while wire.len() < fill {
                wire.extend_from_slice(b"X: ");
                wire.resize(wire.len() + 1000, b'x');
                wire.extend_from_slice(b"\r\n");
            }
            wire.extend_from_slice(b"\r\n");
            wire
        };
        let max = MAX_HEAD as usize;
        assert!(read_head(&mut &head(max / 2)[..]).await.is_ok());
        let error = read_head(&mut &head(max)[..]).await.unwrap_err();
        assert_eq!(error.message(), "header too long or cut short");

        for (len, fits) in [(1000, true), (1001, false)] {
            let wire = [b"HTTP/1.1 200 OK\r\n\r\n", &vec![b'x'; len][..]].concat();
            let mut reader = BufReader::new(&wire[..]);
            let head = read_head(&mut reader).await.unwrap();
            let body = read_body(reader, &head, 1000).await;
            match fits {
                true => assert_eq!(body.unwrap().len(), len),
                false => assert_eq!(
                    body.unwrap_err().message(),
                    "response body exceeds the 1000-byte limit"
                ),
            }
        }
    }

    /// The body is a stream: the first chunk arrives before the rest is written, so a caller that
    /// keeps the connection open can read as it goes instead of waiting for the end.
    #[tokio::test]
    async fn a_body_arrives_before_the_connection_ends() {
        let (mut near, far) = duplex(4096);
        near.write_all(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n")
            .await
            .unwrap();
        let mut reader = BufReader::new(far);
        let head = read_head(&mut reader).await.unwrap();
        let mut body = Body::new(reader, &head, 1 << 20).unwrap();
        let mut first = [0u8; 5];
        tokio::time::timeout(
            std::time::Duration::from_secs(1),
            body.read_exact(&mut first),
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(&first, b"hello");
        near.write_all(b"6\r\n world\r\n0\r\n\r\n").await.unwrap();
        let mut rest = Vec::new();
        body.read_to_end(&mut rest).await.unwrap();
        assert_eq!(rest, b" world");
    }

    /// Writes `head` and `before`, reads the head and `take` body bytes, and asserts the next
    /// body read parks — a framing line cut in two, as a TCP read boundary makes it — before
    /// writing `after` and reading the whole body.
    async fn split_body(
        head: &[u8],
        before: &[u8],
        after: &[u8],
        take: usize,
        limit: u64,
    ) -> Vec<u8> {
        let (mut near, far) = duplex(4096);
        let mut prefix = head.to_vec();
        prefix.extend_from_slice(before);
        near.write_all(&prefix).await.unwrap();
        let mut reader = BufReader::new(far);
        let head = read_head(&mut reader).await.unwrap();
        let mut body = Body::new(reader, &head, limit).unwrap();
        let mut bytes = vec![0u8; take];
        body.read_exact(&mut bytes).await.unwrap();
        let mut byte = [0u8; 1];
        let parked =
            tokio::time::timeout(std::time::Duration::from_millis(50), body.read(&mut byte)).await;
        assert!(
            parked.is_err(),
            "the body did not wait for the rest of the split line"
        );
        near.write_all(after).await.unwrap();
        body.read_to_end(&mut bytes).await.unwrap();
        bytes
    }

    const CHUNKED: &[u8] = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n";

    /// A chunk-size line cut across two reads is resumed, not restarted: `"1"` then `"0"` is
    /// sixteen bytes, not a zero-size chunk.
    #[tokio::test]
    async fn a_chunk_size_split_across_reads_is_read_whole() {
        let body = split_body(
            CHUNKED,
            b"5\r\nhello\r\n1",
            b"0\r\n0123456789abcdef\r\n0\r\n\r\n",
            5,
            1 << 20,
        )
        .await;
        assert_eq!(body, b"hello0123456789abcdef");
    }

    /// The CRLF after a chunk's data may be cut too: a byte that arrived before the split must
    /// stay in the line, so it cannot pass for the line ending on its own.
    #[tokio::test]
    async fn a_chunk_ending_split_across_reads_keeps_what_arrived_first() {
        let (mut near, far) = duplex(4096);
        near.write_all(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r")
            .await
            .unwrap();
        let mut reader = BufReader::new(far);
        let head = read_head(&mut reader).await.unwrap();
        let mut body = Body::new(reader, &head, 1 << 20).unwrap();
        let mut first = [0u8; 5];
        body.read_exact(&mut first).await.unwrap();
        let mut byte = [0u8; 1];
        let parked =
            tokio::time::timeout(std::time::Duration::from_millis(50), body.read(&mut byte)).await;
        assert!(
            parked.is_err(),
            "the body did not wait for the rest of the chunk ending"
        );
        near.write_all(b"\r\n6\r\n world\r\n0\r\n\r\n")
            .await
            .unwrap();
        let mut rest = Vec::new();
        let error = body.read_to_end(&mut rest).await.unwrap_err();
        assert_eq!(
            error.to_string(),
            "malformed chunked encoding",
            "{:?}",
            String::from_utf8_lossy(&rest)
        );
    }

    /// A chunk size is compared with the remaining allowance rather than added to what was read:
    /// `u64::MAX` would otherwise overflow in debug and wrap in release.
    #[tokio::test]
    async fn an_overflowing_chunk_size_is_refused() {
        let (mut near, far) = duplex(4096);
        near.write_all(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\nffffffffffffffff\r\n")
            .await
            .unwrap();
        let mut reader = BufReader::new(far);
        let head = read_head(&mut reader).await.unwrap();
        let mut body = Body::new(reader, &head, 1000).unwrap();
        let error = body.read_to_end(&mut Vec::new()).await.unwrap_err();
        assert_eq!(
            error.to_string(),
            "response body exceeds the 1000-byte limit"
        );
    }
}
