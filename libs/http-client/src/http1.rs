//! HTTP/1.1 over a stream, as the download client and the lower version of an HTTP/2 client
//! speak it: one request and its response head, then a body framed by `Content-Length`, by
//! chunked coding, or by the end of the connection.

use crate::error::Error;
use tokio::io::{AsyncBufRead, AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, BufReader};

/// How long the status line and the headers may be.
pub const MAX_HEAD: u64 = 1 << 20;

/// A response head.
#[derive(Debug)]
pub struct Head {
    pub status: u16,
    /// The status line after the code, as Go's `Response.Status` has it: `404 Not Found`.
    pub status_text: String,
    pub headers: Vec<(String, String)>,
}

impl Head {
    /// The first value of a header, named in any case.
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(key, _)| key.eq_ignore_ascii_case(name))
            .map(|(_, value)| value.as_str())
    }
}

/// Reads a response head.
pub async fn read_head(reader: &mut (impl AsyncBufRead + Unpin)) -> Result<Head, Error> {
    let mut head = reader.take(MAX_HEAD);
    let mut line = String::new();
    read_line(&mut head, &mut line).await?;
    let mut parts = line.splitn(3, ' ');
    let (version, code) = (
        parts.next().unwrap_or_default(),
        parts.next().unwrap_or_default(),
    );
    if !version.starts_with("HTTP/1.") {
        return Err(Error::Failed(format!("malformed HTTP response \"{line}\"")));
    }
    let status: u16 = code
        .parse()
        .map_err(|_| Error::Failed(format!("malformed HTTP status code \"{code}\"")))?;
    let status_text = line
        .split_once(' ')
        .map_or(String::new(), |(_, text)| text.to_string());
    let mut headers = Vec::new();
    loop {
        read_line(&mut head, &mut line).await?;
        if line.is_empty() {
            break;
        }
        let (name, value) = line
            .split_once(':')
            .ok_or_else(|| Error::Failed(format!("malformed MIME header line: {line}")))?;
        headers.push((name.trim().to_string(), value.trim().to_string()));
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
#[derive(Clone, Copy)]
enum Framing {
    /// Nothing left: a `1xx`, `204` or `304`.
    Empty,
    /// `Content-Length` bytes to go.
    Length(u64),
    /// Chunked coding.
    Chunked(ChunkState),
    /// Until the connection ends.
    Close,
    Done,
}

#[derive(Clone, Copy)]
enum ChunkState {
    /// About to read a size line.
    Size,
    /// `n` bytes of the current chunk left.
    Data(u64),
    /// The CRLF after the current chunk.
    AfterData,
    /// The trailer section, after the last chunk.
    Trailers,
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
    /// The line being read, for the chunked framing.
    line: Vec<u8>,
    /// Whether `line` holds an unfinished line whose read was interrupted by `Pending`.
    line_open: bool,
}

/// How long a chunk-size or trailer line may be, matching the head limit.
const MAX_LINE: usize = MAX_HEAD as usize;

impl<R: AsyncRead + Unpin> Body<R> {
    pub fn empty(reader: BufReader<R>, max: u64) -> Body<R> {
        Body {
            reader,
            framing: Framing::Empty,
            max,
            read: 0,
            line: Vec::new(),
            line_open: false,
        }
    }

    pub fn new(reader: BufReader<R>, head: &Head, max: u64) -> Result<Body<R>, Error> {
        let framing = framing(head, max)?;
        Ok(Body {
            reader,
            framing,
            max,
            read: 0,
            line: Vec::new(),
            line_open: false,
        })
    }
}

fn framing(head: &Head, max: u64) -> Result<Framing, Error> {
    if matches!(head.status, 100..=199 | 204 | 304) {
        return Ok(Framing::Empty);
    }
    let chunked = head
        .header("Transfer-Encoding")
        .is_some_and(|coding| coding.eq_ignore_ascii_case("chunked"));
    if chunked {
        return Ok(Framing::Chunked(ChunkState::Size));
    }
    if let Some(length) = head.header("Content-Length") {
        let length: u64 = length
            .parse()
            .map_err(|_| Error::Failed(format!("bad Content-Length \"{length}\"")))?;
        if length > max {
            return Err(Error::Failed(format!(
                "response body of {length} bytes exceeds the {max}-byte limit"
            )));
        }
        return Ok(Framing::Length(length));
    }
    Ok(Framing::Close)
}

impl<R: AsyncRead + Unpin> Body<R> {
    /// Reads one line (without its line ending) into `line`, from the reader's own buffer. A line
    /// split across reads is resumed rather than restarted: the bytes already taken stay in
    /// `line` until its ending arrives.
    fn poll_line(
        &mut self,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        if !self.line_open {
            self.line.clear();
            self.line_open = true;
        }
        loop {
            let available =
                match std::task::ready!(std::pin::Pin::new(&mut self.reader).poll_fill_buf(cx)) {
                    Ok(available) => available,
                    Err(error) => return std::task::Poll::Ready(Err(error)),
                };
            if available.is_empty() {
                return std::task::Poll::Ready(Err(std::io::Error::new(
                    std::io::ErrorKind::UnexpectedEof,
                    "unexpected EOF",
                )));
            }
            let (take, done) = match available.iter().position(|&byte| byte == b'\n') {
                Some(at) => (at + 1, true),
                None => (available.len(), false),
            };
            if self.line.len() + take > MAX_LINE {
                return std::task::Poll::Ready(Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "header too long or cut short",
                )));
            }
            self.line.extend_from_slice(&available[..take]);
            std::pin::Pin::new(&mut self.reader).consume(take);
            if done {
                if self.line.last() == Some(&b'\n') {
                    self.line.pop();
                }
                if self.line.last() == Some(&b'\r') {
                    self.line.pop();
                }
                self.line_open = false;
                return std::task::Poll::Ready(Ok(()));
            }
        }
    }

    fn poll_chunk_line(
        &mut self,
        cx: &mut std::task::Context<'_>,
        expect_empty: bool,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::task::ready!(self.poll_line(cx))?;
        if expect_empty && !self.line.is_empty() {
            return std::task::Poll::Ready(Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "malformed chunked encoding",
            )));
        }
        std::task::Poll::Ready(Ok(()))
    }
}

impl<R: AsyncRead + Unpin> AsyncRead for Body<R> {
    fn poll_read(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        let this = self.get_mut();
        loop {
            if buf.remaining() == 0 {
                return std::task::Poll::Ready(Ok(()));
            }
            match this.framing {
                Framing::Empty | Framing::Done => return std::task::Poll::Ready(Ok(())),
                Framing::Length(left) => {
                    if left == 0 {
                        this.framing = Framing::Done;
                        return std::task::Poll::Ready(Ok(()));
                    }
                    let want = buf.remaining().min(left as usize);
                    let mut temp = [0u8; 8 << 10];
                    let want = want.min(temp.len());
                    let mut read = tokio::io::ReadBuf::new(&mut temp[..want]);
                    std::task::ready!(
                        std::pin::Pin::new(&mut this.reader).poll_read(cx, &mut read)
                    )?;
                    let n = read.filled().len();
                    if n == 0 {
                        return std::task::Poll::Ready(Err(std::io::Error::new(
                            std::io::ErrorKind::UnexpectedEof,
                            "unexpected EOF",
                        )));
                    }
                    buf.put_slice(&temp[..n]);
                    this.framing = Framing::Length(left - n as u64);
                    return std::task::Poll::Ready(Ok(()));
                }
                Framing::Close => {
                    let mut temp = [0u8; 8 << 10];
                    let want = buf.remaining().min(temp.len());
                    let mut read = tokio::io::ReadBuf::new(&mut temp[..want]);
                    std::task::ready!(
                        std::pin::Pin::new(&mut this.reader).poll_read(cx, &mut read)
                    )?;
                    let n = read.filled().len();
                    if n == 0 {
                        this.framing = Framing::Done;
                        return std::task::Poll::Ready(Ok(()));
                    }
                    if this.read + n as u64 > this.max {
                        return std::task::Poll::Ready(Err(std::io::Error::new(
                            std::io::ErrorKind::InvalidData,
                            format!("response body exceeds the {}-byte limit", this.max),
                        )));
                    }
                    this.read += n as u64;
                    buf.put_slice(&temp[..n]);
                    return std::task::Poll::Ready(Ok(()));
                }
                Framing::Chunked(state) => match state {
                    ChunkState::Size => {
                        std::task::ready!(this.poll_line(cx))?;
                        let text = String::from_utf8_lossy(&this.line);
                        let size = text.split(';').next().unwrap_or_default().trim();
                        let size = u64::from_str_radix(size, 16).map_err(|_| {
                            std::io::Error::new(
                                std::io::ErrorKind::InvalidData,
                                "invalid byte in chunk length",
                            )
                        })?;
                        if size == 0 {
                            this.framing = Framing::Chunked(ChunkState::Trailers);
                        } else {
                            // `read` never exceeds `max`, so the subtraction cannot underflow;
                            // adding an attacker-chosen size first would.
                            if size > this.max.saturating_sub(this.read) {
                                return std::task::Poll::Ready(Err(std::io::Error::new(
                                    std::io::ErrorKind::InvalidData,
                                    format!("response body exceeds the {}-byte limit", this.max),
                                )));
                            }
                            this.framing = Framing::Chunked(ChunkState::Data(size));
                        }
                    }
                    ChunkState::Data(left) => {
                        let mut temp = [0u8; 8 << 10];
                        let want = buf.remaining().min(left as usize).min(temp.len());
                        let mut read = tokio::io::ReadBuf::new(&mut temp[..want]);
                        std::task::ready!(
                            std::pin::Pin::new(&mut this.reader).poll_read(cx, &mut read)
                        )?;
                        let n = read.filled().len();
                        if n == 0 {
                            return std::task::Poll::Ready(Err(std::io::Error::new(
                                std::io::ErrorKind::UnexpectedEof,
                                "unexpected EOF",
                            )));
                        }
                        this.read += n as u64;
                        buf.put_slice(&temp[..n]);
                        let left = left - n as u64;
                        this.framing = if left == 0 {
                            Framing::Chunked(ChunkState::AfterData)
                        } else {
                            Framing::Chunked(ChunkState::Data(left))
                        };
                        return std::task::Poll::Ready(Ok(()));
                    }
                    ChunkState::AfterData => {
                        std::task::ready!(this.poll_chunk_line(cx, true))?;
                        this.framing = Framing::Chunked(ChunkState::Size);
                    }
                    ChunkState::Trailers => {
                        std::task::ready!(this.poll_line(cx))?;
                        if this.line.is_empty() {
                            this.framing = Framing::Done;
                        }
                    }
                },
            }
        }
    }
}

/// A line without its line ending; an error at the end of the stream.
pub async fn read_line(
    reader: &mut (impl AsyncBufRead + Unpin),
    line: &mut String,
) -> Result<(), Error> {
    line.clear();
    if reader
        .read_line(line)
        .await
        .map_err(|error| Error::Failed(error.to_string()))?
        == 0
    {
        return Err(Error::Failed("unexpected EOF".to_string()));
    }
    if !line.ends_with('\n') {
        return Err(Error::Failed("header too long or cut short".to_string()));
    }
    let end = line.trim_end_matches(['\r', '\n']).len();
    line.truncate(end);
    Ok(())
}

impl<R: AsyncRead + Unpin> AsyncWrite for Body<R> {
    fn poll_write(
        self: std::pin::Pin<&mut Self>,
        _cx: &mut std::task::Context<'_>,
        _data: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        std::task::Poll::Ready(Err(std::io::Error::new(
            std::io::ErrorKind::Unsupported,
            "a response body is read-only",
        )))
    }

    fn poll_flush(
        self: std::pin::Pin<&mut Self>,
        _cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::task::Poll::Ready(Ok(()))
    }

    fn poll_shutdown(
        self: std::pin::Pin<&mut Self>,
        _cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::task::Poll::Ready(Ok(()))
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
            (200, &b"hello"[..], Some("\"v1\""))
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
        near.write_all(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhelloX")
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
