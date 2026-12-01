//! `obfs-local`: simple-obfs, as sing-box carries it (`transport/simple-obfs`). In `http` mode
//! the first write goes as the body of a WebSocket upgrade request and the first read skips the
//! answer's header; in `tls` mode the first write rides in a ClientHello's session ticket and the
//! rest go as application data records.

use std::io;
use std::pin::Pin;
use std::task::{Context, Poll, ready};

use base64::Engine;
use ours_api::dial::Dialer;
use ours_api::{BoxFuture, Destination, Metadata, Stream};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

use super::Args;

/// A record's payload at most, as simple-obfs writes them.
const CHUNK: usize = 16 * 1024;
/// The longest answer header an HTTP server may send before its data.
const MAX_HEADER: usize = 16 * 1024;
/// ServerHello, ChangeCipherSpec and the first record's type and version: what the client skips
/// before the first length.
const FIRST_SKIP: usize = 105;

pub(super) struct Obfs {
    tls: bool,
    host: String,
    port: u16,
    clock: ours_clock::Clock,
}

impl Obfs {
    pub(super) fn new(
        options: &Args,
        server: &Destination,
        clock: ours_clock::Clock,
    ) -> Result<Obfs, String> {
        let tls = match options.get("obfs").unwrap_or("http") {
            "http" => false,
            "tls" => true,
            mode => return Err(format!("unknown obfs mode {mode}")),
        };
        let port = match server {
            Destination::Socket(address) => address.port(),
            Destination::Domain(_, port) => *port,
        };
        Ok(Obfs {
            tls,
            host: options.get("obfs-host").unwrap_or_default().to_string(),
            port,
            clock,
        })
    }
}

impl super::Plugin for Obfs {
    fn connect<'a>(
        &'a self,
        dialer: &'a dyn Dialer,
        metadata: &'a Metadata,
    ) -> BoxFuture<'a, io::Result<Stream>> {
        Box::pin(async move {
            let conn = dialer.stream(metadata).await?;
            Ok(Stream::Boxed(Box::new(ObfsStream::new(conn, self.head()))))
        })
    }
}

impl Obfs {
    fn head(&self) -> Head {
        if self.tls {
            Head::Tls(self.host.clone(), self.clock.unix_seconds() as u32)
        } else {
            Head::Http(self.http_host())
        }
    }

    /// The `Host` of the request: the obfs host, and the port unless it is 80.
    fn http_host(&self) -> String {
        if self.port == 80 {
            self.host.clone()
        } else {
            format!("{}:{}", self.host, self.port)
        }
    }
}

/// What goes before the first data.
enum Head {
    Http(String),
    /// The server name and the hello's time.
    Tls(String, u32),
}

enum Reading {
    /// HTTP: the answer's header, up to its blank line.
    Header(Vec<u8>),
    /// TLS: bytes to pass over, then a length.
    Skip(usize),
    Length([u8; 2], usize),
    /// Data of the current record, or after the HTTP header, all of it.
    Data(usize),
    Plain,
}

pub(super) struct ObfsStream<S> {
    inner: S,
    head: Option<Head>,
    tls: bool,
    out: Vec<u8>,
    out_at: usize,
    taken: usize,
    reading: Reading,
    /// What came with the HTTP header and is the first data.
    early: Vec<u8>,
}

impl<S> ObfsStream<S> {
    fn new(inner: S, head: Head) -> ObfsStream<S> {
        let (tls, reading) = match head {
            Head::Http(_) => (false, Reading::Header(Vec::new())),
            Head::Tls(..) => (true, Reading::Skip(FIRST_SKIP)),
        };
        ObfsStream {
            inner,
            head: Some(head),
            tls,
            out: Vec::new(),
            out_at: 0,
            taken: 0,
            reading,
            early: Vec::new(),
        }
    }
}

fn random<const N: usize>() -> [u8; N] {
    let mut bytes = [0u8; N];
    crate::stream::fill_random(&mut bytes).expect("the system random source");
    bytes
}

/// The request simple-obfs's HTTP mode opens with, as Go's `http.Request.Write` lays it out.
fn http_request(host: &str, body: &[u8]) -> Vec<u8> {
    let [a, b, key @ ..] = random::<18>();
    let key = base64::engine::general_purpose::URL_SAFE.encode(key);
    let mut request = format!(
        "GET / HTTP/1.1\r\nHost: {host}\r\nUser-Agent: curl/7.{}.{}\r\nContent-Length: {}\r\nConnection: Upgrade\r\nSec-Websocket-Key: {key}\r\nUpgrade: websocket\r\n\r\n",
        a % 54,
        b % 2,
        body.len()
    )
    .into_bytes();
    request.extend_from_slice(body);
    request
}

/// simple-obfs's ClientHello at `now`, its session ticket carrying `data` (`makeClientHelloMsg`).
fn client_hello(data: &[u8], server: &str, now: u32) -> Vec<u8> {
    let (data_len, server_len) = (data.len() as u16, server.len() as u16);
    let mut hello = Vec::with_capacity(217 + data.len() + server.len());
    hello.extend_from_slice(&[22, 3, 1]);
    hello.extend_from_slice(&(212 + data_len + server_len).to_be_bytes());
    hello.extend_from_slice(&[1, 0]);
    hello.extend_from_slice(&(208 + data_len + server_len).to_be_bytes());
    hello.extend_from_slice(&[3, 3]);
    hello.extend_from_slice(&now.to_be_bytes());
    hello.extend_from_slice(&random::<28>());
    hello.push(32);
    hello.extend_from_slice(&random::<32>());
    hello.extend_from_slice(&[0x00, 0x38]);
    hello.extend_from_slice(&[
        0xc0, 0x2c, 0xc0, 0x30, 0x00, 0x9f, 0xcc, 0xa9, 0xcc, 0xa8, 0xcc, 0xaa, 0xc0, 0x2b, 0xc0,
        0x2f, 0x00, 0x9e, 0xc0, 0x24, 0xc0, 0x28, 0x00, 0x6b, 0xc0, 0x23, 0xc0, 0x27, 0x00, 0x67,
        0xc0, 0x0a, 0xc0, 0x14, 0x00, 0x39, 0xc0, 0x09, 0xc0, 0x13, 0x00, 0x33, 0x00, 0x9d, 0x00,
        0x9c, 0x00, 0x3d, 0x00, 0x3c, 0x00, 0x35, 0x00, 0x2f, 0x00, 0xff,
    ]);
    hello.extend_from_slice(&[0x01, 0x00]);
    hello.extend_from_slice(&(79 + data_len + server_len).to_be_bytes());
    hello.extend_from_slice(&[0x00, 0x23]);
    hello.extend_from_slice(&data_len.to_be_bytes());
    hello.extend_from_slice(data);
    hello.extend_from_slice(&[0x00, 0x00]);
    hello.extend_from_slice(&(server_len + 5).to_be_bytes());
    hello.extend_from_slice(&(server_len + 3).to_be_bytes());
    hello.push(0);
    hello.extend_from_slice(&server_len.to_be_bytes());
    hello.extend_from_slice(server.as_bytes());
    hello.extend_from_slice(&[0x00, 0x0b, 0x00, 0x04, 0x03, 0x01, 0x00, 0x02]);
    hello.extend_from_slice(&[
        0x00, 0x0a, 0x00, 0x0a, 0x00, 0x08, 0x00, 0x1d, 0x00, 0x17, 0x00, 0x19, 0x00, 0x18,
    ]);
    hello.extend_from_slice(&[
        0x00, 0x0d, 0x00, 0x20, 0x00, 0x1e, 0x06, 0x01, 0x06, 0x02, 0x06, 0x03, 0x05, 0x01, 0x05,
        0x02, 0x05, 0x03, 0x04, 0x01, 0x04, 0x02, 0x04, 0x03, 0x03, 0x01, 0x03, 0x02, 0x03, 0x03,
        0x02, 0x01, 0x02, 0x02, 0x02, 0x03,
    ]);
    hello.extend_from_slice(&[0x00, 0x16, 0x00, 0x00]);
    hello.extend_from_slice(&[0x00, 0x17, 0x00, 0x00]);
    hello
}

impl<S: AsyncRead + Unpin> ObfsStream<S> {
    fn poll_inner(&mut self, cx: &mut Context<'_>, buf: &mut [u8]) -> Poll<io::Result<usize>> {
        let mut read = ReadBuf::new(buf);
        ready!(Pin::new(&mut self.inner).poll_read(cx, &mut read))?;
        Poll::Ready(Ok(read.filled().len()))
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for ObfsStream<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        loop {
            match &mut this.reading {
                Reading::Header(_) => {
                    let mut chunk = [0u8; 4096];
                    let read = ready!(this.poll_inner(cx, &mut chunk))?;
                    if read == 0 {
                        return Poll::Ready(Err(io::ErrorKind::UnexpectedEof.into()));
                    }
                    let Reading::Header(header) = &mut this.reading else {
                        unreachable!()
                    };
                    header.extend_from_slice(&chunk[..read]);
                    if let Some(end) = header.windows(4).position(|window| window == b"\r\n\r\n") {
                        this.early = header.split_off(end + 4);
                        this.reading = Reading::Plain;
                    } else if header.len() > MAX_HEADER {
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "obfs: response header too long",
                        )));
                    }
                }
                Reading::Plain if !this.early.is_empty() => {
                    let take = this.early.len().min(buf.remaining());
                    buf.put_slice(&this.early[..take]);
                    this.early.drain(..take);
                    return Poll::Ready(Ok(()));
                }
                Reading::Plain => return Pin::new(&mut this.inner).poll_read(cx, buf),
                Reading::Skip(0) => this.reading = Reading::Length([0; 2], 0),
                Reading::Skip(left) => {
                    let mut chunk = [0u8; FIRST_SKIP];
                    let want = *left;
                    let read = ready!(this.poll_inner(cx, &mut chunk[..want]))?;
                    if read == 0 {
                        // Between records the stream may end.
                        return Poll::Ready(if want == 3 {
                            Ok(())
                        } else {
                            Err(io::ErrorKind::UnexpectedEof.into())
                        });
                    }
                    this.reading = Reading::Skip(want - read);
                }
                Reading::Length(length, 2) => {
                    this.reading = Reading::Data(usize::from(u16::from_be_bytes(*length)))
                }
                Reading::Length(length, have) => {
                    let (mut bytes, at) = (*length, *have);
                    let read = ready!(this.poll_inner(cx, &mut bytes[at..]))?;
                    if read == 0 {
                        return Poll::Ready(Err(io::ErrorKind::UnexpectedEof.into()));
                    }
                    this.reading = Reading::Length(bytes, at + read);
                }
                Reading::Data(0) => this.reading = Reading::Skip(3),
                Reading::Data(left) => {
                    let left = *left;
                    let limit = left.min(buf.remaining());
                    let mut limited = ReadBuf::new(buf.initialize_unfilled_to(limit));
                    ready!(Pin::new(&mut this.inner).poll_read(cx, &mut limited))?;
                    let read = limited.filled().len();
                    if read == 0 {
                        return Poll::Ready(Err(io::ErrorKind::UnexpectedEof.into()));
                    }
                    buf.advance(read);
                    this.reading = Reading::Data(left - read);
                    return Poll::Ready(Ok(()));
                }
            }
        }
    }
}

impl<S: AsyncWrite + Unpin> ObfsStream<S> {
    fn poll_out(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        while self.out_at < self.out.len() {
            let written =
                ready!(Pin::new(&mut self.inner).poll_write(cx, &self.out[self.out_at..]))?;
            if written == 0 {
                return Poll::Ready(Err(io::ErrorKind::WriteZero.into()));
            }
            self.out_at += written;
        }
        self.out.clear();
        self.out_at = 0;
        Poll::Ready(Ok(()))
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for ObfsStream<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        if this.out.is_empty() {
            if !this.tls && this.head.is_none() {
                return Pin::new(&mut this.inner).poll_write(cx, buf);
            }
            let data = if this.tls {
                &buf[..buf.len().min(CHUNK)]
            } else {
                buf
            };
            this.out = match this.head.take() {
                Some(Head::Http(host)) => http_request(&host, data),
                Some(Head::Tls(server, now)) => client_hello(data, &server, now),
                None => {
                    let mut record = Vec::with_capacity(5 + data.len());
                    record.extend_from_slice(&[0x17, 0x03, 0x03]);
                    record.extend_from_slice(&(data.len() as u16).to_be_bytes());
                    record.extend_from_slice(data);
                    record
                }
            };
            this.taken = data.len();
        }
        ready!(this.poll_out(cx))?;
        Poll::Ready(Ok(std::mem::take(&mut this.taken)))
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        ready!(this.poll_out(cx))?;
        Pin::new(&mut this.inner).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        ready!(this.poll_out(cx))?;
        Pin::new(&mut this.inner).poll_shutdown(cx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[test]
    fn the_client_hello_adds_up() {
        let hello = client_hello(b"ticket", "example.com", 0x0102_0304);
        assert_eq!(hello.len() - 5, 212 + 6 + 11);
        assert_eq!(hello[11..15], [1, 2, 3, 4]);
        assert_eq!(
            usize::from(u16::from_be_bytes([hello[3], hello[4]])),
            hello.len() - 5
        );
        assert_eq!(
            usize::from(u16::from_be_bytes([hello[7], hello[8]])),
            hello.len() - 9
        );
        let ticket = hello
            .windows(4)
            .position(|window| window == [0x00, 0x23, 0x00, 0x06])
            .unwrap();
        assert_eq!(&hello[ticket + 4..ticket + 10], b"ticket");
    }

    #[test]
    #[expect(
        clippy::disallowed_methods,
        reason = "the test compares with the host's time"
    )]
    fn the_hello_is_dated_by_the_instance_clock() {
        let clock = ours_clock::Clock::default();
        clock.set_offset(ours_clock::ClockOffset::from_nanos(3_600_000_000_000));
        let obfs = Obfs {
            tls: true,
            host: "h".into(),
            port: 443,
            clock,
        };
        let Head::Tls(_, now) = obfs.head() else {
            panic!("tls mode opens with a hello");
        };
        let system = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs();
        assert!(
            u64::from(now).abs_diff(system + 3600) < 5,
            "dated {now}, the instance time {}",
            system + 3600
        );
    }

    #[test]
    fn the_request_is_laid_out_as_go_writes_it() {
        let request = String::from_utf8(http_request("cdn.example:8388", b"xyz")).unwrap();
        let lines: Vec<&str> = request.split("\r\n").collect();
        assert_eq!(lines[0], "GET / HTTP/1.1");
        assert_eq!(lines[1], "Host: cdn.example:8388");
        assert!(lines[2].starts_with("User-Agent: curl/7."));
        assert_eq!(&lines[3..5], ["Content-Length: 3", "Connection: Upgrade"]);
        assert!(lines[5].starts_with("Sec-Websocket-Key: ") && lines[5].len() == 19 + 24);
        assert_eq!(&lines[6..], ["Upgrade: websocket", "", "xyz"]);
    }

    #[tokio::test]
    async fn http_mode_round_trip() {
        let (client, mut server) = tokio::io::duplex(1 << 16);
        let mut client = ObfsStream::new(client, Head::Http("h".into()));
        client.write_all(b"first").await.unwrap();
        client.write_all(b"second").await.unwrap();
        let mut wire = vec![0u8; 512];
        let read = server.read(&mut wire).await.unwrap();
        let wire = String::from_utf8_lossy(&wire[..read]).to_string();
        assert!(wire.ends_with("\r\n\r\nfirstsecond"), "{wire}");
        server
            .write_all(b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\n\r\nreply")
            .await
            .unwrap();
        drop(server);
        let mut reply = Vec::new();
        client.read_to_end(&mut reply).await.unwrap();
        assert_eq!(reply, b"reply");
    }

    #[tokio::test]
    async fn tls_mode_round_trip() {
        let (client, mut server) = tokio::io::duplex(1 << 18);
        let mut client = ObfsStream::new(client, Head::Tls("h".into(), 0));
        let data = vec![7u8; CHUNK + 10];
        client.write_all(&data).await.unwrap();
        let mut hello = vec![0u8; 5];
        server.read_exact(&mut hello).await.unwrap();
        let mut rest = vec![0u8; usize::from(u16::from_be_bytes([hello[3], hello[4]]))];
        server.read_exact(&mut rest).await.unwrap();
        let mut record = [0u8; 5 + 10];
        server.read_exact(&mut record).await.unwrap();
        assert_eq!(&record[..5], &[0x17, 3, 3, 0, 10]);
        let mut answer = vec![0u8; FIRST_SKIP - 3];
        answer.extend_from_slice(&[0x17, 3, 3, 0, 2, b'o', b'k', 0x17, 3, 3, 0, 1, b'!']);
        server.write_all(&answer).await.unwrap();
        drop(server);
        let mut reply = Vec::new();
        client.read_to_end(&mut reply).await.unwrap();
        assert_eq!(reply, b"ok!");
    }
}
