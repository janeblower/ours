//! What the transport and protocol tests share: a connected pair, echo ends and bulk exchanges.

use ours_api::Stream;
use std::net::SocketAddr;
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

/// Two ends of one loopback TCP connection.
pub async fn pair() -> (Stream, Stream) {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let (a, b) = tokio::join!(TcpStream::connect(l.local_addr().unwrap()), l.accept());
    (Stream::Tcp(a.unwrap()), Stream::Tcp(b.unwrap().0))
}

/// Writes back what it reads until the other side shuts down.
pub async fn echo(mut stream: Stream) {
    let (mut r, mut w) = tokio::io::split(&mut stream);
    tokio::io::copy(&mut r, &mut w).await.unwrap();
    w.shutdown().await.unwrap();
}

/// Reads `early` first, then sends 1 MiB to an [`echo`] and checks it comes back whole.
pub async fn exchange(mut stream: Stream, early: &[u8]) {
    let mut got = vec![0; early.len()];
    stream.read_exact(&mut got).await.unwrap();
    assert_eq!(got, early);
    let data: Vec<u8> = (0..1024 * 1024).map(|n| (n % 251) as u8).collect();
    let expected = data.clone();
    let (mut r, mut w) = tokio::io::split(&mut stream);
    let ((), got) = tokio::join!(
        async {
            w.write_all(&data).await.unwrap();
            w.shutdown().await.unwrap();
        },
        async {
            let mut got = Vec::new();
            r.read_to_end(&mut got).await.unwrap();
            got
        }
    );
    assert_eq!(got, expected);
}

/// Carries `stream` to `target` and back as a server's relay does, each way ending on its own.
pub async fn relay(mut stream: Stream, target: SocketAddr) {
    let mut target = TcpStream::connect(target).await.unwrap();
    let _ = tokio::io::copy_bidirectional(&mut stream, &mut target).await;
}

/// Echoes, and counts the connections it accepted.
pub async fn echo_server() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    ours_api::task::spawn(async move {
        loop {
            let (mut stream, _) = listener.accept().await.unwrap();
            ours_api::task::spawn(async move {
                let mut buf = vec![0u8; 65536];
                while let Ok(read) = stream.read(&mut buf).await {
                    if read == 0 || stream.write_all(&buf[..read]).await.is_err() {
                        break;
                    }
                }
            });
        }
    });
    address
}

/// Sends `size` bytes through an echo behind `stream` and checks they come back.
pub async fn round_trip<S: AsyncRead + AsyncWrite + Unpin>(stream: &mut S, size: usize) {
    let data: Vec<u8> = (0..size as u32).map(|i| (i * 7 + i / 4093) as u8).collect();
    let (mut reader, mut writer) = tokio::io::split(stream);
    let (_, back) = tokio::join!(
        async {
            writer.write_all(&data).await.unwrap();
            writer.flush().await.unwrap();
        },
        async {
            let mut back = vec![0u8; data.len()];
            reader.read_exact(&mut back).await.unwrap();
            back
        }
    );
    assert!(back == data, "echo of {size} bytes differs");
}

/// Longer than the relay lets one direction finish after the other has failed.
const LATE: Duration = Duration::from_millis(400);

/// Checks that each direction of a connection `connect` opens to a target goes on after the
/// other ended: (A) the client sends and ends, the target answers once it saw the end; (B, C) the
/// target ends, with nothing or after a greeting, and the client uploads later; (D) the client
/// sends and ends, the target answers without waiting for the end. A protocol whose end closes a
/// stream both ways holds it until both sides are done: without `ends`, the end is not waited for
/// and A, which needs it, is skipped.
pub async fn half_close<S>(case: &str, ends: bool, mut connect: impl AsyncFnMut(SocketAddr) -> S)
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let within = Duration::from_secs(5);
    let read = async |stream: &mut S, expected: &[u8], what: &str| {
        let mut got = Vec::new();
        let reading = async {
            if ends {
                stream.read_to_end(&mut got).await.map(drop)
            } else {
                read_up_to(stream, &mut got, expected.len()).await
            }
        };
        tokio::time::timeout(within, reading)
            .await
            .unwrap_or_else(|_| panic!("{case} {what}: got {got:?} and no end"))
            .unwrap_or_else(|error| panic!("{case} {what}: {error}"));
        assert_eq!(got, expected, "{case} {what}");
    };

    if ends {
        let target = answering(true).await;
        for request in [&b"ping"[..], b""] {
            let mut stream = connect(target).await;
            stream.write_all(request).await.unwrap();
            stream.shutdown().await.unwrap();
            read(&mut stream, request, &format!("A, request {request:?}")).await;
        }
    }

    let target = answering(false).await;
    let mut stream = connect(target).await;
    stream.write_all(b"ping").await.unwrap();
    stream.shutdown().await.unwrap();
    read(&mut stream, b"ping", "D").await;

    for greeting in [&b""[..], b"hello"] {
        let what = format!("B/C, greeting {greeting:?}");
        let (target, mut received) = greeter(greeting).await;
        let mut stream = connect(target).await;
        // The request goes out with the first write or flush; the target speaks first.
        stream.flush().await.unwrap();
        read(&mut stream, greeting, &what).await;
        tokio::time::sleep(LATE).await;
        stream.write_all(b"late").await.unwrap();
        stream.shutdown().await.unwrap();
        let upload = tokio::time::timeout(within, received.recv())
            .await
            .unwrap_or_else(|_| panic!("{case} {what}: the target got no upload"))
            .unwrap();
        assert_eq!(upload, b"late", "{case} {what}");
    }
}

async fn read_up_to<S: AsyncRead + Unpin>(
    stream: &mut S,
    got: &mut Vec<u8>,
    length: usize,
) -> std::io::Result<()> {
    let mut chunk = [0u8; 64];
    while got.len() < length {
        match stream.read(&mut chunk[..length - got.len()]).await? {
            0 => break,
            read => got.extend_from_slice(&chunk[..read]),
        }
    }
    Ok(())
}

/// Reads the request, to its end or its 4 bytes, then, later, writes it back and ends.
async fn answering(to_end: bool) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    ours_api::task::spawn(async move {
        loop {
            let (mut stream, _) = listener.accept().await.unwrap();
            ours_api::task::spawn(async move {
                let mut request = Vec::new();
                let read = if to_end {
                    stream.read_to_end(&mut request).await.map(drop)
                } else {
                    read_up_to(&mut stream, &mut request, 4).await
                };
                if read.is_ok() {
                    tokio::time::sleep(LATE).await;
                    let _ = stream.write_all(&request).await;
                    let _ = stream.shutdown().await;
                }
            });
        }
    });
    address
}

/// Writes `greeting` and ends its side at once, then reports the 4 bytes, or what came before
/// the end, the client sends.
async fn greeter(
    greeting: &'static [u8],
) -> (SocketAddr, tokio::sync::mpsc::UnboundedReceiver<Vec<u8>>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let (sent, received) = tokio::sync::mpsc::unbounded_channel();
    ours_api::task::spawn(async move {
        loop {
            let (mut stream, _) = listener.accept().await.unwrap();
            let sent = sent.clone();
            ours_api::task::spawn(async move {
                let _ = stream.write_all(greeting).await;
                let _ = stream.shutdown().await;
                let mut upload = Vec::new();
                let _ = read_up_to(&mut stream, &mut upload, 4).await;
                let _ = sent.send(upload);
            });
        }
    });
    (address, received)
}
