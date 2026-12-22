//! What the transport and protocol tests share: a connected pair, echo ends and bulk exchanges.

use ours_api::Stream;
use std::net::SocketAddr;
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};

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

/// Echoes every connection.
pub async fn echo_server() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    ours_api::task::spawn(echo_accepted(listener));
    address
}

/// Echoes every connection `listener` accepts.
pub async fn echo_accepted(listener: TcpListener) {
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
}

/// Echoes every datagram.
pub async fn udp_echo() -> SocketAddr {
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let address = socket.local_addr().unwrap();
    ours_api::task::spawn(async move {
        let mut buf = vec![0u8; 65536];
        loop {
            let (read, from) = socket.recv_from(&mut buf).await.unwrap();
            let _ = socket.send_to(&buf[..read], from).await;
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

/// More than the socket buffers of two loopback hops hold, and far less than an unbounded queue
/// takes in the time a stalled way is waited for.
const HELD: u64 = 64 << 20;
/// Where a firehose stops, so that a way with no bound ends the check in about a second.
const FIREHOSE: u64 = 4 * HELD;
/// How long a way that moves nothing counts as stalled.
const STALL: Duration = Duration::from_millis(700);

/// Checks that a connection `connect` opens to a target holds back whoever outpaces the other
/// end: a target writing to a client that never reads gets no further than [`HELD`] bytes, and so
/// does a client writing to a target that never reads. A relay or a protocol that queues what
/// its peer does not take fails it.
pub async fn held<S>(case: &str, mut connect: impl AsyncFnMut(SocketAddr) -> S)
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    use std::sync::Arc;
    use std::sync::atomic::Ordering;

    use ours_atomic64::AtomicU64;

    let written = Arc::new(AtomicU64::new(0));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let target = listener.local_addr().unwrap();
    let firehose = ours_api::task::spawn({
        let written = Arc::clone(&written);
        async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let chunk = vec![0x5a; 64 << 10];
            while written.load(Ordering::Relaxed) < FIREHOSE {
                if stream.write_all(&chunk).await.is_err() {
                    break;
                }
                written.fetch_add(chunk.len() as u64, Ordering::Relaxed);
            }
            stream
        }
    });
    let mut stream = connect(target).await;
    // The request goes out with the first write.
    stream.write_all(b"go").await.unwrap();
    stream.flush().await.unwrap();
    let mut last = u64::MAX;
    loop {
        tokio::time::sleep(STALL).await;
        let now = written.load(Ordering::Relaxed);
        if now == last || now >= FIREHOSE {
            break;
        }
        last = now;
    }
    let down = written.load(Ordering::Relaxed);
    assert!(
        down <= HELD,
        "{case}: the target wrote {down} bytes to a client that reads nothing, more than {HELD}"
    );
    drop(stream);
    firehose.abort();

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let target = listener.local_addr().unwrap();
    let sink = ours_api::task::spawn(async move { listener.accept().await.unwrap().0 });
    let mut stream = connect(target).await;
    let chunk = vec![0xa5; 64 << 10];
    let mut up = 0u64;
    while up < FIREHOSE {
        match tokio::time::timeout(STALL, stream.write_all(&chunk)).await {
            Ok(Ok(())) => up += chunk.len() as u64,
            Ok(Err(error)) => panic!("{case}: the upload failed after {up} bytes: {error}"),
            Err(_) => break,
        }
    }
    assert!(
        up <= HELD,
        "{case}: the client wrote {up} bytes towards a target that reads nothing, more than {HELD}"
    );
    drop(stream);
    sink.abort();
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Plain TCP to the target, the kernel's buffers and nothing else, is held.
    #[tokio::test]
    async fn a_direct_connection_is_held() {
        held("direct", async |target| {
            TcpStream::connect(target).await.unwrap()
        })
        .await;
    }

    /// A relay that queues without a bound is caught.
    #[tokio::test]
    #[should_panic(expected = "reads nothing")]
    async fn an_unbounded_queue_is_caught() {
        held("unbounded", async |target| {
            let (near, far) = tokio::io::duplex(64 << 10);
            ours_api::task::spawn(async move {
                let target = TcpStream::connect(target).await.unwrap();
                let (mut from_target, mut to_target) = target.into_split();
                let (mut from_near, mut to_near) = tokio::io::split(far);
                let (queue, mut queued) = tokio::sync::mpsc::unbounded_channel::<Vec<u8>>();
                ours_api::task::spawn(async move {
                    let mut buf = vec![0; 64 << 10];
                    while let Ok(n @ 1..) = from_target.read(&mut buf).await {
                        let _ = queue.send(buf[..n].to_vec());
                    }
                });
                ours_api::task::spawn(async move {
                    while let Some(data) = queued.recv().await {
                        if to_near.write_all(&data).await.is_err() {
                            break;
                        }
                    }
                });
                let _ = tokio::io::copy(&mut from_near, &mut to_target).await;
            });
            near
        })
        .await;
    }
}
