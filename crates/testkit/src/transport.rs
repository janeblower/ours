//! What the transport and protocol tests share: a connected pair, echo ends and bulk exchanges.

use ours_api::Stream;
use std::net::SocketAddr;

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

/// Echoes, and counts the connections it accepted.
pub async fn echo_server() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let (mut stream, _) = listener.accept().await.unwrap();
            tokio::spawn(async move {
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
