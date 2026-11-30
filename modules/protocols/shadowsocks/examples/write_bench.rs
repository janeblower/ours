//! Isolates steady-state framing and encryption from sockets and the relay.
//! Run with `cargo run --release -p ours-mod-shadowsocks --example write_bench`.

use std::hint::black_box;
use std::io;
use std::pin::Pin;
use std::task::{Context, Poll, Waker};
use std::time::Instant;

use ours_mod_shadowsocks::{Method, Stream};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

struct Sink;

impl AsyncRead for Sink {
    fn poll_read(
        self: Pin<&mut Self>,
        _: &mut Context<'_>,
        _: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Poll::Pending
    }
}

impl AsyncWrite for Sink {
    fn poll_write(
        self: Pin<&mut Self>,
        _: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        black_box(data);
        Poll::Ready(Ok(data.len()))
    }

    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

fn write(stream: &mut Stream, cx: &mut Context<'_>, data: &[u8]) {
    assert!(
        matches!(Pin::new(&mut *stream).poll_write(cx, black_box(data)), Poll::Ready(Ok(n)) if n == data.len())
    );
    assert!(matches!(
        Pin::new(stream).poll_flush(cx),
        Poll::Ready(Ok(()))
    ));
}

fn main() {
    let mut cx = Context::from_waker(Waker::noop());
    let destination = ours_api::Destination::Socket("127.0.0.1:80".parse().unwrap());
    for (name, password) in [
        ("2022-blake3-aes-128-gcm", "AQIDBAUGBwgJCgsMDQ4PEA=="),
        ("aes-128-gcm", "benchmark"),
        ("aes-256-gcm", "benchmark"),
    ] {
        for size in [1024, 16 * 1024, 64 * 1024] {
            let method = Method::parse(name, password).unwrap();
            let salt = vec![7; method.salt_len()];
            let inner = ours_api::Stream::Boxed(Box::new(Sink));
            let mut stream = Stream::client_with_salt(inner, method, &destination, salt).unwrap();
            let data = vec![0x5a; size];
            // Exclude handshake, buffer growth and cold caches.
            for _ in 0..1000 {
                write(&mut stream, &mut cx, &data);
            }
            let iterations = (256 * 1024 * 1024) / size;
            let start = Instant::now();
            for _ in 0..iterations {
                write(&mut stream, &mut cx, &data);
            }
            let elapsed = start.elapsed().as_secs_f64();
            println!(
                "{name} {size} bytes: {:.3} GB/s, {:.1} ns/write",
                (size * iterations) as f64 / elapsed / 1e9,
                elapsed * 1e9 / iterations as f64
            );
        }
    }
}
