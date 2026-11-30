//! A server reading a stream a client wrote under a fixed key. Unharmed, the payload comes out
//! whole however the bytes arrive; after flips or a cut, what comes out is an error or a prefix of
//! it, never other bytes.

#![no_main]

use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};

use arbitrary::Arbitrary;
use libfuzzer_sys::fuzz_target;
use ours_api::Destination;
use ours_api::stream::Splice;
use ours_mod_shadowsocks::{Method, ReplayFilter, Stream, read_request};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};

const METHODS: [(&str, &str); 4] = [
    ("aes-128-gcm", "password"),
    ("chacha20-ietf-poly1305", "password"),
    ("2022-blake3-aes-128-gcm", "BwcHBwcHBwcHBwcHBwcHBw=="),
    (
        "2022-blake3-chacha20-poly1305",
        "CQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQk=",
    ),
];

#[derive(Arbitrary, Debug)]
struct Input {
    method: u8,
    payload: Vec<u8>,
    writes: Vec<u16>,
    flips: Vec<(u16, u8)>,
    cut: Option<u16>,
    reads: Vec<u8>,
}

/// Hands `data` out in pieces of the sizes it is given, with a pending poll between pieces.
struct Chunked {
    data: Vec<u8>,
    at: usize,
    sizes: Vec<u8>,
    polls: usize,
}

impl AsyncRead for Chunked {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        self.polls += 1;
        assert!(self.polls < 4 * self.data.len() + 1024, "reader spins");
        if self.polls % 2 == 1 {
            cx.waker().wake_by_ref();
            return Poll::Pending;
        }
        let pick = self.polls / 2 % self.sizes.len().max(1);
        let size = usize::from(self.sizes.get(pick).copied().unwrap_or(255)).max(1);
        let n = size.min(buf.remaining()).min(self.data.len() - self.at);
        let at = self.at;
        buf.put_slice(&self.data[at..at + n]);
        self.at += n;
        Poll::Ready(Ok(()))
    }
}

impl AsyncWrite for Chunked {
    fn poll_write(
        self: Pin<&mut Self>,
        _: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Poll::Ready(Ok(buf.len()))
    }
    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
    fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

fuzz_target!(|input: Input| {
    let (name, password) = METHODS[usize::from(input.method) % METHODS.len()];
    let method = Arc::new(Method::parse(name, password).expect("a fixed method"));
    let destination = Destination::Socket("127.0.0.1:443".parse().unwrap());
    let mut payload = vec![0x42];
    payload.extend(&input.payload[..input.payload.len().min(1 << 15)]);
    let runtime = tokio::runtime::Builder::new_current_thread()
        .build()
        .unwrap();

    let mut wire = runtime.block_on(async {
        let (local, mut remote) = tokio::io::duplex(1 << 20);
        let mut client = Stream::client_with_salt(
            ours_api::Stream::Boxed(Box::new(local)),
            method.clone(),
            &destination,
            vec![0x5a; method.salt_len()],
        )
        .unwrap();
        let mut rest = &payload[..];
        for size in input.writes.iter().take(64) {
            let (now, later) = rest.split_at(usize::from(*size).max(1).min(rest.len()));
            client.write_all(now).await.unwrap();
            rest = later;
        }
        client.write_all(rest).await.unwrap();
        client.shutdown().await.unwrap();
        let mut wire = Vec::new();
        remote.read_to_end(&mut wire).await.unwrap();
        wire
    });

    let original = wire.clone();
    for &(at, xor) in input.flips.iter().take(4) {
        let len = wire.len();
        wire[usize::from(at) % len] ^= xor;
    }
    if let Some(cut) = input.cut {
        wire.truncate(usize::from(cut) % (wire.len() + 1));
    }
    let intact = wire == original;

    let (seen, got) = runtime.block_on(async {
        let mut remote = ours_api::Stream::Boxed(Box::new(Chunked {
            data: wire,
            at: 0,
            sizes: input.reads.clone(),
            polls: 0,
        }));
        let Ok(request) = read_request(&mut remote, &method, &ReplayFilter::new()).await else {
            return (None, Vec::new());
        };
        let seen = request.destination.clone();
        let mut server = Stream::server(
            remote,
            method.clone(),
            method.client_psk().to_vec(),
            request.read,
        );
        server.put_back(request.payload);
        let mut got = Vec::new();
        let mut buf = [0u8; 700];
        for _ in 0..payload.len() + 8 {
            match server.read(&mut buf).await {
                Ok(0) | Err(_) => break,
                Ok(n) => got.extend_from_slice(&buf[..n]),
            }
        }
        (Some(seen), got)
    });

    if intact {
        assert_eq!(seen.as_ref(), Some(&destination));
        assert!(
            got == payload,
            "intact stream decoded to {} of {} bytes",
            got.len(),
            payload.len()
        );
    } else {
        assert!(
            payload.starts_with(&got),
            "damaged stream yielded other bytes"
        );
    }
});
