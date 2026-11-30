//! Frames a body with `Content-Length` or as chunks of arbitrary sizes, with extensions and
//! trailers, and feeds it in pieces that split lines anywhere and stall between them. The
//! decoder must give the body back byte for byte, and refuse it when the limit is below its size.

#![no_main]

use libfuzzer_sys::arbitrary::{self, Arbitrary};
use libfuzzer_sys::fuzz_target;
use ours_http_client::http1::{Body, read_head};
use std::pin::Pin;
use std::task::{Context, Poll};
use tokio::io::{AsyncRead, AsyncReadExt, BufReader, ReadBuf};

#[derive(Arbitrary, Debug)]
struct Input {
    chunked: bool,
    upper_hex: bool,
    capacity: u8,
    chunks: Vec<(Vec<u8>, Option<u8>)>,
    trailers: u8,
    /// How many bytes each read gives; the high bit stalls once before it.
    steps: Vec<u8>,
}

struct Pieces<'a> {
    data: &'a [u8],
    steps: &'a [u8],
    next: usize,
    stalled: bool,
}

impl AsyncRead for Pieces<'_> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        let step = if self.steps.is_empty() {
            255
        } else {
            self.steps[self.next % self.steps.len()]
        };
        if step & 0x80 != 0 && !self.stalled {
            self.stalled = true;
            cx.waker().wake_by_ref();
            return Poll::Pending;
        }
        self.stalled = false;
        self.next += 1;
        let n = (usize::from(step & 0x7f) + 1)
            .min(self.data.len())
            .min(buf.remaining());
        buf.put_slice(&self.data[..n]);
        self.data = &self.data[n..];
        Poll::Ready(Ok(()))
    }
}

fuzz_target!(|input: Input| {
    let body: Vec<u8> = input
        .chunks
        .iter()
        .flat_map(|(chunk, _)| chunk.iter().copied())
        .collect();
    let mut wire = Vec::new();
    if input.chunked {
        wire.extend_from_slice(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n");
        for (chunk, extension) in &input.chunks {
            if chunk.is_empty() {
                continue;
            }
            let size = if input.upper_hex {
                format!("{:X}", chunk.len())
            } else {
                format!("{:x}", chunk.len())
            };
            wire.extend_from_slice(size.as_bytes());
            if let Some(extension) = extension {
                wire.extend_from_slice(format!(";ext={extension}").as_bytes());
            }
            wire.extend_from_slice(b"\r\n");
            wire.extend_from_slice(chunk);
            wire.extend_from_slice(b"\r\n");
        }
        wire.extend_from_slice(b"0\r\n");
        for n in 0..input.trailers % 4 {
            wire.extend_from_slice(format!("X-Trailer-{n}: v\r\n").as_bytes());
        }
        wire.extend_from_slice(b"\r\n");
    } else {
        wire.extend_from_slice(
            format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n", body.len()).as_bytes(),
        );
        wire.extend_from_slice(&body);
    }
    let runtime = tokio::runtime::Builder::new_current_thread()
        .build()
        .unwrap();
    runtime.block_on(async {
        let decode = |max: u64| {
            let wire = &wire;
            let steps = &input.steps;
            async move {
                let pieces = Pieces {
                    data: wire,
                    steps,
                    next: 0,
                    stalled: false,
                };
                let mut reader =
                    BufReader::with_capacity(1 + usize::from(input.capacity % 32), pieces);
                let head = read_head(&mut reader).await.expect("a head we wrote");
                let Ok(mut decoded) = Body::new(reader, &head, max) else {
                    return None;
                };
                let mut out = Vec::new();
                decoded.read_to_end(&mut out).await.ok().map(|_| out)
            }
        };
        let size = body.len() as u64;
        assert_eq!(decode(size).await.as_deref(), Some(&body[..]));
        if size > 0 {
            assert_eq!(decode(size - 1).await, None);
        }
    });
});
