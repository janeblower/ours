//! Reads arbitrary bytes as a peer's WebSocket frames. The data and how the read ends must not
//! depend on how big the reader's buffer is or how much of the input arrived with the handshake.

#![no_main]

use arbitrary::Arbitrary;
use libfuzzer_sys::fuzz_target;
use ours_api::Stream;
use ours_mod_transport_ws::{Conn, Side};
use std::io::ErrorKind;
use tokio::io::{AsyncReadExt, AsyncWriteExt, duplex};

#[derive(Arbitrary, Debug)]
struct Input<'a> {
    server: bool,
    small: u8,
    leftover: u16,
    bytes: &'a [u8],
}

async fn read_all(
    side: Side,
    leftover: &[u8],
    rest: &[u8],
    size: usize,
) -> (Vec<u8>, Option<ErrorKind>) {
    let (near, mut far) = duplex(1 << 20);
    far.write_all(rest).await.unwrap();
    far.shutdown().await.unwrap();
    let mut conn = Conn::new(Stream::Boxed(Box::new(near)), leftover.to_vec(), side);
    let mut out = Vec::new();
    let mut buf = vec![0u8; size];
    loop {
        match tokio::time::timeout(std::time::Duration::from_secs(5), conn.read(&mut buf)).await {
            Err(_) => panic!("read hung"),
            Ok(Ok(0)) => return (out, None),
            Ok(Ok(n)) => out.extend_from_slice(&buf[..n]),
            Ok(Err(error)) => return (out, Some(error.kind())),
        }
    }
}

fuzz_target!(|input: Input| {
    let side = if input.server {
        Side::Server
    } else {
        Side::Client
    };
    let cut = usize::from(input.leftover).min(input.bytes.len());
    let (head, tail) = input.bytes.split_at(cut);
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let whole = runtime.block_on(read_all(side, &[], input.bytes, 4096));
    let split = runtime.block_on(read_all(side, head, tail, 1 + usize::from(input.small % 7)));
    assert_eq!(whole, split);
});
