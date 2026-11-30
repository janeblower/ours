//! Writes through a client and a server `Conn` and parses what is on the wire with a separate
//! decoder: binary final frames, masked from the client only, the payloads equal to what was
//! written, and a close frame at shutdown.

#![no_main]

use arbitrary::Arbitrary;
use libfuzzer_sys::fuzz_target;
use ours_api::Stream;
use ours_mod_transport_ws::{Conn, Side};
use tokio::io::{AsyncReadExt, AsyncWriteExt, duplex};

#[derive(Arbitrary, Debug)]
struct Input {
    client: bool,
    writes: Vec<Vec<u8>>,
}

fuzz_target!(|input: Input| {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let wire = runtime.block_on(async {
        let (near, mut far) = duplex(1 << 22);
        let side = if input.client {
            Side::Client
        } else {
            Side::Server
        };
        let mut conn = Conn::new(Stream::Boxed(Box::new(near)), Vec::new(), side);
        for data in &input.writes {
            conn.write_all(data).await.unwrap();
        }
        conn.flush().await.unwrap();
        conn.shutdown().await.unwrap();
        drop(conn);
        let mut wire = Vec::new();
        far.read_to_end(&mut wire).await.unwrap();
        wire
    });
    let mut at = 0;
    let mut got = Vec::new();
    let mut closed = false;
    while at < wire.len() {
        assert!(!closed, "bytes after the close frame");
        let first = wire[at];
        assert_eq!(first & 0x80, 0x80, "fragmented write");
        let opcode = first & 0x0f;
        let masked = wire[at + 1] & 0x80 != 0;
        assert_eq!(masked, input.client);
        let (len, header) = match wire[at + 1] & 0x7f {
            126 => (
                u64::from(u16::from_be_bytes([wire[at + 2], wire[at + 3]])),
                4,
            ),
            127 => (
                u64::from_be_bytes(wire[at + 2..at + 10].try_into().unwrap()),
                10,
            ),
            n => (u64::from(n), 2),
        };
        let mut start = at + header;
        let mut mask = [0; 4];
        if masked {
            mask.copy_from_slice(&wire[start..start + 4]);
            start += 4;
        }
        let end = start + len as usize;
        let payload: Vec<u8> = wire[start..end]
            .iter()
            .enumerate()
            .map(|(i, b)| if masked { b ^ mask[i % 4] } else { *b })
            .collect();
        match opcode {
            2 => got.extend_from_slice(&payload),
            8 => closed = true,
            other => panic!("unexpected opcode {other}"),
        }
        at = end;
    }
    assert!(closed);
    assert_eq!(got, input.writes.concat());
});
