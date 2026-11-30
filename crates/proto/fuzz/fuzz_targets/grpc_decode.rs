//! Feeds arbitrary bytes to the gRPC message decoder as a peer's body, with and without
//! `grpc-encoding: gzip`. What comes out and whether it fails must not depend on how the input is
//! cut into reads.

#![no_main]

use arbitrary::Arbitrary;
use libfuzzer_sys::fuzz_target;
use ours_proto::h2::grpc::Decoder;

#[derive(Arbitrary, Debug)]
struct Input<'a> {
    gzip: bool,
    cut: u8,
    room: u8,
    bytes: &'a [u8],
}

/// What a body read does with the bytes it is given: framing is consumed, payload goes to the
/// caller in pieces of at most `room`, and a decompressed message comes out of `inflated`.
fn decode(gzip: bool, input: &[u8], cut: usize, room: usize) -> (Vec<u8>, bool, bool) {
    let mut decoder = Decoder::with_encoding(gzip.then_some(&b"gzip"[..])).unwrap();
    let mut out = Vec::new();
    for chunk in input.chunks(cut) {
        let mut at = 0;
        loop {
            if let Some(piece) = decoder.inflated(room) {
                out.extend_from_slice(&piece);
                continue;
            }
            if at == chunk.len() {
                break;
            }
            let Ok((framing, payload)) = decoder.step(&chunk[at..]) else {
                return (out, true, false);
            };
            at += framing;
            let n = payload.min(room);
            out.extend_from_slice(&chunk[at..at + n]);
            decoder.take(n);
            at += n;
        }
    }
    (out, false, decoder.partial())
}

fuzz_target!(|input: Input| {
    let whole = decode(input.gzip, input.bytes, input.bytes.len().max(1), 1 << 20);
    let cut = decode(
        input.gzip,
        input.bytes,
        1 + usize::from(input.cut),
        1 + usize::from(input.room),
    );
    assert_eq!(whole, cut);
});
