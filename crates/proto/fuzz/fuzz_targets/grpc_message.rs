//! Frames payloads with `prefix` and as messages of several fields, as Xray's `MultiHunk` carries
//! them, and decodes the stream cut anywhere: the payloads come back in order and the decoder
//! ends between messages.

#![no_main]

use arbitrary::Arbitrary;
use libfuzzer_sys::fuzz_target;
use ours_proto::h2::grpc::{Decoder, prefix};

#[derive(Arbitrary, Debug)]
struct Input {
    cut: u8,
    room: u8,
    messages: Vec<Vec<Vec<u8>>>,
}

fn varint(mut value: usize, out: &mut Vec<u8>) {
    while value >= 128 {
        out.push((value & 127) as u8 | 128);
        value >>= 7;
    }
    out.push(value as u8);
}

fuzz_target!(|input: Input| {
    let mut wire = Vec::new();
    let mut expected = Vec::new();
    for fields in &input.messages {
        if let [payload] = &fields[..] {
            let (head, len) = prefix(payload.len());
            wire.extend_from_slice(&head[..len]);
            wire.extend_from_slice(payload);
        } else {
            let mut body = Vec::new();
            for payload in fields {
                body.push(0x0a);
                varint(payload.len(), &mut body);
                body.extend_from_slice(payload);
            }
            wire.push(0);
            wire.extend_from_slice(&(body.len() as u32).to_be_bytes());
            wire.extend_from_slice(&body);
        }
        for payload in fields {
            expected.extend_from_slice(payload);
        }
    }
    let room = 1 + usize::from(input.room);
    let mut decoder = Decoder::default();
    let mut out = Vec::new();
    for chunk in wire.chunks(1 + usize::from(input.cut)) {
        let mut at = 0;
        while at < chunk.len() {
            let (framing, payload) = decoder.step(&chunk[at..]).expect("a well-formed message");
            at += framing;
            let n = payload.min(room);
            out.extend_from_slice(&chunk[at..at + n]);
            decoder.take(n);
            at += n;
        }
    }
    assert!(!decoder.partial());
    assert_eq!(out, expected);
});
