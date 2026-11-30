//! Pads writes the way the connection does, while it pads, and unpads them with a peer's
//! `Vision` in reads cut anywhere. What the writer took comes out whole and in order whatever the
//! cuts, and the peer goes direct exactly when the writer did.

#![no_main]

use arbitrary::Arbitrary;
use libfuzzer_sys::fuzz_target;
use ours_mod_vless::Vision;

#[derive(Arbitrary, Debug)]
struct Input {
    uuid: u8,
    sizes: Vec<u8>,
    writes: Vec<Vec<u8>>,
}

fuzz_target!(|input: Input| {
    let uuid = [input.uuid; 16];
    let mut writer = Vision::new(uuid);
    let mut wire = Vec::new();
    let mut sent = Vec::new();
    'writes: for data in &input.writes {
        let mut rest = &data[..];
        while !rest.is_empty() {
            if writer.direct_write() {
                break 'writes;
            }
            if writer.is_padding() {
                let taken = writer.write(rest, &mut wire);
                assert!(taken > 0 && taken <= rest.len());
                sent.extend_from_slice(&rest[..taken]);
                rest = &rest[taken..];
            } else {
                wire.extend_from_slice(rest);
                sent.extend_from_slice(rest);
                break;
            }
        }
    }

    let mut reader = Vision::new(uuid);
    let mut got = Vec::new();
    let mut sizes = input.sizes.iter().cycle();
    let mut rest = &wire[..];
    let mut first = true;
    let mut direct = false;
    while !rest.is_empty() {
        let mut take = if input.sizes.is_empty() {
            rest.len()
        } else {
            1 + usize::from(*sizes.next().unwrap())
        };
        // The first read is whatever the outer TLS record holds, at least the UUID and a header: a
        // shorter one is not told from data that was not padded.
        if first {
            take = take.max(21);
            first = false;
        }
        let (chunk, tail) = rest.split_at(take.min(rest.len()));
        rest = tail;
        if !reader.is_unpadding() {
            got.extend_from_slice(chunk);
            continue;
        }
        direct = reader
            .read(chunk, &mut got)
            .expect("what the writer framed");
        if direct {
            break;
        }
    }
    assert_eq!(direct, writer.direct_write() && rest.is_empty());
    assert_eq!(got, sent);
});
