//! Decodes header blocks as one connection's decoder would, and checks that what the encoder
//! writes decodes to the same fields.

#![no_main]

use libfuzzer_sys::fuzz_target;
use ours_h2::hpack::{self, Decoder};

const MAX_LIST: usize = 16 * 1024;

/// The decoder's table size limit, the blocks it decodes, and the fields to encode.
type Input = (u16, Vec<Vec<u8>>, Vec<(Vec<u8>, Vec<u8>)>);

fuzz_target!(|input: Input| {
    let (limit, blocks, fields) = input;
    let mut decoder = Decoder::new(usize::from(limit));
    for block in &blocks {
        let mut list = 0;
        let decoded = decoder.decode(block, MAX_LIST, |name, value| {
            list += name.len() + value.len() + 32;
            Ok::<_, hpack::Error>(())
        });
        if decoded.is_err() {
            break;
        }
        assert!(
            list <= MAX_LIST,
            "list of {list} octets passed a limit of {MAX_LIST}"
        );
    }

    let mut block = Vec::new();
    for (name, value) in &fields {
        hpack::encode(name, value, &mut block);
    }
    let mut decoded = Vec::new();
    Decoder::default()
        .decode(&block, usize::MAX, |name, value| {
            decoded.push((name.to_vec(), value.to_vec()));
            Ok::<_, hpack::Error>(())
        })
        .expect("an encoded block decodes");
    assert_eq!(decoded, fields);
});
