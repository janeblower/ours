//! HTTP/3 field sections a peer sends, decoded: nothing panics. Fields encoded and decoded
//! again come back, names in lower case.

#![no_main]

use arbitrary::Arbitrary;
use libfuzzer_sys::fuzz_target;
use ours_quinn_ext::h3;

#[derive(Arbitrary, Debug)]
struct Input {
    block: Vec<u8>,
    fields: Vec<(String, String)>,
}

fuzz_target!(|input: Input| {
    let _ = h3::decode(&input.block);
    let fields: Vec<(&str, &str)> = input
        .fields
        .iter()
        .map(|(name, value)| (name.as_str(), value.as_str()))
        .collect();
    let decoded = h3::decode(&h3::encode(&fields)).unwrap();
    let want: Vec<(String, String)> = input
        .fields
        .iter()
        .map(|(name, value)| (name.to_ascii_lowercase(), value.clone()))
        .collect();
    assert_eq!(decoded, want);
});
