//! Reads the client random off the first bytes of a connection before anything is authenticated:
//! what is read must be the same however much of it has arrived, so a peer cannot get a random the
//! filter keeps under one name and the handshake reads under another.

#![no_main]

use libfuzzer_sys::fuzz_target;
use ours_mod_trojan::replay::{Hello, parse_hello};

fn read(data: &[u8]) -> (u8, Option<[u8; 32]>) {
    match parse_hello(data) {
        Hello::NeedMore => (0, None),
        Hello::NotTls => (1, None),
        Hello::Random(random) => (2, Some(random)),
    }
}

fuzz_target!(|data: &[u8]| {
    let whole = read(data);
    let step = data.len() / 256 + 1;
    for end in (0..data.len()).step_by(step) {
        let part = read(&data[..end]);
        // What a longer read gives is what a shorter one did, once the shorter one decides.
        assert!(part.0 == 0 || part == whole, "{end}: {part:?} then {whole:?}");
    }
});
