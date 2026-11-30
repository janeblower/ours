//! Reads a smux header: what reads writes back as the same bytes.

#![no_main]

use libfuzzer_sys::fuzz_target;
use ours_wire::smux;

fuzz_target!(|data: &[u8]| {
    let Some(header) = data.first_chunk::<{ smux::HEADER }>() else {
        return;
    };
    let Ok(read) = smux::decode(header) else {
        return;
    };
    assert_eq!(
        &smux::encode(read.command, read.stream, usize::from(read.length)),
        header
    );
});
