//! Reads a yamux header: what reads writes back as the same bytes.

#![no_main]

use libfuzzer_sys::fuzz_target;
use ours_wire::yamux;

fuzz_target!(|data: &[u8]| {
    let Some(header) = data.first_chunk::<{ yamux::HEADER }>() else {
        return;
    };
    let Ok(read) = yamux::decode(header) else {
        return;
    };
    assert_eq!(
        &yamux::encode(read.kind, read.flags, read.stream, read.length),
        header
    );
});
