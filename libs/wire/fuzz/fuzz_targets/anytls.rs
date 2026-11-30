//! Reads a AnyTLS header: what reads writes back as the same bytes.

#![no_main]

use libfuzzer_sys::fuzz_target;
use ours_wire::anytls;

fuzz_target!(|data: &[u8]| {
    let Some(header) = data.first_chunk::<{ anytls::HEADER }>() else {
        return;
    };
    let read = anytls::decode(header);
    assert_eq!(
        &anytls::encode(read.command, read.stream, usize::from(read.length)),
        header
    );
});
