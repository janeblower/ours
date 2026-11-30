//! Cuts a ShadowTLS peer's bytes into TLS records: the records and what is left over are the
//! input again, in order.

#![no_main]

use libfuzzer_sys::fuzz_target;
use ours_mod_shadowtls::frame::Frames;

fuzz_target!(|data: &[u8]| {
    let mut frames = Frames::with(data.to_vec());
    let mut joined = Vec::new();
    while let Some(frame) = frames.take() {
        assert!(frame.len() >= 5);
        joined.extend(frame);
    }
    joined.extend(frames.into_rest());
    assert_eq!(joined, data);
});
