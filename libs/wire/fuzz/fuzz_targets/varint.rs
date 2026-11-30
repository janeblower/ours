//! Reads both kinds of varint; what reads takes no more than given and, written back in the
//! shortest form, reads as the same value.

#![no_main]

use libfuzzer_sys::fuzz_target;
use ours_wire::varint::{leb128, quic};

fuzz_target!(|data: &[u8]| {
    if let Ok(Some((value, used))) = leb128::get(data) {
        assert!(used <= data.len().min(leb128::MAX_LEN));
        let mut out = Vec::new();
        leb128::put(&mut out, value);
        assert!(out.len() <= used);
        assert_eq!(leb128::get(&out), Ok(Some((value, out.len()))));
    }
    if let Some((value, used)) = quic::get(data) {
        assert!(used <= data.len());
        assert!(value <= quic::MAX);
        let mut out = Vec::new();
        quic::put(&mut out, value);
        assert!(out.len() <= used);
        assert_eq!(quic::get(&out), Some((value, out.len())));
    }
});
