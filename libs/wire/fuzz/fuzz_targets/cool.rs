//! mux.cool frames parsed off the front of what is left, until one is cut short or refused:
//! every frame and its data lie inside what was given.

#![no_main]

use libfuzzer_sys::fuzz_target;
use ours_wire::cool::Frame;

fuzz_target!(|data: &[u8]| {
    let mut rest = data;
    while let Ok(Some(frame)) = Frame::parse(rest) {
        assert!(frame.len >= 6 && frame.len <= rest.len());
        assert!(frame.data.as_ref().is_none_or(|data| data.end == frame.len));
        rest = &rest[frame.len..];
    }
});
