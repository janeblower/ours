//! Mux.Cool frames as the client and VLESS's XUDP read them: each frame parsed off the front of
//! what is left, until one is cut short or refused.

#![no_main]

use libfuzzer_sys::fuzz_target;
use ours_mod_mux::cool::Frame;

fuzz_target!(|data: &[u8]| {
    let mut rest = data;
    while let Ok(Some(frame)) = Frame::parse(rest) {
        assert!(
            frame.len <= rest.len() && frame.data.as_ref().is_none_or(|data| data.end <= frame.len)
        );
        rest = &rest[frame.len..];
    }
});
