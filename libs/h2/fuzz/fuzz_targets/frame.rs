//! Parses frame payloads: whatever is accepted lies within the payload and writes back the same.

#![no_main]

use libfuzzer_sys::fuzz_target;
use ours_h2::frame::{self, HEADER_LEN, Head, Settings};

fuzz_target!(|input: (u8, u8, Vec<u8>)| {
    let (kind, flags, payload) = input;
    if let Ok(range) = frame::content(kind, flags, &payload) {
        assert!(
            range.start <= range.end && range.end <= payload.len(),
            "{range:?} of {}",
            payload.len()
        );
    }
    if let Ok(settings) = Settings::parse(&payload) {
        let mut out = Vec::new();
        settings.put(&mut out);
        let head = Head::parse(out[..HEADER_LEN].try_into().unwrap());
        assert_eq!(head.len as usize, out.len() - HEADER_LEN);
        assert_eq!(Settings::parse(&out[HEADER_LEN..]).unwrap(), settings);
    }
    if let Ok(head) = <&[u8; HEADER_LEN]>::try_from(payload.get(..HEADER_LEN).unwrap_or_default()) {
        let parsed = Head::parse(head);
        assert_eq!(Head::parse(&parsed.encode()), parsed);
    }
    let _ = frame::window_update(&payload);
    let _ = frame::rst_stream(&payload);
    let _ = frame::goaway(&payload);
    let _ = frame::ping(&payload);
});
