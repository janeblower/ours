//! A subscription a provider wrapped in base64, standard or URL-safe, padded or not, with or
//! without line breaks, reads as the plain content does.

#![no_main]

use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD};
use libfuzzer_sys::fuzz_target;
use ours_mod_subscriptions::{decode_base64, parse};

fuzz_target!(|data: &[u8]| {
    let Some((&mode, plain)) = data.split_first() else {
        return;
    };
    // The plain content is read as base64 itself when it happens to be some, and that is a
    // different input.
    if plain.is_empty() || decode_base64(&String::from_utf8_lossy(plain)).is_some() {
        return;
    }
    let mut wrapped = match mode & 3 {
        0 => STANDARD.encode(plain),
        1 => STANDARD_NO_PAD.encode(plain),
        2 => URL_SAFE.encode(plain),
        _ => URL_SAFE_NO_PAD.encode(plain),
    };
    if mode & 4 != 0 {
        wrapped = wrapped
            .as_bytes()
            .chunks(76)
            .map(|line| std::str::from_utf8(line).unwrap())
            .collect::<Vec<_>>()
            .join("\r\n");
    }
    let supported = |_: &str| true;
    assert_eq!(
        parse(wrapped.as_bytes(), &supported),
        parse(plain, &supported),
        "mode {mode}"
    );
});
