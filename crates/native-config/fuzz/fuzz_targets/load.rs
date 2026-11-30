//! Loads a native configuration (YAML, which takes JSON too) with the decoders every module of the
//! application registers. Loading the same text twice gives the same configuration, warnings and
//! origins, or the same error; an error that points into the text points inside it, on characters,
//! and prints with its line and column.

#![no_main]

use std::sync::LazyLock;

use libfuzzer_sys::fuzz_target;
use ours_native_config::{Error, Loaded, load_with};

#[path = "../../tests/common/mod.rs"]
mod common;

static DECODERS: LazyLock<ours_native_config::Decoders> = LazyLock::new(common::decoders);

fn summary(result: &Result<Loaded, Error>) -> String {
    match result {
        Ok(loaded) => format!("{:?} {:?} {:?}", loaded.config, loaded.warnings, loaded.origins),
        Err(error) => format!("{:?} {:?} {}", error.span, error.first, error.message),
    }
}

fuzz_target!(|data: &[u8]| {
    let Ok(source) = std::str::from_utf8(data) else {
        return;
    };
    let result = load_with(source, &DECODERS);
    if let Err(error) = &result {
        for span in [error.span, error.first].into_iter().flatten() {
            assert!(
                span.start <= span.end && span.end <= source.len(),
                "{span:?} is outside a text of {} bytes: {}",
                source.len(),
                error.message
            );
            assert!(
                source.is_char_boundary(span.start) && source.is_char_boundary(span.end),
                "{span:?} is inside a character: {}",
                error.message
            );
        }
        let _ = error.located(source.as_bytes());
    }
    let again = load_with(source, &DECODERS);
    assert_eq!(summary(&result), summary(&again));
});
