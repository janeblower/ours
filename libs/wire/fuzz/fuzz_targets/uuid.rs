//! Reads any text as a UUID; what reads formats back to a canonical text that reads the same.

#![no_main]

use libfuzzer_sys::fuzz_target;
use ours_wire::uuid;

fuzz_target!(|data: &[u8]| {
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    let Some(parsed) = uuid::parse(text) else {
        return;
    };
    let canonical = uuid::format(&parsed);
    assert_eq!(canonical.len(), 36);
    assert_eq!(uuid::parse(&canonical), Some(parsed));
});
