//! Writes a message the input spells, its names sharing suffixes, and compares the bytes with
//! the plainest compressing writer (`tests/compress.rs`).

#![no_main]

use libfuzzer_sys::fuzz_target;

#[path = "../../tests/compress.rs"]
mod compress;

fuzz_target!(|data: &[u8]| compress::check(data));
