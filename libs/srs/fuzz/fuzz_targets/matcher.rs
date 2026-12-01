//! Builds the domain and AdGuard matchers from rules the input spells and looks names up in
//! them and in what they write, against the rules tried one by one (`tests/model.rs`).

#![no_main]

use libfuzzer_sys::fuzz_target;

#[path = "../../tests/model.rs"]
mod model;

fuzz_target!(|data: &[u8]| model::check(data));
