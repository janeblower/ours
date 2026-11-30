//! A client's first records, as the REALITY server reads its ClientHello from them: never a panic.

#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|records: &[u8]| ours_tls13::fuzzing::client_hello(records));
