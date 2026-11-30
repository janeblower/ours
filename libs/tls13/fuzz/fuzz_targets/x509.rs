//! A certificate chain, a root and a signature of the server's, as the client's verifier takes
//! them: never a panic.

#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| ours_tls13::fuzzing::x509(data));
