//! A QUIC client's handshake fed a server's CRYPTO data in pieces: never a panic, and a failure
//! stays.

#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| ours_tls13::fuzzing::quic_client(data));
