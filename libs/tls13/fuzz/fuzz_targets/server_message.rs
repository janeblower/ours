//! A server's handshake message, through each parser and certificate decompressor of the
//! client: never a panic.

#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|message: &[u8]| ours_tls13::fuzzing::server_message(message));
