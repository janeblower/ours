//! Reads text as /etc/hosts: every name is canonical and has an address.

#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| ours_mod_dns::fuzzing::hosts(&String::from_utf8_lossy(data)));
