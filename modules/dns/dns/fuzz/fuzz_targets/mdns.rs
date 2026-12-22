//! Reads a datagram as an mDNS answer from the LAN, which anyone there may send.

#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| ours_mod_dns::fuzzing::mdns_response(data));
