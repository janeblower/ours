//! Reads text as /etc/resolv.conf: servers and options stay within their bounds.

#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| ours_mod_dns::fuzzing::resolv_conf(&String::from_utf8_lossy(data)));
