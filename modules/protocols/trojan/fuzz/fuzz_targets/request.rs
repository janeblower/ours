//! Reads the header a client opens a Trojan connection with and writes it back: what was read
//! took no more than was given and must read the same again.

#![no_main]

use libfuzzer_sys::fuzz_target;
use ours_mod_trojan::protocol::read_request;

fuzz_target!(|data: &[u8]| {
    let Ok(Some((request, used))) = read_request(data) else {
        return;
    };
    assert!(used <= data.len());
    let out = request.encode();
    assert_eq!(read_request(&out), Ok(Some((request, out.len()))));
});
