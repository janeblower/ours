//! Reads the request a client opens a VLESS connection with and writes it back. A flow too long
//! for the one-byte length the writer gives it is not written.

#![no_main]

use libfuzzer_sys::fuzz_target;
use ours_mod_vless::protocol::{read_request, write_request};

fuzz_target!(|data: &[u8]| {
    let Ok(Some((request, used))) = read_request(data) else {
        return;
    };
    assert!(used <= data.len());
    if request.flow.len() >= 100 {
        return;
    }
    let mut out = Vec::new();
    write_request(&request, &mut out).expect("a request that was read fits");
    assert_eq!(read_request(&out), Ok(Some((request, out.len()))));
});
