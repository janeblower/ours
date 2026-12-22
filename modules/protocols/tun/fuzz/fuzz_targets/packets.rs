//! Runs packets a LAN client sent through the tun stack, each behind a 16-bit length: what it
//! writes back keeps its length and a right IPv4 header checksum.

#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_io()
        .build()
        .unwrap();
    let _entered = runtime.enter();
    ours_mod_tun::fuzzing::packets(data);
});
