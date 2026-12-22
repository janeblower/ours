//! Reads a stream's `Connect` request, the first thing a client sends on a stream: what was read
//! is written back as it reads again, all of it. An IPv4-mapped IPv6 address reads as IPv4.

#![no_main]

use libfuzzer_sys::fuzz_target;
use ours_mod_tuic::protocol;

fuzz_target!(|data: &[u8]| {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .build()
        .unwrap();
    let mut reader = data;
    let Ok(destination) = runtime.block_on(protocol::read_connect(&mut reader)) else {
        return;
    };
    let written = protocol::connect(&destination).unwrap();
    let mut again = &written[..];
    let reread = runtime
        .block_on(protocol::read_connect(&mut again))
        .unwrap();
    assert_eq!((reread, again.len()), (destination, 0));
});
