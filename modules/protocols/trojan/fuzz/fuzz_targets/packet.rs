//! Reads one packet of a Trojan UDP association and writes it back.

#![no_main]

use libfuzzer_sys::fuzz_target;
use ours_mod_trojan::protocol::read_packet;

fuzz_target!(|data: &[u8]| {
    let Ok(Some((packet, used))) = read_packet(data) else {
        return;
    };
    assert!(used <= data.len());
    let out = packet
        .encode()
        .expect("a packet that was read is short enough");
    assert_eq!(read_packet(&out), Ok(Some((packet, out.len()))));
});
