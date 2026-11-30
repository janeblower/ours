//! Reads a message and writes it back: what was read must read the same again.

#![no_main]

use libfuzzer_sys::fuzz_target;
use ours_mod_dns::Message;

fuzz_target!(|data: &[u8]| {
    if let Ok(message) = Message::parse(data) {
        assert_eq!(Message::parse(&message.write()).as_ref(), Ok(&message));
        message.addresses();
        message.rcode();
    }
});
