//! Reads the server name and checks the session ID signature of a ClientHello record a peer sent.

#![no_main]

use libfuzzer_sys::fuzz_target;
use ours_mod_shadowtls::frame::{server_name, verify_client_hello};

fuzz_target!(|data: &[u8]| {
    let _ = server_name(data);
    let passwords = ["one".to_string(), "two".to_string()];
    if let Ok(index) = verify_client_hello(data, &passwords) {
        assert!(index < passwords.len());
    }
});
