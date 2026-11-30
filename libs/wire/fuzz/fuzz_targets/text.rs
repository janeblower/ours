//! Splits `host:port` text and reads the host, then checks what
//! splitting promises: the host is part of the text, and an address written back splits and
//! reads as the same address and port.

#![no_main]

use libfuzzer_sys::fuzz_target;
use ours_wire::addr::text;
use ours_wire::addr::{Address, Host};

fuzz_target!(|data: &[u8]| {
    let Ok(written) = std::str::from_utf8(data) else {
        return;
    };
    let Ok((host, port)) = text::split(written) else {
        return;
    };
    assert!(written.contains(host));
    let Some(port) = port.and_then(text::port) else {
        return;
    };
    let address = Address {
        host: text::host(host),
        port,
    };
    if let Host::Ip(ip) = address.host {
        let again = address.to_string();
        let (host, again_port) = text::split(&again).expect("a written address splits");
        assert_eq!(text::host(host), Host::Ip(ip));
        assert_eq!(again_port.and_then(text::port), Some(port));
    }
});
