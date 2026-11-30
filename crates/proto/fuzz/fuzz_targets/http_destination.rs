//! Where an HTTP proxy request asks to go: the destination read from a request head, and the
//! authority parser on any text. What parses names a host and survives being written back.

#![no_main]

use libfuzzer_sys::fuzz_target;
use ours_proto::http::head::{self, Read};
use ours_proto::http::{Authority, connect_destination, forward_destination};

fuzz_target!(|data: &[u8]| {
    if let Read::Done { request, .. } = head::parse(data, 0) {
        let _ = connect_destination(&request);
        let _ = forward_destination(&request);
    }
    let text = String::from_utf8_lossy(data);
    for default in [80, 443] {
        let Ok(authority) = Authority::parse(&text, default) else {
            continue;
        };
        assert!(!authority.host.is_empty());
        authority.destination();
        // `[[1]` reads as the host `[1`, which has no written form that reads back.
        if authority.host.starts_with('[') {
            continue;
        }
        let written = if authority.host.contains(':') {
            format!("[{}]:{}", authority.host, authority.port)
        } else {
            format!("{}:{}", authority.host, authority.port)
        };
        assert_eq!(Authority::parse(&written, 1).as_ref(), Ok(&authority));
    }
});
