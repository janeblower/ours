//! Reads what a Hysteria2 client sends to open a TCP stream, and the answer a server gives, from
//! memory; the request a client writes must read back as the destination it names.

#![no_main]

use libfuzzer_sys::fuzz_target;
use ours_mod_hysteria2::protocol::{read_tcp_request, read_tcp_response, tcp_request};

fuzz_target!(|data: &[u8]| {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .build()
        .unwrap();
    runtime.block_on(async {
        if let Some(destination) = read_tcp_request(&mut &data[..])
            .await
            .ok()
            // A domain read out of brackets that starts with one and has no colon has no text
            // form: `[x` is written as `net.JoinHostPort` writes it, `[x:80`, which is unclosed.
            .filter(|destination| {
                let host = destination.address().host.to_string();
                !host.starts_with('[') || host.contains(':')
            })
        {
            // The frame type 0x401 takes two bytes; the reader starts past it.
            let request = tcp_request(&destination);
            let again = read_tcp_request(&mut &request[2..])
                .await
                .expect("what was written reads");
            assert_eq!(again, destination);
        }
        let _ = read_tcp_response(&mut &data[..]).await;
    });
});
