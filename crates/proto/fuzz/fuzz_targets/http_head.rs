//! Reads the head of an HTTP/1.x request a client sent to the proxy: a complete head leaves what
//! followed it as the end of the input, and the same head must read the same with bytes after it.

#![no_main]

use libfuzzer_sys::fuzz_target;
use ours_proto::http::head::{self, Read};

fuzz_target!(|data: &[u8]| {
    let Read::Done { request, rest } = head::parse(data, 0) else {
        return;
    };
    assert!(data.ends_with(&rest));
    let used = data.len() - rest.len();
    let mut longer = data[..used].to_vec();
    longer.extend_from_slice(b"GET / HTTP/1.1\r\n\r\n");
    match head::parse(&longer, 0) {
        Read::Done { request: again, .. } => assert_eq!(again, request),
        _ => panic!("a complete head stopped reading with bytes after it"),
    }
    request.close();
    request.keep_alive();
    request.is_upgrade();
    request.header("host");
});
