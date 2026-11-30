//! What a sing-mux server reads before the session and at the start of each stream, and what a
//! client reads back: nothing takes more than given, and a request reads back as it was written.

#![no_main]

use libfuzzer_sys::fuzz_target;
use ours_wire::sing_mux::{MAX_ERROR_MESSAGE, Request, Response, ResponseReader, StreamRequest};

fuzz_target!(|data: &[u8]| {
    if let Ok((request, used)) = Request::decode(data) {
        assert!(used <= data.len());
        if !request.padding {
            assert_eq!(request.encode(b""), data[..used]);
        }
    }
    if let Ok(Some((request, used))) = StreamRequest::decode(data) {
        assert!(used <= data.len());
        let _ = request.encode(&mut Vec::new());
    }
    let mut reader = ResponseReader::default();
    for &byte in data {
        match reader.push(byte) {
            Ok(None) => {}
            Ok(Some(Response::Error(len))) => {
                assert!(len as u64 <= MAX_ERROR_MESSAGE);
                break;
            }
            Ok(Some(Response::Success)) | Err(_) => break,
        }
    }
});
