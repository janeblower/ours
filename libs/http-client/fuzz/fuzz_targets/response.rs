//! Reads a response head and its body off arbitrary bytes. A body that was read stays within the
//! limit, and one framed by `Content-Length` is exactly that long: a hostile length or chunk
//! size cannot make the reader hand back more than the caller allowed.

#![no_main]

use libfuzzer_sys::fuzz_target;
use ours_http_client::http1::{Body, read_head};
use tokio::io::{AsyncReadExt, BufReader};

fuzz_target!(|data: &[u8]| {
    let Some((&shift, data)) = data.split_first() else {
        return;
    };
    let max = 1u64 << (shift % 16);
    let runtime = tokio::runtime::Builder::new_current_thread()
        .build()
        .unwrap();
    runtime.block_on(async {
        let mut reader = BufReader::with_capacity(1 + usize::from(shift >> 4), data);
        let Ok(head) = read_head(&mut reader).await else {
            return;
        };
        let declared = head
            .header("Content-Length")
            .and_then(|length| std::str::from_utf8(length).ok()?.parse::<u64>().ok());
        let chunked = head
            .header("Transfer-Encoding")
            .is_some_and(|coding| coding.eq_ignore_ascii_case(b"chunked"));
        let Ok(mut body) = Body::new(reader, &head, max) else {
            return;
        };
        let mut out = Vec::new();
        let result = body.read_to_end(&mut out).await;
        assert!(out.len() as u64 <= max, "{} > {max}", out.len());
        let framed = !matches!(head.status, 100..=199 | 204 | 304);
        if let (Ok(_), Some(declared), false, true) = (&result, declared, chunked, framed) {
            assert_eq!(out.len() as u64, declared);
        }
    });
});
