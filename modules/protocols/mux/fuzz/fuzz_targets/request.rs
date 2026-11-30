//! What a sing-mux server reads at the start of each stream: the flags and destination of a
//! stream, read off the connection a part at a time.

#![no_main]

use std::future::Future;
use std::pin::pin;
use std::task::{Context, Poll, Waker};

use libfuzzer_sys::fuzz_target;
use ours_mod_mux::protocol::read_stream_request;

fuzz_target!(|data: &[u8]| {
    // A slice is always ready, so the read finishes in one poll.
    let mut reader = data;
    let read = pin!(read_stream_request(&mut reader));
    assert!(matches!(
        read.poll(&mut Context::from_waker(Waker::noop())),
        Poll::Ready(_)
    ));
});
