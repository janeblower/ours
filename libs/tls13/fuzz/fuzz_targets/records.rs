//! Records sealed and maybe damaged, read in chunks of any size: what comes out of the stream
//! is the same as read whole, and undamaged it is what went in.

#![no_main]

use libfuzzer_sys::arbitrary::Arbitrary;
use libfuzzer_sys::fuzz_target;
use ours_tls13::fuzzing::records;

#[derive(Arbitrary, Debug)]
struct Input {
    suite: u8,
    messages: Vec<(Vec<u8>, u8, u8)>,
    flips: Vec<(u32, u8)>,
    chunks: Vec<u16>,
    reads: Vec<u16>,
}

fuzz_target!(|input: Input| {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .build()
        .unwrap();
    let sizes = |sizes: &[u16]| {
        sizes
            .iter()
            .take(64)
            .map(|&n| usize::from(n))
            .collect::<Vec<_>>()
    };
    let flips: Vec<_> = input
        .flips
        .iter()
        .take(4)
        .map(|&(at, xor)| (at as usize, xor))
        .collect();
    runtime.block_on(records(
        usize::from(input.suite),
        &input.messages[..input.messages.len().min(8)],
        &flips,
        &sizes(&input.chunks),
        &sizes(&input.reads),
    ));
});
