//! A genuine REALITY ClientHello, changed where the input says, through the server's checks of
//! it: the client's own hello is taken as the settings say, any other is never taken.

#![no_main]

use libfuzzer_sys::arbitrary::Arbitrary;
use libfuzzer_sys::fuzz_target;
use ours_tls13::fuzzing::{Auth, reality_auth};

#[derive(Arbitrary, Debug)]
struct Input {
    short_id: [u8; 8],
    listed: bool,
    other_ids: Vec<[u8; 8]>,
    named: bool,
    skew_secs: i32,
    max_difference_secs: u16,
    flips: Vec<(u16, u8)>,
    split: u16,
}

fuzz_target!(|input: Input| {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .start_paused(true)
        .build()
        .unwrap();
    let flips: Vec<_> = input
        .flips
        .iter()
        .take(8)
        .map(|&(at, xor)| (usize::from(at), xor))
        .collect();
    runtime.block_on(reality_auth(&Auth {
        short_id: input.short_id,
        listed: input.listed,
        other_ids: &input.other_ids,
        named: input.named,
        skew_secs: input.skew_secs,
        max_difference_secs: input.max_difference_secs,
        flips: &flips,
        split: usize::from(input.split),
    }));
});
