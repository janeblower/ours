//! A client and a REALITY server over a relay that damages, drops, repeats, reorders and cuts
//! their records, then data each way: untouched it all arrives, touched it may fail but never
//! arrives altered.

#![no_main]

use libfuzzer_sys::arbitrary::Arbitrary;
use libfuzzer_sys::fuzz_target;
use ours_tls13::fuzzing::{Edit, handshake_pair};

#[derive(Arbitrary, Debug)]
struct Change {
    kind: u8,
    record: u8,
    at: u16,
    byte: u8,
    body: Vec<u8>,
}

#[derive(Arbitrary, Debug)]
struct Input {
    to_server: Vec<Change>,
    to_client: Vec<Change>,
    client_data: Vec<u8>,
    server_data: Vec<u8>,
}

fn edits(changes: &[Change]) -> Vec<Edit> {
    changes
        .iter()
        .take(4)
        .map(|change| Edit {
            kind: change.kind,
            record: usize::from(change.record % 12),
            at: usize::from(change.at),
            byte: change.byte,
            body: change.body.clone(),
        })
        .collect()
}

fuzz_target!(|input: Input| {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .start_paused(true)
        .build()
        .unwrap();
    let limit = |data: &[u8]| data[..data.len().min(40_000)].to_vec();
    runtime.block_on(handshake_pair(
        &edits(&input.to_server),
        &edits(&input.to_client),
        &limit(&input.client_data),
        &limit(&input.server_data),
    ));
});
