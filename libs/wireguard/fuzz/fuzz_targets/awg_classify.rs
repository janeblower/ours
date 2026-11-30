//! Any datagram, alone or in a batch, through AmneziaWG's classification under the obfuscation
//! the first bytes pick: never a panic, and a kind found lies within the datagram.

#![no_main]

use libfuzzer_sys::fuzz_target;
use ours_wireguard::awg::{Awg, NONCE_LEN, Params};
use ours_wireguard::ext::Wire;
use ours_wireguard::range::Range;

fuzz_target!(|input: (u8, u8, u8, Vec<u8>)| {
    let (shape, lengths, step, mut batch) = input;
    let protected = shape & 1 != 0;
    let mut params = Params {
        random_trailers: shape & 2 != 0,
        header_key: protected.then_some([shape; 32]),
        ..Params::default()
    };
    if shape & 4 != 0 {
        params.headers = ["100-200", "300-400", "500-600", "700-4000000000"]
            .map(|text| Range::parse(text).unwrap().unwrap());
    }
    let floor = if protected { NONCE_LEN } else { 0 };
    params.prefix = [0, 2, 4, 6].map(|shift| usize::from(lengths >> shift & 3) * 7 + floor);
    let Ok(awg) = Awg::new(params) else { return };
    let mut datagram = batch.clone();
    if let Some((_, prefix)) = awg.classify(&mut datagram) {
        assert!(prefix <= datagram.len());
    }
    let step = usize::from(step.max(1));
    let mut out = Vec::new();
    awg.classify_batch(&mut batch, step, &mut out);
    assert_eq!(out.len(), batch.len().div_ceil(step));
});
