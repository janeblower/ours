//! Feeds fragments in any order, count and time to a reassembler and cuts packets into pieces:
//! nothing panics, a whole packet is made of the data fed for it, and the pieces of a packet
//! fit the limit and join back into it.

#![no_main]

use std::time::{Duration, Instant};

use libfuzzer_sys::fuzz_target;
use ours_wire::frag::{self, Defragger, Fragment, Meta, Variant};

fuzz_target!(|data: &[u8]| {
    let Some((&flags, mut rest)) = data.split_first() else {
        return;
    };
    let variant = Variant {
        age: Duration::from_secs(10),
        meta: if flags & 1 == 0 {
            Meta::First
        } else {
            Meta::Last
        },
    };
    let mut defragger = Defragger::new(variant);
    let mut now = Instant::now();
    let mut fed = 0usize;
    while let [step, key, index, count, meta, length, tail @ ..] = rest {
        let length = usize::from(length & 15).min(tail.len());
        let (piece, tail) = tail.split_at(length);
        rest = tail;
        now += Duration::from_millis(u64::from(*step) * 100);
        fed += length;
        let fragment = Fragment {
            index: *index,
            count: *count,
            meta: *meta,
            data: piece.to_vec(),
        };
        if let Some((_, whole)) = defragger.feed(now, *key, fragment) {
            assert!(!whole.is_empty());
            assert!(whole.len() <= fed);
        }
    }
    let header = usize::from(flags >> 1);
    let limit = header + rest.len() / 3;
    if let Some(pieces) = frag::pieces(rest, header, limit) {
        let pieces: Vec<_> = pieces.collect();
        assert!(pieces.len() > 1);
        assert!(
            pieces
                .iter()
                .all(|piece| piece.data.len() <= limit - header)
        );
        let joined: Vec<u8> = pieces
            .iter()
            .flat_map(|piece| piece.data)
            .copied()
            .collect();
        assert_eq!(joined, rest);
    }
});
