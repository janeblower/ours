//! Reads a Hysteria UDP message, writes it back, and cuts it in pieces, in any order, that the
//! defragger must put together again.

#![no_main]

use libfuzzer_sys::fuzz_target;
use ours_mod_hysteria::protocol::Codec;
use ours_quic::udp::{Codec as _, Defragger, split};

fuzz_target!(|data: &[u8]| {
    let Some((&limit, data)) = data.split_first() else {
        return;
    };
    let Ok(Some(message)) = Codec::decode(data) else {
        return;
    };
    let mut message = message;
    message.fragment = 0;
    message.fragments = 1;
    let pieces = split::<Codec>(&message, usize::from(limit) + 16).unwrap();
    let mut pieces: Vec<_> = pieces
        .iter()
        .map(|piece| Codec::decode(piece).unwrap().unwrap())
        .collect();
    if pieces.len() == 1 {
        assert_eq!(pieces[0], message);
    }
    if limit & 1 == 1 {
        pieces.reverse();
    }
    let mut defragger = Defragger::default();
    let mut done = None;
    for piece in pieces {
        assert_eq!(piece.destination, message.destination);
        done = defragger.feed(piece);
    }
    let done = done.expect("the pieces of a message put it back");
    assert_eq!(done, message);
});
