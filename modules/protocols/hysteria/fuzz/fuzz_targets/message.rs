//! Reads a Hysteria UDP message, writes it back, and cuts it in pieces, in any order, that the
//! defragger must put together again.

#![no_main]

use libfuzzer_sys::fuzz_target;
use ours_mod_hysteria::protocol::{Defragger, Message};

fuzz_target!(|data: &[u8]| {
    let Some((&limit, data)) = data.split_first() else {
        return;
    };
    let Ok(message) = Message::decode(data) else {
        return;
    };
    assert_eq!(
        Message::decode(&message.encode()).ok().as_ref(),
        Some(&message)
    );
    let mut message = message;
    message.fragment = 0;
    message.fragments = 1;
    let mut pieces = message.clone().split(usize::from(limit) + 16);
    for piece in &pieces {
        assert_eq!(Message::decode(&piece.encode()).ok().as_ref(), Some(piece));
    }
    if limit & 1 == 1 {
        pieces.reverse();
    }
    let mut defragger = Defragger::default();
    let mut done = None;
    for piece in pieces {
        done = defragger.feed(piece);
    }
    let done = done.expect("the pieces of a message put it back");
    assert_eq!(
        (done.session, done.host, done.port, done.packet, done.data),
        (
            message.session,
            message.host,
            message.port,
            message.packet,
            message.data
        )
    );
});
