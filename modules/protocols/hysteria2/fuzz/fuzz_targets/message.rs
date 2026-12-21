//! Reads a Hysteria2 UDP message, writes it back, and cuts it in pieces the defragger must put
//! together again.

#![no_main]

use libfuzzer_sys::fuzz_target;
use ours_mod_hysteria2::protocol::Codec;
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
    if let [whole] = &pieces[..] {
        assert_eq!(Codec::decode(whole).unwrap().as_ref(), Some(&message));
    }
    let mut defragger = Defragger::default();
    let mut done = None;
    for piece in pieces {
        done = defragger.feed(Codec::decode(&piece).unwrap().unwrap());
    }
    let done = done.expect("the pieces of a message put it back");
    assert_eq!(
        (done.destination, done.data),
        (message.destination, message.data)
    );
});
