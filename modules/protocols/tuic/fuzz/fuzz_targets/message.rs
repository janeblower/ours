//! Reads a TUIC UDP message from a datagram and from a stream, writes it back, and cuts it in
//! pieces the defragger must put together again.

#![no_main]

use libfuzzer_sys::fuzz_target;
use ours_mod_tuic::protocol::{Defragger, Message};

fuzz_target!(|data: &[u8]| {
    let Some((&limit, data)) = data.split_first() else {
        return;
    };
    let runtime = tokio::runtime::Builder::new_current_thread()
        .build()
        .unwrap();
    let streamed = runtime.block_on(Message::read(&mut &data[..]));
    let Ok(message) = Message::decode(data) else {
        return;
    };
    if let Ok(streamed) = streamed {
        assert_eq!(streamed, message);
    }
    let encoded = message.encode().expect("a message that was read fits");
    assert_eq!(Message::decode(&encoded[2..]).ok().as_ref(), Some(&message));
    let mut message = message;
    message.fragment = 0;
    message.fragments = 1;
    let pieces = message.clone().split(usize::from(limit) + 16);
    let mut defragger = Defragger::default();
    let mut done = None;
    for piece in pieces {
        done = defragger.feed(piece);
    }
    let done = done.expect("the pieces of a message put it back");
    assert_eq!(
        (done.destination, done.data),
        (message.destination, message.data)
    );
});
