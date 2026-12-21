//! Reads a TUIC UDP message from a datagram and from a stream, writes it back, and cuts it in
//! pieces the defragger must put together again.

#![no_main]

use libfuzzer_sys::fuzz_target;
use ours_mod_tuic::protocol::{self, Codec};
use ours_quic::udp::{Codec as _, Defragger, split};

fuzz_target!(|data: &[u8]| {
    let Some((&limit, data)) = data.split_first() else {
        return;
    };
    let runtime = tokio::runtime::Builder::new_current_thread()
        .build()
        .unwrap();
    let streamed = runtime.block_on(protocol::read(&mut &data[..]));
    let Ok(message) = protocol::decode(data) else {
        return;
    };
    if let Ok(streamed) = streamed {
        assert_eq!(streamed, message);
    }
    let mut message = message;
    message.fragment = 0;
    message.fragments = 1;
    let pieces =
        split::<Codec>(&message, usize::from(limit) + 16).expect("a message that was read fits");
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
