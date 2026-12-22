//! A wg-quick configuration file as anyone may write it: reading it panics on nothing, and a
//! file that reads takes its first peer appended once more, which reads back the same, and
//! removed by key, each change leaving a file that reads with one peer more or less.

#![no_main]

use libfuzzer_sys::fuzz_target;
use ours_mod_wireguard::conf::{append_peer, parse, peer_section, remove_peer};

fuzz_target!(|data: &[u8]| {
    let text = String::from_utf8_lossy(data);
    let Ok(file) = parse("wg0.conf", &text) else {
        return;
    };
    let Some(peer) = file.peers.first() else {
        return;
    };
    let appended = append_peer(&text, peer);
    let more = parse("wg0.conf", &appended).expect("a file with a peer appended reads");
    assert_eq!(more.peers.len(), file.peers.len() + 1);
    // What is written reads back as what writes the same: `PersistentKeepalive = 0` is no line.
    assert_eq!(more.peers.last().map(peer_section), Some(peer_section(peer)));
    let unique = file
        .peers
        .iter()
        .filter(|other| other.public_key == peer.public_key)
        .count()
        == 1;
    if unique && !peer.public_key.is_empty() {
        let removed = remove_peer("wg0.conf", &text, &peer.public_key).unwrap();
        let fewer = parse("wg0.conf", &removed).expect("a file with a peer removed reads");
        assert_eq!(fewer.peers.len(), file.peers.len() - 1);
        assert!(fewer.peers.iter().all(|other| other.public_key != peer.public_key));
    }
});
