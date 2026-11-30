//! A client's 64 bytes under one of a few secrets, built the way a client builds them and then
//! damaged. Bytes 8..56 key both ciphers, so a change there gives an unrelated result; the rest
//! of the handshake is malleable, and an accepted one must read as the damage predicts.

#![no_main]

use arbitrary::Arbitrary;
use ctr::cipher::StreamCipher;
use libfuzzer_sys::fuzz_target;
use ours_mod_mtproto::obfs::{HANDSHAKE, accept, pair};

const SECRETS: [[u8; 16]; 3] = [[0; 16], [0xff; 16], [0x5a; 16]];
const TAGS: [[u8; 4]; 3] = [[0xef; 4], [0xee; 4], [0xdd; 4]];

#[derive(Arbitrary, Debug)]
struct Input {
    secret: u8,
    tag: u8,
    dc: i16,
    nonce: [u8; 56],
    damage: Vec<(u8, u8)>,
    payload: Vec<u8>,
}

fuzz_target!(|input: Input| {
    let secret = &SECRETS[usize::from(input.secret) % SECRETS.len()];
    let tag = TAGS[usize::from(input.tag) % TAGS.len()];
    let mut wire = [0u8; HANDSHAKE];
    wire[..56].copy_from_slice(&input.nonce);
    wire[56..60].copy_from_slice(&tag);
    wire[60..62].copy_from_slice(&input.dc.to_le_bytes());

    let (mut client_write, mut client_read) = pair(&wire, Some(secret));
    let mut sealed = wire;
    client_write.apply_keystream(&mut sealed);
    wire[56..].copy_from_slice(&sealed[56..]);

    let mut mask = [0u8; HANDSHAKE];
    for &(at, xor) in input.damage.iter().take(8) {
        mask[usize::from(at) % HANDSHAKE] ^= xor;
    }
    let keyed = mask[8..56].iter().any(|&b| b != 0);
    let mut damaged = wire;
    damaged.iter_mut().zip(mask).for_each(|(b, m)| *b ^= m);

    let accepted = accept(&damaged, secret);
    if keyed {
        return;
    }
    let mut expected_tag = tag;
    expected_tag
        .iter_mut()
        .zip(&mask[56..60])
        .for_each(|(b, m)| *b ^= m);
    let expected_dc = input.dc ^ i16::from_le_bytes([mask[60], mask[61]]);
    let Some(mut accepted) = accepted else {
        assert!(!TAGS.contains(&expected_tag));
        return;
    };
    assert_eq!(accepted.tag, expected_tag);
    assert_eq!(accepted.dc, expected_dc);

    let mut up = input.payload.clone();
    client_write.apply_keystream(&mut up);
    accepted.read.apply_keystream(&mut up);
    assert_eq!(up, input.payload);
    let mut down = input.payload.clone();
    accepted.write.apply_keystream(&mut down);
    client_read.apply_keystream(&mut down);
    assert_eq!(down, input.payload);
});
