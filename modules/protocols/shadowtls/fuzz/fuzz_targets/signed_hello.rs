//! A ClientHello signed the way a client signs it, for one of a few passwords, then damaged. The
//! signature covers everything of the record but its first byte's neighbours (version and
//! length), so a change anywhere else, or a cut, must be refused; an intact hello names its user
//! and its server. A ServerHello built beside it checks the TLS 1.3 test, and the hash a v2
//! client proves itself with must match what the server relayed, however it was chunked.

#![no_main]

use arbitrary::Arbitrary;
use libfuzzer_sys::fuzz_target;
use ours_mod_shadowtls::frame::{
    selects_tls13, server_name, server_random, sign_client_hello, verify_client_hello,
};
use ours_mod_shadowtls::v2::{HashRead, Relayed};
use tokio::io::AsyncReadExt;

const PASSWORDS: [&str; 3] = ["one", "two", "three"];
const HEADER: usize = 5;

#[derive(Arbitrary, Debug)]
struct Input {
    user: u8,
    random: [u8; 32],
    sni: Option<Vec<u8>>,
    versions: bool,
    opaque: Vec<u8>,
    damage: Vec<(u16, u8)>,
    cut: Option<u16>,
    server_random: [u8; 32],
    session_id: Vec<u8>,
    selected: u8,
    opaque_first: bool,
    relayed: Vec<Vec<u8>>,
    read_size: u8,
    flip: u8,
}

fn extension(kind: u16, body: &[u8], out: &mut Vec<u8>) {
    out.extend_from_slice(&kind.to_be_bytes());
    out.extend_from_slice(&(body.len() as u16).to_be_bytes());
    out.extend_from_slice(body);
}

fn handshake(kind: u8, body: &[u8]) -> Vec<u8> {
    let mut message = vec![kind, 0];
    message.extend_from_slice(&(body.len() as u16).to_be_bytes());
    message.extend_from_slice(body);
    message
}

fn record(message: &[u8]) -> Vec<u8> {
    let mut frame = vec![22, 3, 1];
    frame.extend_from_slice(&(message.len() as u16).to_be_bytes());
    frame.extend_from_slice(message);
    frame
}

fn client_hello(input: &Input, name: &str, session_id: [u8; 32]) -> Vec<u8> {
    let mut body = vec![3, 3];
    body.extend_from_slice(&input.random);
    body.push(32);
    body.extend_from_slice(&session_id);
    body.extend_from_slice(&[0, 2, 0x13, 0x01, 1, 0]);
    let mut extensions = Vec::new();
    if input.versions {
        extension(43, &[2, 3, 4], &mut extensions);
    }
    if !name.is_empty() {
        let mut list = vec![0];
        list.extend_from_slice(&(name.len() as u16).to_be_bytes());
        list.extend_from_slice(name.as_bytes());
        let mut body = (list.len() as u16).to_be_bytes().to_vec();
        body.extend(list);
        extension(0, &body, &mut extensions);
    }
    extension(
        0xfe00,
        &input.opaque[..input.opaque.len().min(200)],
        &mut extensions,
    );
    body.extend_from_slice(&(extensions.len() as u16).to_be_bytes());
    body.extend_from_slice(&extensions);
    handshake(1, &body)
}

fn server_hello(input: &Input) -> Vec<u8> {
    let mut body = vec![3, 3];
    body.extend_from_slice(&input.server_random);
    let id = &input.session_id[..input.session_id.len().min(32)];
    body.push(id.len() as u8);
    body.extend_from_slice(id);
    body.extend_from_slice(&[0x13, 0x01, 0]);
    let mut opaque = Vec::new();
    extension(
        0xfe00,
        &input.opaque[..input.opaque.len().min(200)],
        &mut opaque,
    );
    let mut selected = Vec::new();
    match input.selected % 4 {
        0 => {}
        1 => extension(43, &[3, 4], &mut selected),
        2 => extension(43, &[3, 3], &mut selected),
        _ => extension(43, &[2, 3, 4], &mut selected),
    }
    let extensions = if input.opaque_first {
        [opaque, selected].concat()
    } else {
        [selected, opaque].concat()
    };
    body.extend_from_slice(&(extensions.len() as u16).to_be_bytes());
    body.extend_from_slice(&extensions);
    record(&handshake(2, &body))
}

fn hello_checks(input: &Input) {
    let passwords = PASSWORDS.map(String::from);
    let user = usize::from(input.user) % PASSWORDS.len();
    let name: String = input
        .sni
        .iter()
        .flatten()
        .take(60)
        .map(|&b| char::from(b'a' + b % 26))
        .collect();
    let unsigned = client_hello(input, &name, [0; 32]);
    let mut session_id = [0u8; 32];
    sign_client_hello(PASSWORDS[user], &unsigned, &mut session_id);
    let frame = record(&client_hello(input, &name, session_id));

    assert_eq!(verify_client_hello(&frame, &passwords).unwrap(), user);
    assert_eq!(server_name(&frame).unwrap(), name);

    let mut damaged = frame.clone();
    for &(at, xor) in input.damage.iter().take(8) {
        let at = usize::from(at) % damaged.len();
        damaged[at] ^= xor;
    }
    if let Some(cut) = input.cut {
        damaged.truncate(usize::from(cut) % damaged.len());
    }
    let _ = server_name(&damaged);
    let result = verify_client_hello(&damaged, &passwords);
    let signed_change = damaged.len() != frame.len()
        || damaged[..1] != frame[..1]
        || damaged[HEADER..] != frame[HEADER..];
    if signed_change {
        assert!(result.is_err(), "a changed hello was accepted");
    } else {
        assert_eq!(result.unwrap(), user);
    }
}

fn server_checks(input: &Input) {
    let frame = server_hello(input);
    assert_eq!(server_random(&frame), Some(input.server_random));
    assert_eq!(selects_tls13(&frame), input.selected % 4 == 1);
    let mut damaged = frame.clone();
    for &(at, xor) in input.damage.iter().take(8) {
        let at = usize::from(at) % damaged.len();
        damaged[at] ^= xor;
    }
    if let Some(cut) = input.cut {
        damaged.truncate(usize::from(cut) % damaged.len());
    }
    let _ = server_random(&damaged);
    let _ = selects_tls13(&damaged);
}

fn v2_checks(input: &Input) {
    let chunks: Vec<&[u8]> = input
        .relayed
        .iter()
        .map(Vec::as_slice)
        .filter(|chunk| !chunk.is_empty())
        .collect();
    if chunks.is_empty() {
        return;
    }
    let whole = chunks.concat();
    let runtime = tokio::runtime::Builder::new_current_thread()
        .build()
        .unwrap();
    let mut proof = HashRead::new(&whole[..], "one");
    let size = usize::from(input.read_size) % 64 + 1;
    runtime.block_on(async {
        let mut buf = vec![0u8; size];
        while proof.read(&mut buf).await.unwrap() != 0 {}
    });
    let (_, prefix) = proof.finish();

    let mut relayed = Relayed::new("one");
    chunks.iter().for_each(|chunk| relayed.write(chunk));
    assert!(relayed.matches(&prefix));
    let mut wrong = prefix;
    wrong[usize::from(input.flip) % 8] ^= 1 << (input.flip / 8 % 8);
    assert!(!relayed.matches(&wrong));
}

fuzz_target!(|input: Input| {
    hello_checks(&input);
    server_checks(&input);
    v2_checks(&input);
});
