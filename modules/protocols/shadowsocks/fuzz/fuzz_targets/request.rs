//! Reads the request a Shadowsocks client opens a connection with, for a legacy and a 2022
//! method of each cipher family. The input goes in as it is, and again as the plaintext of a
//! request sealed under the server's own key, which is what gets the header parsers to run.

#![no_main]

use libfuzzer_sys::fuzz_target;
use ours_mod_shadowsocks::{Method, Nonce, ReplayFilter, read_request};

const METHODS: [(&str, &str); 4] = [
    ("aes-128-gcm", "password"),
    ("chacha20-ietf-poly1305", "password"),
    ("2022-blake3-aes-128-gcm", "BwcHBwcHBwcHBwcHBwcHBw=="),
    (
        "2022-blake3-chacha20-poly1305",
        "CQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQk=",
    ),
];

fn sealed(method: &Method, plain: &[u8]) -> Vec<u8> {
    let salt = vec![0x5a; method.salt_len()];
    let cipher = method.stream_cipher(&[], &salt);
    let mut nonce = Nonce::new(cipher.nonce_len());
    let mut out = salt;
    let mut seal = |data: &[u8]| {
        out.extend(cipher.seal(nonce.as_slice(), data));
        nonce.increase();
    };
    if method.is_2022() {
        let mut fixed = vec![0];
        fixed.extend(method.timestamp().to_be_bytes());
        fixed.extend((plain.len() as u16).to_be_bytes());
        seal(&fixed);
    } else {
        seal(&(plain.len() as u16).to_be_bytes());
    }
    seal(plain);
    out
}

fuzz_target!(|data: &[u8]| {
    let Some((&which, data)) = data.split_first() else {
        return;
    };
    let (name, password) = METHODS[usize::from(which) % METHODS.len()];
    let method = Method::parse(name, password).expect("a fixed method");
    let runtime = tokio::runtime::Builder::new_current_thread()
        .build()
        .unwrap();
    for wire in [
        data.to_vec(),
        sealed(&method, &data[..data.len().min(16000)]),
    ] {
        let read = runtime.block_on(read_request(&mut &wire[..], &method, &ReplayFilter::new()));
        if let Ok(request) = read {
            assert!(request.payload.len() <= wire.len());
        }
    }
});
