//! The handshake messages of plain WireGuard. Raw bytes go in as an initiation, a response, and a
//! message to the MAC and cookie checks. An honest handshake with bytes of the input flipped
//! reads as it would have untouched, or not at all: no flip yields other keys.

#![no_main]

use libfuzzer_sys::fuzz_target;
use ours_wireguard::cookie::{Checker, Jar};
use ours_wireguard::ext::{COOKIE_LEN, INITIATION_LEN, Plain, RESPONSE_LEN, Vanilla};
use ours_wireguard::noise::{
    PeerKeys, StaticKeys, initiate, receive_initiation, receive_response, respond,
};
use std::net::SocketAddr;
use std::time::SystemTime;

fn padded<const N: usize>(data: &[u8]) -> [u8; N] {
    let mut out = [0; N];
    let n = data.len().min(N);
    out[..n].copy_from_slice(&data[..n]);
    out
}

fn flipped<const N: usize>(message: &mut [u8; N], edits: &[u8]) {
    for edit in edits.as_chunks::<2>().0 {
        message[usize::from(edit[0]) % N] ^= edit[1];
    }
}

fuzz_target!(|data: &[u8]| {
    let Some((&which, data)) = data.split_first() else {
        return;
    };
    let server = StaticKeys::new([1; 32]);
    let client = StaticKeys::new([2; 32]);
    let to_server = PeerKeys::new(&client, server.public, [3; 32]);
    let to_client = PeerKeys::new(&server, client.public, [3; 32]);
    let source: SocketAddr = "192.0.2.1:51820".parse().unwrap();
    match which % 5 {
        0 => {
            let _ = receive_initiation(&server, &padded::<INITIATION_LEN>(data));
        }
        1 => {
            let mut message = [0; INITIATION_LEN];
            let initiated = initiate(
                &client,
                &to_server,
                7,
                &Plain,
                &Vanilla,
                SystemTime::now(),
                &mut message,
            );
            let _ = receive_response(
                &initiated,
                &client,
                &to_server,
                &Vanilla,
                &padded::<RESPONSE_LEN>(data),
            );
        }
        2 => {
            let (edits_in, edits_out) = data.split_at(data.len() / 2);
            let mut message = [0; INITIATION_LEN];
            let initiated = initiate(
                &client,
                &to_server,
                7,
                &Plain,
                &Vanilla,
                SystemTime::now(),
                &mut message,
            );
            let untouched = message;
            flipped(&mut message, edits_in);
            let Some(received) = receive_initiation(&server, &message) else {
                assert_ne!(untouched, message);
                return;
            };
            assert_eq!(received.remote_static, client.public);
            let mut answer = [0; RESPONSE_LEN];
            let theirs = respond(&received, &to_client, 9, &Plain, &Vanilla, &mut answer)
                .expect("plain peers agree");
            let untouched = answer;
            flipped(&mut answer, edits_out);
            match receive_response(&initiated, &client, &to_server, &Vanilla, &answer) {
                Some(ours) => {
                    assert_eq!((ours.send, ours.receive), (theirs.receive, theirs.send));
                }
                None => assert_ne!(untouched, answer),
            }
        }
        3 => {
            let message = padded::<INITIATION_LEN>(data);
            let checker = Checker::new(server.mac1_key, server.cookie_key);
            checker.mac1_valid(&message);
            checker.mac2_valid(&message, source);
            checker.reply(&Plain, &message, 5, source);
        }
        _ => {
            let mut jar = Jar::default();
            let mut message = [0; INITIATION_LEN];
            jar.seal(&mut message, &server.mac1_key);
            let checker = Checker::new(server.mac1_key, server.cookie_key);
            let reply = if data.len() < COOKIE_LEN {
                checker.reply(&Plain, &message, 5, source)
            } else {
                padded::<COOKIE_LEN>(data)
            };
            jar.consume(&reply, &server.cookie_key);
            assert!(checker.mac1_valid(&message));
        }
    }
});
