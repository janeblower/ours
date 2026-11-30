//! Bytes recorded from sing-box 1.14.4, read by this crate.
//!
//! `data/sing_box_request.hex` is a client request captured from sing-box's `tools fetch`.
//! `data/sing_box_reply.hex` is the reply a real sing-box server gave to this crate's client;
//! the client's request salt is echoed in it, so the replay uses the salt it carried.

use ours_mod_shadowsocks::{Method, Nonce, Stream, open_payload};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

fn hex(text: &str) -> Vec<u8> {
    let text = text.trim();
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap())
        .collect()
}

const PASSWORD: &str = "AQIDBAUGBwgJCgsMDQ4PEA==";

/// A request sing-box 1.14.4 wrote, decoded by our server half.
#[tokio::test]
async fn our_server_reads_a_sing_box_request() {
    let method = Method::parse("2022-blake3-aes-128-gcm", PASSWORD).unwrap();
    let request = freshen(
        &hex(include_str!("data/sing_box_request.hex")),
        &method,
        HEADER,
    );
    let mut reader = std::io::Cursor::new(request);
    let request = ours_mod_shadowsocks::read_request(
        &mut reader,
        &method,
        &ours_mod_shadowsocks::ReplayFilter::new(),
    )
    .await
    .unwrap();
    assert_eq!(request.destination.to_string(), "example.com:80");
    assert!(
        request.payload.starts_with(b"GET /"),
        "the early payload came with the request"
    );
}

/// A reply sing-box 1.14.4 sent to our client, decoded by our client half. The client reuses the
/// salt the reply echoes, as a live exchange would have.
#[tokio::test]
async fn our_client_reads_a_sing_box_reply() {
    let method = Method::parse("2022-blake3-aes-128-gcm", PASSWORD).unwrap();
    let reply = freshen(
        &hex(include_str!("data/sing_box_reply.hex")),
        &method,
        1 + 8 + 16 + 2,
    );
    let request_salt = echoed_salt(&reply, &method);
    let (near, mut far) = tokio::io::duplex(65536);
    let destination = ours_api::Destination::Socket("127.0.0.1:18080".parse().unwrap());
    let mut client = Stream::client_with_salt(
        ours_api::Stream::Boxed(Box::new(near)),
        method,
        &destination,
        request_salt,
    )
    .unwrap();
    far.write_all(&reply).await.unwrap();
    let mut out = vec![0u8; 64];
    let read = tokio::time::timeout(std::time::Duration::from_secs(2), client.read(&mut out))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&out[..read], b"HELLO-FROM-TARGET");
}

/// The fixed header a 2022 request starts with, its size.
const HEADER: usize = 1 + 8 + 2;

/// Rewrites a recorded header's timestamp to now, so a recording outlives its 30-second window.
/// Only the header chunk changes; the salt and every later chunk are as recorded.
fn freshen(recorded: &[u8], method: &Method, header_len: usize) -> Vec<u8> {
    let salt_len = method.salt_len();
    let cipher = method.stream_cipher(&[], &recorded[..salt_len]);
    let mut nonce = Nonce::new(cipher.nonce_len());
    let fixed = open_payload(
        &cipher,
        &mut nonce,
        &recorded[salt_len..salt_len + header_len + 16],
    )
    .unwrap();
    let mut fixed = fixed;
    fixed[1..9].copy_from_slice(
        &ours_ntp_wire::clock::Clock::default()
            .unix_seconds()
            .to_be_bytes(),
    );
    let mut nonce = Nonce::new(cipher.nonce_len());
    let mut out = recorded[..salt_len].to_vec();
    out.extend_from_slice(&cipher.seal(nonce.as_slice(), &fixed));
    out.extend_from_slice(&recorded[salt_len + header_len + 16..]);
    let _ = &mut nonce;
    out
}

/// The request salt a reply's fixed header echoes.
fn echoed_salt(reply: &[u8], method: &ours_mod_shadowsocks::Method) -> Vec<u8> {
    let salt_len = 16;
    let salt = &reply[..salt_len];
    let cipher = method.stream_cipher(&[], salt);
    let mut nonce = ours_mod_shadowsocks::Nonce::new(12);
    let fixed = ours_mod_shadowsocks::open_payload(
        &cipher,
        &mut nonce,
        &reply[salt_len..salt_len + 1 + 8 + salt_len + 2 + 16],
    )
    .unwrap();
    fixed[9..9 + salt_len].to_vec()
}

/// A multi-user datagram sing-box 1.14.4 sent for `server:user`, decoded by our server half.
///
/// The body is sealed under a nonce that comes from the header, so a recorded timestamp cannot be
/// edited in place; the datagram is rebuilt with a fresh one, keeping the recorded session id,
/// packet id and payload.
#[test]
fn our_server_reads_a_sing_box_multi_user_datagram() {
    let server_psk = Method::parse("2022-blake3-aes-128-gcm", PASSWORD).unwrap();
    let user_psk = ours_mod_shadowsocks::base64_psk("CQkJCQkJCQkJCQkJCQkJCQ==").unwrap();
    let recorded = hex(include_str!("data/sing_box_multi_udp.hex"));
    let datagram = freshen_datagram(&recorded, &server_psk, &user_psk);

    let sessions = ours_mod_shadowsocks::Sessions::new(
        std::time::Duration::from_secs(60),
        server_psk.udp_block(server_psk.client_psk()),
    );
    let opened =
        ours_mod_shadowsocks::Opened::multi(&server_psk, &user_psk, 1, &datagram, &sessions)
            .unwrap();
    assert_eq!(opened.destination.to_string(), "127.0.0.1:18080");
    assert_eq!(opened.payload, b"ping");
}

/// Re-seals a recorded multi-user datagram under a fresh timestamp.
fn freshen_datagram(recorded: &[u8], server: &Method, user_psk: &[u8]) -> Vec<u8> {
    let mut header = [0u8; 16];
    header.copy_from_slice(&recorded[..16]);
    server
        .udp_block(server.client_psk())
        .unwrap()
        .decrypt(&mut header);
    let session_id = u64::from_be_bytes(header[..8].try_into().unwrap());
    let nonce: Vec<u8> = header[4..16].to_vec();
    let cipher = server.udp_cipher(user_psk, session_id).unwrap();
    let mut plain = cipher.open(&nonce, &recorded[32..]).unwrap();
    plain[1..9].copy_from_slice(
        &ours_ntp_wire::clock::Clock::default()
            .unix_seconds()
            .to_be_bytes(),
    );
    let body = cipher.seal(&nonce, &plain);

    // The identity header is the user's hash XORed with the plain header, sealed under the
    // server's PSK block.
    let mut identity = [0u8; 16];
    let hash = ours_mod_shadowsocks::psk_hash_of(user_psk);
    for index in 0..16 {
        identity[index] = hash[index] ^ header[index];
    }
    server
        .udp_block(server.client_psk())
        .unwrap()
        .encrypt(&mut identity);
    server
        .udp_block(server.client_psk())
        .unwrap()
        .encrypt(&mut header);

    let mut out = header.to_vec();
    out.extend_from_slice(&identity);
    out.extend_from_slice(&body);
    out
}
