//! The first flights of a client and a server on `ours_quic::go`, side by side with those of
//! sing-box 1.14.4's tuic outbound and inbound (quic-go v0.61.0-sing-box-mod.12, Go 1.26.10),
//! taken off the loopback (`data/quic-go-flight.txt`): what anyone can read off the Initial
//! packets, byte for byte where it is not random.

use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use ours_tls13::quic::Secrets;
use ring::aead;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use tokio::net::UdpSocket;

fn data(name: &str) -> Vec<u8> {
    std::fs::read(
        Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../modules/system/tls/tests/data")
            .join(name),
    )
    .unwrap()
}

fn hex(text: &str) -> Vec<u8> {
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap())
        .collect()
}

/// The datagrams each side sent, in order.
#[derive(Default)]
struct Flight {
    client: Vec<Vec<u8>>,
    server: Vec<Vec<u8>>,
}

fn quic_go() -> Flight {
    let text = std::fs::read_to_string(
        Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/data/quic-go-flight.txt"),
    )
    .unwrap();
    let mut flight = Flight::default();
    for line in text.lines() {
        let (side, datagram) = line.split_once(' ').unwrap();
        match side {
            "client" => flight.client.push(hex(datagram)),
            _ => flight.server.push(hex(datagram)),
        }
    }
    flight
}

/// What a packet shows: its type, the lengths of its connection IDs and token, and for an
/// Initial packet its number, the length of that, its first byte and its frames.
#[derive(Debug, PartialEq, Eq)]
struct Packet {
    kind: &'static str,
    dst_cid: usize,
    src_cid: usize,
    token: usize,
    number: Option<(u64, usize, u8)>,
    frames: Vec<Frame>,
}

#[derive(Debug, PartialEq, Eq, PartialOrd, Ord, Clone)]
enum Frame {
    Padding,
    /// Largest acknowledged, delay, first range
    Ack(u64, u64, u64),
    Crypto,
    Other(u8),
}

fn varint(bytes: &[u8], at: &mut usize) -> u64 {
    let length = 1 << (bytes[*at] >> 6);
    let value = bytes[*at..*at + length]
        .iter()
        .enumerate()
        .fold(0, |value, (i, &byte)| {
            (value << 8) | u64::from(if i == 0 { byte & 0x3f } else { byte })
        });
    *at += length;
    value
}

/// The packets of each datagram, the CRYPTO data of each side's Initial packets by offset.
fn decode(
    datagrams: &[Vec<u8>],
    secrets: &Secrets,
    server: bool,
) -> (Vec<Vec<Packet>>, Vec<u8>, Vec<usize>) {
    let keys = secrets.keys(if server {
        &secrets.server
    } else {
        &secrets.client
    });
    let header = aead::quic::HeaderProtectionKey::new(&aead::quic::AES_128, &keys.header).unwrap();
    let packet_key =
        aead::LessSafeKey::new(aead::UnboundKey::new(&aead::AES_128_GCM, &keys.key).unwrap());
    let mut crypto: Vec<(u64, Vec<u8>)> = Vec::new();
    let mut sizes = Vec::new();
    let decoded = datagrams
        .iter()
        .map(|datagram| {
            sizes.push(datagram.len());
            let mut packets = Vec::new();
            let mut at = 0;
            while at < datagram.len() {
                let first = datagram[at];
                if first & 0x80 == 0 {
                    packets.push(Packet {
                        kind: "1-RTT",
                        dst_cid: 0,
                        src_cid: 0,
                        token: 0,
                        number: None,
                        frames: Vec::new(),
                    });
                    break;
                }
                let kind =
                    ["Initial", "0-RTT", "Handshake", "Retry"][usize::from((first >> 4) & 3)];
                let mut i = at + 5;
                let dst_cid = usize::from(datagram[i]);
                i += 1 + dst_cid;
                let src_cid = usize::from(datagram[i]);
                i += 1 + src_cid;
                let token = match kind {
                    "Initial" => {
                        let token = varint(datagram, &mut i) as usize;
                        i += token;
                        token
                    }
                    _ => 0,
                };
                let length = varint(datagram, &mut i) as usize;
                let (start, end) = (i, i + length);
                let mut packet = Packet {
                    kind,
                    dst_cid,
                    src_cid,
                    token,
                    number: None,
                    frames: Vec::new(),
                };
                if kind == "Initial" {
                    let mut bytes = datagram[at..end].to_vec();
                    let pn = start - at;
                    let mask = header.new_mask(&bytes[pn + 4..pn + 20]).unwrap();
                    bytes[0] ^= mask[0] & 0x0f;
                    let pn_len = usize::from(bytes[0] & 3) + 1;
                    let mut number = 0;
                    for k in 0..pn_len {
                        bytes[pn + k] ^= mask[1 + k];
                        number = (number << 8) | u64::from(bytes[pn + k]);
                    }
                    let mut nonce = keys.iv;
                    for (byte, n) in nonce[4..].iter_mut().zip(number.to_be_bytes()) {
                        *byte ^= n;
                    }
                    let (head, payload) = bytes.split_at_mut(pn + pn_len);
                    let plain = packet_key
                        .open_in_place(
                            aead::Nonce::assume_unique_for_key(nonce),
                            aead::Aad::from(&*head),
                            payload,
                        )
                        .unwrap();
                    packet.number = Some((number, pn_len, head[0]));
                    let mut j = 0;
                    while j < plain.len() {
                        match plain[j] {
                            0 => {
                                while j < plain.len() && plain[j] == 0 {
                                    j += 1;
                                }
                                packet.frames.push(Frame::Padding);
                            }
                            2 => {
                                j += 1;
                                let largest = varint(plain, &mut j);
                                let delay = varint(plain, &mut j);
                                let ranges = varint(plain, &mut j);
                                let first = varint(plain, &mut j);
                                for _ in 0..2 * ranges {
                                    varint(plain, &mut j);
                                }
                                packet.frames.push(Frame::Ack(largest, delay, first));
                            }
                            6 => {
                                j += 1;
                                let offset = varint(plain, &mut j);
                                let length = varint(plain, &mut j) as usize;
                                crypto.push((offset, plain[j..j + length].to_vec()));
                                j += length;
                                packet.frames.push(Frame::Crypto);
                            }
                            other => {
                                packet.frames.push(Frame::Other(other));
                                break;
                            }
                        }
                    }
                }
                packets.push(packet);
                at = end;
            }
            packets
        })
        .collect();
    crypto.sort();
    let mut stream = Vec::new();
    for (offset, data) in crypto {
        assert_eq!(offset as usize, stream.len(), "contiguous CRYPTO data");
        stream.extend(data);
    }
    (decoded, stream, sizes)
}

/// A packet as both sides must agree on it: type, source ID and token lengths, number, frames.
type Shape = (
    &'static str,
    usize,
    usize,
    Option<(u64, usize, u8)>,
    Vec<Frame>,
);

/// The extensions of a TLS hello, `kind` 1 or 2, by type and body.
fn extensions(hello: &[u8]) -> Vec<(u16, Vec<u8>)> {
    let mut at = 4 + 2 + 32;
    at += 1 + usize::from(hello[at]);
    if hello[0] == 1 {
        at += 2 + usize::from(u16::from_be_bytes([hello[at], hello[at + 1]]));
        at += 1 + usize::from(hello[at]);
    } else {
        at += 3;
    }
    let end = at + 2 + usize::from(u16::from_be_bytes([hello[at], hello[at + 1]]));
    at += 2;
    let mut out = Vec::new();
    while at < end {
        let kind = u16::from_be_bytes([hello[at], hello[at + 1]]);
        let length = usize::from(u16::from_be_bytes([hello[at + 2], hello[at + 3]]));
        out.push((kind, hello[at + 4..at + 4 + length].to_vec()));
        at += 4 + length;
    }
    out
}

/// A hello as what comes before its extensions, the random zeroed, and its extensions, the key
/// shares zeroed and the transport parameters as their IDs, the reserved one as 0x1b.
type Masked = (Vec<u8>, Vec<(u16, Vec<u8>)>);

fn masked(hello: &[u8]) -> Masked {
    let mut head = hello.to_vec();
    head[6..38].fill(0);
    let extensions = extensions(hello);
    let length: usize = extensions.iter().map(|(_, body)| 4 + body.len()).sum();
    head.truncate(hello.len() - length - 2);
    head[1..4].fill(0);
    let extensions = extensions
        .into_iter()
        .map(|(kind, mut body)| {
            match kind {
                0x0033 => body.fill(0),
                0x0039 => {
                    let mut ids = Vec::new();
                    let mut i = 0;
                    while i < body.len() {
                        let id = varint(&body, &mut i);
                        let length = varint(&body, &mut i) as usize;
                        i += length;
                        let id = if id % 31 == 27 && id > 0x20 { 0x1b } else { id };
                        ids.extend(id.to_be_bytes());
                    }
                    body = ids;
                }
                _ => {}
            }
            (kind, body)
        })
        .collect();
    (head, extensions)
}

/// Runs a handshake of a client on Go's hello against a server, both on `ours_quic::go`, and
/// returns what each sent, as a relay between them saw it.
async fn ours() -> Flight {
    // The groups of the `tls` module's servers.
    let mut provider = ours_tls13::ring_provider();
    provider
        .kx_groups
        .insert(0, ours_tls13::RUSTLS_X25519MLKEM768);
    // And their suite order, Go's: our rustls fork picks it for an AES-first client.
    provider
        .cipher_suites
        .sort_by_key(|suite| suite.suite() != rustls::CipherSuite::TLS13_AES_128_GCM_SHA256);
    let provider = Arc::new(provider);
    let mut tls = rustls::ServerConfig::builder_with_provider(Arc::clone(&provider))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            vec![CertificateDer::from_pem_slice(&data("server.pem")).unwrap()],
            PrivateKeyDer::from_pem_slice(&data("server.key")).unwrap(),
        )
        .unwrap();
    tls.alpn_protocols = vec![b"h3".to_vec()];
    let budget = ours_quic::QuicWindowBudget::default();
    let mut transport = quinn::TransportConfig::default();
    ours_quic::transport(&mut transport, &Default::default(), &budget).unwrap();
    let transport = Arc::new(transport);
    let server = ours_quic::listen(
        UdpSocket::bind("127.0.0.1:0").await.unwrap(),
        ours_quic::server_config(tls, Arc::clone(&transport)).unwrap(),
        None,
    )
    .unwrap();
    let address = server.local_addr().unwrap();
    ours_api::task::spawn(async move {
        while let Some(incoming) = server.accept().await {
            ours_api::task::spawn(async move {
                if let Ok(connection) = incoming.await {
                    connection.closed().await;
                }
            });
        }
    });

    let relay = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
    let upstream = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
    upstream.connect(address).await.unwrap();
    let relay_address = relay.local_addr().unwrap();
    let (seen, mut sent) = tokio::sync::mpsc::unbounded_channel();
    let client_address = Arc::new(std::sync::Mutex::new(None));
    ours_api::task::spawn({
        let (relay, upstream, seen) = (Arc::clone(&relay), Arc::clone(&upstream), seen.clone());
        let client_address = Arc::clone(&client_address);
        async move {
            let mut buf = [0; 2048];
            while let Ok((n, client)) = relay.recv_from(&mut buf).await {
                *client_address.lock().unwrap() = Some(client);
                let _ = seen.send((true, buf[..n].to_vec()));
                let _ = upstream.send(&buf[..n]).await;
            }
        }
    });
    ours_api::task::spawn(async move {
        let mut buf = [0; 2048];
        while let Ok(n) = upstream.recv(&mut buf).await {
            let _ = seen.send((false, buf[..n].to_vec()));
            let client = *client_address.lock().unwrap();
            if let Some(client) = client {
                let _ = relay.send_to(&buf[..n], client).await;
            }
        }
    });

    let verifier = Arc::new(ours_tls13::verify::ServerVerifier {
        pins: Vec::new(),
        roots: None,
        names: Vec::new(),
        certificates: Vec::new(),
        algorithms: provider.signature_verification_algorithms,
        provider,
        clock: Default::default(),
    });
    let config = Arc::new(ours_tls13::Config {
        preset: &ours_tls13::quic::GO,
        alpn: vec![b"h3".to_vec()],
        verifier,
        identity: None,
        reality: None,
        session_id: None,
        fragment: Default::default(),
        sessions: None,
    });
    let client = ours_quic::go::client_config(config, true, transport);
    let socket = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    let socket = quinn::Runtime::wrap_udp_socket(&quinn::TokioRuntime, socket).unwrap();
    let (_endpoint, connection) =
        ours_quic::connect(socket, relay_address, client, "example.com", false)
            .await
            .unwrap();
    // What the test compares: up to the client's answer to the server's flight.
    let mut flight = Flight::default();
    while flight.client.len() < 3 || flight.server.len() < 2 {
        let (from_client, datagram) = tokio::time::timeout(Duration::from_secs(10), sent.recv())
            .await
            .expect("the handshake goes on")
            .unwrap();
        match from_client {
            true => flight.client.push(datagram),
            false => flight.server.push(datagram),
        }
    }
    connection.close(0u32.into(), b"");
    flight
}

#[tokio::test]
async fn the_first_flights_are_quic_go_s() {
    let (go, ours) = (quic_go(), ours().await);
    let secrets = |flight: &Flight| {
        Secrets::initial(&flight.client[0][6..6 + usize::from(flight.client[0][5])])
    };
    let (go_secrets, our_secrets) = (secrets(&go), secrets(&ours));

    // The client: two Initial packets of 1280 bytes for the hello, then the ACK of the server's
    // with its Handshake and 1-RTT packets.
    let (go_client, go_hello, go_sizes) = decode(&go.client[..3], &go_secrets, false);
    let (our_client, our_hello, our_sizes) = decode(&ours.client[..3], &our_secrets, false);
    assert_eq!(our_sizes, go_sizes, "datagram sizes");
    assert!((8..=20).contains(&our_client[0][0].dst_cid));
    let shape = |datagrams: &[Vec<Packet>]| -> Vec<Vec<Shape>> {
        datagrams
            .iter()
            .map(|packets| {
                packets
                    .iter()
                    .map(|packet| {
                        let mut frames = packet.frames.clone();
                        // Frames after the padding come in a random order.
                        let cut = frames
                            .iter()
                            .position(|frame| *frame == Frame::Padding)
                            .map_or(0, |at| at + 1);
                        frames[cut..].sort();
                        (
                            packet.kind,
                            packet.src_cid,
                            packet.token,
                            packet.number,
                            frames,
                        )
                    })
                    .collect()
            })
            .collect()
    };
    assert_eq!(shape(&our_client), shape(&go_client));
    let name = |hello: &[u8]| {
        hello
            .windows(11)
            .position(|window| window == b"example.com")
    };
    assert_eq!(name(&our_hello), name(&go_hello));
    assert_eq!(
        masked(&our_hello),
        masked(&go_hello),
        "hellos beyond their random parts"
    );

    // The server: its hello in an Initial packet of 1280 bytes after the ACK and the padding,
    // then a datagram of Handshake and 1-RTT packets.
    let (go_server, go_hello, _) = decode(&go.server[..1], &go_secrets, true);
    let (our_server, our_hello, our_sizes) = decode(&ours.server[..1], &our_secrets, true);
    assert_eq!(our_sizes, [1280]);
    assert_eq!(our_server[0][0].dst_cid, 0);
    assert_eq!(shape(&our_server), shape(&go_server));
    // rustls puts the key share ahead of the version, Go after it.
    let unordered = |hello: &[u8]| {
        let (head, mut extensions) = masked(hello);
        extensions.sort();
        (head, extensions)
    };
    assert_eq!(
        unordered(&our_hello),
        unordered(&go_hello),
        "server hellos beyond their random parts"
    );
    let kinds = |datagram: &[u8], secrets| {
        decode(&[datagram.to_vec()], secrets, true).0[0]
            .iter()
            .map(|packet| packet.kind)
            .collect::<Vec<_>>()
    };
    assert_eq!(
        kinds(&ours.server[1], &our_secrets),
        kinds(&go.server[1], &go_secrets)
    );
}
