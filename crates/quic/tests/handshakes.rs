use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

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

/// Clients whose handshakes never end, because what the server answers is dropped, hold the
/// server's handshakes: past half of `max_handshakes` the next is asked to retry
/// and keeps no state on the server.
#[tokio::test]
async fn handshakes_past_half_the_limit_are_retried() {
    let provider = Arc::new(ours_tls13::ring_provider());
    let mut tls = rustls::ServerConfig::builder_with_provider(Arc::clone(&provider))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            vec![CertificateDer::from_pem_slice(&data("server.pem")).unwrap()],
            PrivateKeyDer::from_pem_slice(&data("server.key")).unwrap(),
        )
        .unwrap();
    tls.alpn_protocols = vec![b"test".to_vec()];
    let transport = Arc::new(quinn::TransportConfig::default());
    let server = quinn::Endpoint::server(
        ours_quic::server_config(tls, Arc::clone(&transport)).unwrap(),
        "127.0.0.1:0".parse().unwrap(),
    )
    .unwrap();
    let address = server.local_addr().unwrap();
    ours_api::task::spawn(ours_quic::accept(
        server,
        "test".into(),
        Duration::from_secs(30),
        Some(4),
        |_, _| async {},
    ));

    let mut roots = rustls::RootCertStore::empty();
    roots
        .add(CertificateDer::from_pem_slice(&data("ca.pem")).unwrap())
        .unwrap();
    let mut client_tls = rustls::ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    client_tls.alpn_protocols = vec![b"test".to_vec()];
    let mut client = quinn::Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
    client.set_default_client_config(ours_quic::client_config(client_tls, transport).unwrap());

    let (mut retries, mut handshakes) = (0, 0);
    let mut connecting = Vec::new();
    for _ in 0..8 {
        // Drops what the server answers, of which the first byte says how it took the client.
        let silent = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        connecting.push(
            client
                .connect(silent.local_addr().unwrap(), "example.com")
                .unwrap(),
        );
        let mut datagram = [0; 2048];
        let first = tokio::time::timeout(Duration::from_secs(5), async {
            let (length, _) = silent.recv_from(&mut datagram).await.unwrap();
            let upstream = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            upstream
                .send_to(&datagram[..length], address)
                .await
                .unwrap();
            upstream.recv_from(&mut datagram).await.unwrap();
            datagram[0]
        })
        .await
        .expect("an answer to a new client");
        // A long header: 0x30 bits 3 for Retry, 0 for Initial (a handshake or a refusal).
        match (first & 0x80 != 0, first & 0x30) {
            (true, 0x30) => retries += 1,
            (true, 0) => handshakes += 1,
            other => panic!("unexpected answer {first:#04x} ({other:?})"),
        }
    }
    // Two take handshakes, the next two are retried with no state kept, and so are the rest:
    // their Retry tokens never come back.
    assert_eq!(
        (handshakes, retries),
        (2, 6),
        "first answers to 8 clients against max_handshakes 4"
    );
}
