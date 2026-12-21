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

    // Forwards each client's packets to the server and keeps the first byte of each answer.
    let relay = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
    let upstream = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
    upstream.connect(address).await.unwrap();
    let relay_address = relay.local_addr().unwrap();
    ours_api::task::spawn({
        let upstream = Arc::clone(&upstream);
        async move {
            let mut buf = [0; 2048];
            while let Ok((n, _)) = relay.recv_from(&mut buf).await {
                let _ = upstream.send(&buf[..n]).await;
            }
        }
    });
    let (answers, mut answered) = tokio::sync::mpsc::unbounded_channel();
    ours_api::task::spawn(async move {
        let mut buf = [0; 2048];
        while let Ok(n) = upstream.recv(&mut buf).await {
            if n > 0 && answers.send(buf[0]).is_err() {
                return;
            }
        }
    });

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
        connecting.push(client.connect(relay_address, "example.com").unwrap());
        // Each client's first answer, before the next one connects.
        let first = tokio::time::timeout(Duration::from_secs(5), answered.recv())
            .await
            .expect("an answer to a new client")
            .unwrap();
        // A long header: 0x30 bits 3 for Retry, 0 for Initial (a handshake or a refusal).
        match (first & 0x80 != 0, first & 0x30) {
            (true, 0x30) => retries += 1,
            (true, 0) => handshakes += 1,
            other => panic!("unexpected answer {first:#04x} ({other:?})"),
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
        while answered.try_recv().is_ok() {}
    }
    // Two take handshakes, the next two are retried with no state kept, and so are the rest:
    // their Retry tokens never come back through this relay.
    assert_eq!(
        (handshakes, retries),
        (2, 6),
        "first answers to 8 clients against max_handshakes 4"
    );
}
