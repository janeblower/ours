use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use ours_quinn_ext::BiStream;
use quinn::crypto::rustls::{QuicClientConfig, QuicServerConfig};
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use tokio::io::AsyncWriteExt;

fn data(name: &str) -> Vec<u8> {
    std::fs::read(
        Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../modules/system/tls/tests/data")
            .join(name),
    )
    .unwrap()
}

#[allow(
    deprecated,
    reason = "rustls deprecates its ring provider for lacking post-quantum groups; a test needs none"
)]
fn provider() -> Arc<rustls::crypto::CryptoProvider> {
    Arc::new(rustls::crypto::ring::default_provider())
}

/// A peer that stops a stream it no longer reads frees the writer even when the stream's unread
/// data took all of the connection's flow-control credit.
#[tokio::test]
async fn a_write_ends_when_the_peer_stops_the_stream_without_credit() {
    let mut tls = rustls::ServerConfig::builder_with_provider(provider())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            vec![CertificateDer::from_pem_slice(&data("server.pem")).unwrap()],
            PrivateKeyDer::from_pem_slice(&data("server.key")).unwrap(),
        )
        .unwrap();
    tls.alpn_protocols = vec![b"test".to_vec()];
    let mut transport = quinn::TransportConfig::default();
    transport.receive_window(quinn::VarInt::from_u32(64 * 1024));
    let mut server_config =
        quinn::ServerConfig::with_crypto(Arc::new(QuicServerConfig::try_from(tls).unwrap()));
    server_config.transport_config(Arc::new(transport));
    let server = quinn::Endpoint::server(server_config, "127.0.0.1:0".parse().unwrap()).unwrap();

    let mut roots = rustls::RootCertStore::empty();
    roots
        .add(CertificateDer::from_pem_slice(&data("ca.pem")).unwrap())
        .unwrap();
    let mut client_tls = rustls::ClientConfig::builder_with_provider(provider())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    client_tls.alpn_protocols = vec![b"test".to_vec()];
    let mut client = quinn::Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
    client.set_default_client_config(quinn::ClientConfig::new(Arc::new(
        QuicClientConfig::try_from(client_tls).unwrap(),
    )));

    let address = server.local_addr().unwrap();
    let peer = tokio::spawn(async move {
        let connection = server.accept().await.unwrap().await.unwrap();
        let (_send, mut stopped) = connection.accept_bi().await.unwrap();
        // Never read: its data keeps the connection's credit spent.
        let (_send, _unread) = connection.accept_bi().await.unwrap();
        tokio::time::sleep(Duration::from_millis(300)).await;
        stopped.stop(0u32.into()).unwrap();
        connection.closed().await;
    });

    let connection = client
        .connect(address, "example.com")
        .unwrap()
        .await
        .unwrap();
    let (send, receive) = connection.open_bi().await.unwrap();
    let mut stream = BiStream::new(send, receive, Vec::new());
    let chunk = vec![7u8; 1024];
    stream.write_all(&chunk).await.unwrap();
    // The rest of the connection's credit, taken by a stream the peer leaves unread.
    let (mut unread, _receive) = connection.open_bi().await.unwrap();
    unread.write_all(&vec![1u8; 63 * 1024]).await.unwrap();
    let written = tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            if let Err(error) = stream.write_all(&chunk).await {
                return error;
            }
        }
    })
    .await;
    assert!(
        written.is_ok(),
        "a write to a stopped stream without connection credit did not end"
    );
    connection.close(0u32.into(), b"");
    peer.abort();
}
