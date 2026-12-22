use std::future::poll_fn;
use std::path::Path;
use std::sync::Arc;

use ours_api::stream::{ReadForm, Stream};
use ours_quinn_ext::BiStream;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};

fn data(name: &str) -> Vec<u8> {
    std::fs::read(
        Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../modules/system/tls/tests/data")
            .join(name),
    )
    .unwrap()
}

/// A server's stream of a fresh connection, its peer writing `payload` and finishing.
async fn served(
    payload: Vec<u8>,
    head: &[u8],
) -> (Stream, quinn::Connection, tokio::task::JoinHandle<()>) {
    let certificate = CertificateDer::from_pem_slice(&data("server.pem")).unwrap();
    let key = PrivateKeyDer::from_pem_slice(&data("server.key")).unwrap();
    let mut tls =
        rustls::ServerConfig::builder_with_provider(Arc::new(ours_tls13::ring_provider()))
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![certificate], key)
            .unwrap();
    tls.alpn_protocols = vec![b"test".to_vec()];
    let transport = Arc::new(quinn::TransportConfig::default());
    let server = quinn::Endpoint::server(
        ours_quic::server_config(tls, Arc::clone(&transport)).unwrap(),
        "127.0.0.1:0".parse().unwrap(),
    )
    .unwrap();

    let mut roots = rustls::RootCertStore::empty();
    roots
        .add(CertificateDer::from_pem_slice(&data("ca.pem")).unwrap())
        .unwrap();
    let mut client_tls =
        rustls::ClientConfig::builder_with_provider(Arc::new(ours_tls13::ring_provider()))
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth();
    client_tls.alpn_protocols = vec![b"test".to_vec()];
    let mut client = quinn::Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
    client.set_default_client_config(ours_quic::client_config(client_tls, transport).unwrap());

    let address = server.local_addr().unwrap();
    let writer = ours_api::task::spawn(async move {
        let connection = client
            .connect(address, "example.com")
            .unwrap()
            .await
            .unwrap();
        let (mut send, _receive) = connection.open_bi().await.unwrap();
        send.write_all(&payload).await.unwrap();
        send.finish().unwrap();
        connection.closed().await;
    });

    let connection = server.accept().await.unwrap().await.unwrap();
    let (send, receive) = connection.accept_bi().await.unwrap();
    (
        ours_quic::stream(BiStream::new(send, receive, head.to_vec())),
        connection,
        writer,
    )
}

fn payload() -> Vec<u8> {
    (0..300_000u32).map(|i| (i * 31 + i / 997) as u8).collect()
}

/// A QUIC stream is read in the pieces quinn holds, after what was put back, to its end.
#[tokio::test]
async fn reads_put_back_data_then_the_pieces_to_the_end() {
    let (mut stream, connection, writer) = served(payload(), b"head").await;
    let Stream::Spliced(spliced) = &mut stream else {
        panic!("a QUIC stream is not read through Splice")
    };
    spliced.put_back(b"back-".to_vec());

    let mut read = Vec::new();
    loop {
        let piece = poll_fn(|cx| {
            let ReadForm::Pieces(pieces) = spliced.read_form() else {
                panic!("QUIC streams are read in pieces")
            };
            pieces
                .poll_read_piece(cx)
                .expect("QUIC streams are read in pieces")
        })
        .await
        .unwrap();
        if piece.is_empty() {
            break;
        }
        read.extend_from_slice(&piece);
    }
    let expected = [b"back-head".as_slice(), &payload()].concat();
    assert_eq!(read.len(), expected.len(), "read length");
    assert!(read == expected, "data differs from what was sent");
    connection.close(0u32.into(), b"");
    writer.await.unwrap();
}

/// Reads by copy after reads of pieces go on where the pieces ended, through what was taken from
/// quinn ahead of them.
#[tokio::test]
async fn reads_by_copy_continue_after_pieces() {
    let (mut stream, connection, writer) = served(payload(), b"").await;
    let Stream::Spliced(spliced) = &mut stream else {
        panic!("a QUIC stream is not read through Splice")
    };
    let mut read = Vec::new();
    while read.len() < 100_000 {
        let piece = poll_fn(|cx| {
            let ReadForm::Pieces(pieces) = spliced.read_form() else {
                panic!("QUIC streams are read in pieces")
            };
            pieces
                .poll_read_piece(cx)
                .expect("QUIC streams are read in pieces")
        })
        .await
        .unwrap();
        assert!(!piece.is_empty(), "ended after {} bytes", read.len());
        read.extend_from_slice(&piece);
    }
    let mut rest = Vec::new();
    tokio::io::AsyncReadExt::read_to_end(&mut stream, &mut rest)
        .await
        .unwrap();
    read.extend_from_slice(&rest);
    let expected = payload();
    assert_eq!(read.len(), expected.len(), "read length");
    assert!(read == expected, "data differs from what was sent");
    connection.close(0u32.into(), b"");
    writer.await.unwrap();
}
