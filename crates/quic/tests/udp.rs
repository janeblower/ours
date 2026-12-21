use std::io;
use std::path::Path;
use std::sync::Arc;

use ours_api::{Destination, PacketConn};
use ours_bufpool::packet_buf;
use ours_quic::udp::{Codec, Flow, Message, Sessions};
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

/// Session, packet, fragment and count, then the data.
struct Plain;

const HEADER: usize = 8;

impl Codec for Plain {
    const MAX_PACKET: usize = u16::MAX as usize;

    fn encode(message: &Message<&[u8]>) -> io::Result<Vec<u8>> {
        let mut bytes = Vec::with_capacity(HEADER + message.data.len());
        bytes.extend_from_slice(&message.session.to_be_bytes());
        bytes.extend_from_slice(&message.packet.to_be_bytes());
        bytes.extend_from_slice(&[message.fragment, message.fragments]);
        bytes.extend_from_slice(message.data);
        Ok(bytes)
    }

    fn decode(_: &[u8]) -> io::Result<Option<Message>> {
        Ok(None)
    }
}

/// A client's connection and the server's, on a path that starts at 1400 bytes.
async fn pair() -> (quinn::Connection, quinn::Connection) {
    let certificate = CertificateDer::from_pem_slice(&data("server.pem")).unwrap();
    let key = PrivateKeyDer::from_pem_slice(&data("server.key")).unwrap();
    let tls = rustls::ServerConfig::builder_with_provider(Arc::new(ours_tls13::ring_provider()))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![certificate], key)
        .unwrap();
    let mut transport = quinn::TransportConfig::default();
    transport.initial_mtu(1400);
    let transport = Arc::new(transport);
    let server = quinn::Endpoint::server(
        ours_quic::server_config(tls, Arc::clone(&transport)).unwrap(),
        "127.0.0.1:0".parse().unwrap(),
    )
    .unwrap();
    let mut roots = rustls::RootCertStore::empty();
    roots
        .add(CertificateDer::from_pem_slice(&data("ca.pem")).unwrap())
        .unwrap();
    let tls = rustls::ClientConfig::builder_with_provider(Arc::new(ours_tls13::ring_provider()))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    let mut client = quinn::Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
    client.set_default_client_config(ours_quic::client_config(tls, transport).unwrap());
    let address = server.local_addr().unwrap();
    let (client, server) = tokio::join!(
        async { client.connect(address, "example.com").unwrap().await },
        async { server.accept().await.unwrap().await }
    );
    (client.unwrap(), server.unwrap())
}

fn send(flow: &mut Flow<Plain>, length: usize) {
    let mut packet = packet_buf(length);
    packet.extend_from_slice(&vec![7; length]).unwrap();
    let destination = Destination::Socket("192.0.2.1:53".parse().unwrap());
    flow.send(packet, &destination).unwrap();
}

/// sing-quic cuts at 1197 bytes whatever the path carries; a packet of inner QUIC then took
/// two datagrams.
#[tokio::test]
async fn a_packet_the_path_carries_goes_whole() {
    let (client, server) = pair().await;
    let limit = client.max_datagram_size().unwrap();
    assert!(limit > 1300, "the path carries {limit} bytes");
    let mut flow = Flow::<Plain>::new(client.clone(), Sessions::new(false), 1, false);
    send(&mut flow, 1300 - HEADER);
    assert_eq!(server.read_datagram().await.unwrap().len(), 1300);
    // Discovery may have raised what the path carries by now.
    let limit = client.max_datagram_size().unwrap();
    send(&mut flow, limit + 100);
    let pieces = [
        server.read_datagram().await.unwrap(),
        server.read_datagram().await.unwrap(),
    ];
    assert!(
        pieces
            .iter()
            .all(|piece| piece.len() <= limit && piece[7] == 2),
        "pieces of {:?} bytes for a limit of {limit}",
        pieces.each_ref().map(|piece| piece.len())
    );
}
