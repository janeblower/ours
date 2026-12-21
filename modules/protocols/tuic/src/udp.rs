//! UDP relay (`sing-quic/tuic/packet.go`): each flow a session of the connection, each packet
//! a QUIC datagram (`native`) or a unidirectional stream of its own (`quic`).

use std::io;

use ours_quic::Connection;
use ours_quic::udp::{Flow, Sessions, send_stream};
use tokio::io::AsyncReadExt;

use crate::protocol::{self, Codec, Message};

/// Reads what a unidirectional stream carries past its version and command: a packet.
pub(crate) async fn read_packet(stream: &mut ours_quic::RecvStream) -> io::Result<Message> {
    let mut head = [0; 2];
    AsyncReadExt::read_exact(stream, &mut head).await?;
    if head[0] != protocol::VERSION {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("unknown version {}", head[0]),
        ));
    }
    if head[1] != protocol::PACKET {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("unknown command {}", head[1]),
        ));
    }
    protocol::read(stream).await
}

/// A client tells the server when a flow ends; a server just forgets it.
struct Dissociate {
    connection: Connection,
    session: u16,
}

impl Drop for Dissociate {
    fn drop(&mut self) {
        if tokio::runtime::Handle::try_current().is_ok() {
            send_stream(
                self.connection.clone(),
                protocol::dissociate(self.session),
                None,
            );
        }
    }
}

/// A flow whose packets go in datagrams, or (`over_stream`) a unidirectional stream each.
pub(crate) fn flow(
    connection: Connection,
    sessions: Sessions,
    session: u16,
    over_stream: bool,
    client: bool,
) -> Flow<Codec> {
    let flow = Flow::new(
        connection.clone(),
        sessions,
        u32::from(session),
        over_stream,
    );
    match client {
        true => flow.holding(Dissociate {
            connection,
            session,
        }),
        false => flow,
    }
}

#[cfg(test)]
mod tests {
    use std::path::Path;
    use std::sync::Arc;

    use ours_api::{Destination, PacketConn};
    use ours_bufpool::packet_buf;
    use ours_quic::{Endpoint, TransportConfig, VarInt};
    use rustls::pki_types::pem::PemObject;
    use rustls::pki_types::{CertificateDer, PrivateKeyDer};

    use super::*;

    fn data(name: &str) -> Vec<u8> {
        std::fs::read(
            Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("../../system/tls/tests/data")
                .join(name),
        )
        .unwrap()
    }

    /// A client's connection to a server that grants it no unidirectional streams.
    async fn stingy() -> (Connection, Connection) {
        let provider = Arc::new(ours_tls13::ring_provider());
        let tls = rustls::ServerConfig::builder_with_provider(Arc::clone(&provider))
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(
                vec![CertificateDer::from_pem_slice(&data("server.pem")).unwrap()],
                PrivateKeyDer::from_pem_slice(&data("server.key")).unwrap(),
            )
            .unwrap();
        let mut transport = TransportConfig::default();
        transport.max_concurrent_uni_streams(VarInt::from_u32(0));
        let server = Endpoint::server(
            ours_quic::server_config(tls, Arc::new(transport)).unwrap(),
            "127.0.0.1:0".parse().unwrap(),
        )
        .unwrap();
        let mut roots = rustls::RootCertStore::empty();
        roots
            .add(CertificateDer::from_pem_slice(&data("ca.pem")).unwrap())
            .unwrap();
        let tls = rustls::ClientConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth();
        let mut client = Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
        client.set_default_client_config(
            ours_quic::client_config(tls, Arc::new(TransportConfig::default())).unwrap(),
        );
        let address = server.local_addr().unwrap();
        let (connection, accepted) = tokio::join!(
            async { client.connect(address, "example.com").unwrap().await },
            async { server.accept().await.unwrap().await }
        );
        (connection.unwrap(), accepted.unwrap())
    }

    #[tokio::test]
    async fn packets_over_streams_a_peer_does_not_take_are_dropped() {
        let (connection, _server) = stingy().await;
        let metrics = tokio::runtime::Handle::current().metrics();
        let before = metrics.num_alive_tasks();
        let mut flow = flow(connection, Sessions::new(false), 1, true, false);
        let destination = Destination::Socket("127.0.0.1:53".parse().unwrap());
        for _ in 0..ours_quic::udp::STREAMS * 4 {
            let mut packet = packet_buf(100);
            packet.extend_from_slice(&[1; 100]).unwrap();
            flow.send(packet, &destination).unwrap();
        }
        let waiting = metrics.num_alive_tasks() - before;
        assert!(
            waiting <= ours_quic::udp::STREAMS,
            "{waiting} tasks wait for a stream"
        );
    }
}
