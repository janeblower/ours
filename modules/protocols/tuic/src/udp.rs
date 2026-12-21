//! UDP relay (`sing-quic/tuic/packet.go`): each flow a session of the connection, each packet
//! a QUIC datagram (`native`) or a unidirectional stream of its own (`quic`).

use std::collections::HashMap;
use std::io;
use std::sync::{Arc, Mutex, MutexGuard};
use std::task::{Context, Poll};

use bytes::Bytes;
use ours_api::{Destination, PacketConn};
use ours_bufpool::{Buf, packet_buf};
use ours_quic::{Connection, SendDatagramError};
use tokio::io::AsyncReadExt;
use tokio::sync::{OwnedSemaphorePermit, Semaphore, mpsc};

use crate::protocol::{self, Defragger, Message};

/// What a message is cut to before the connection says what it can carry.
const UDP_MTU: usize = 1200 - 3;
/// Packets a flow holds unread before more are dropped.
const QUEUE: usize = 64;
/// Packets a connection has on their way over streams (`quic` mode) before more are dropped.
const STREAMS: usize = 256;

type Packet = (Vec<u8>, Destination);

#[derive(Default)]
struct State {
    flows: HashMap<u16, mpsc::Sender<Packet>>,
    defragger: Defragger,
}

/// The flows of a connection by session, the fragments of packets still arriving, and the
/// packets still being sent over streams.
#[derive(Clone)]
pub(crate) struct Sessions(Arc<Mutex<State>>, Arc<Semaphore>);

impl Default for Sessions {
    fn default() -> Sessions {
        Sessions(Arc::default(), Arc::new(Semaphore::new(STREAMS)))
    }
}

impl Sessions {
    fn lock(&self) -> MutexGuard<'_, State> {
        self.0
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    /// Takes a message in: none back when it went to its flow or waits for its other
    /// fragments, the whole packet when its session has no flow.
    pub(crate) fn deliver(&self, message: Message) -> Option<Message> {
        let mut state = self.lock();
        let message = state.defragger.feed(message)?;
        let Some(sender) = state
            .flows
            .get(&message.session)
            .filter(|sender| !sender.is_closed())
        else {
            return Some(message);
        };
        if let Some(destination) = message.destination {
            // A flow that is not read loses packets, as UDP does.
            let _ = sender.try_send((message.data, destination));
        }
        None
    }

    /// Ends a flow the peer dissociated.
    pub(crate) fn remove(&self, session: u16) {
        self.lock().flows.remove(&session);
    }

    /// Ends every flow: their reads fail from now on.
    pub(crate) fn clear(&self) {
        self.lock().flows.clear();
    }
}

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
    Message::read(stream).await
}

/// One UDP flow of a connection.
pub(crate) struct Flow {
    connection: Connection,
    sessions: Sessions,
    session: u16,
    receiver: mpsc::Receiver<Packet>,
    packet: u32,
    mtu: usize,
    over_stream: bool,
    /// A client tells the server when a flow ends; a server just forgets it.
    client: bool,
}

impl Flow {
    pub(crate) fn new(
        connection: Connection,
        sessions: Sessions,
        session: u16,
        over_stream: bool,
        client: bool,
    ) -> Flow {
        let (sender, receiver) = mpsc::channel(QUEUE);
        sessions.lock().flows.insert(session, sender);
        Flow {
            connection,
            sessions,
            session,
            receiver,
            packet: 0,
            mtu: UDP_MTU,
            over_stream,
            client,
        }
    }

    /// A packet that arrived before the flow existed, and opened it.
    pub(crate) fn first(&mut self, message: Message) {
        if let (Some(sender), Some(destination)) = (
            self.sessions.lock().flows.get(&self.session),
            message.destination,
        ) {
            let _ = sender.try_send((message.data, destination));
        }
    }

    fn send_messages(
        &self,
        message: &Message,
        limit: usize,
    ) -> io::Result<Result<(), SendDatagramError>> {
        for message in message.datagrams(limit) {
            if let Err(error) = self
                .connection
                .send_datagram(Bytes::from(message.encode()?))
            {
                return Ok(Err(error));
            }
        }
        Ok(Ok(()))
    }
}

/// Sends `bytes` on a unidirectional stream of its own, holding `permit` until it is sent.
fn send_stream(connection: Connection, bytes: Vec<u8>, permit: Option<OwnedSemaphorePermit>) {
    ours_api::task::spawn(async move {
        let _permit = permit;
        let Ok(mut stream) = connection.open_uni().await else {
            return;
        };
        if stream.write_all(&bytes).await.is_ok() {
            let _ = stream.finish();
        }
    });
}

impl Drop for Flow {
    fn drop(&mut self) {
        self.sessions.lock().flows.remove(&self.session);
        if self.client && tokio::runtime::Handle::try_current().is_ok() {
            send_stream(
                self.connection.clone(),
                protocol::dissociate(self.session),
                None,
            );
        }
    }
}

impl PacketConn for Flow {
    fn poll_recv(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<(Buf, Destination)>> {
        loop {
            let Some((data, destination)) = std::task::ready!(self.receiver.poll_recv(cx)) else {
                return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
            };
            let mut packet = packet_buf(data.len());
            if packet.extend_from_slice(&data).is_err() {
                continue;
            }
            return Poll::Ready(Ok((packet, destination)));
        }
    }

    fn poll_send_ready(&mut self, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn send(&mut self, packet: Buf, destination: &Destination) -> io::Result<()> {
        self.packet = self.packet.wrapping_add(1);
        let message = Message {
            session: self.session,
            packet: (self.packet % u32::from(u16::MAX)) as u16,
            fragments: 1,
            fragment: 0,
            destination: Some(destination.clone()),
            data: packet.to_vec(),
        };
        if self.over_stream {
            // A peer that takes no streams would otherwise hold a task per packet: drop it, as UDP.
            let Ok(permit) = Arc::clone(&self.sessions.1).try_acquire_owned() else {
                return Ok(());
            };
            send_stream(self.connection.clone(), message.encode()?, Some(permit));
            return Ok(());
        }
        match self.send_messages(&message, self.mtu)? {
            Ok(()) => Ok(()),
            // The path carries less than was assumed: cut to what it carries from now on.
            Err(SendDatagramError::TooLarge) => match self.connection.max_datagram_size() {
                Some(limit) if limit > 3 && limit - 3 < self.mtu => {
                    self.mtu = limit - 3;
                    self.send_messages(&message, self.mtu)?
                        .map_err(io::Error::other)
                }
                _ => Err(io::Error::other(SendDatagramError::TooLarge)),
            },
            Err(error) => Err(io::Error::other(error)),
        }
    }
}

#[cfg(test)]
mod tests {
    use std::path::Path;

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
        let mut flow = Flow::new(connection, Sessions::default(), 1, true, false);
        let destination = Destination::Socket("127.0.0.1:53".parse().unwrap());
        for _ in 0..STREAMS * 4 {
            let mut packet = packet_buf(100);
            packet.extend_from_slice(&[1; 100]).unwrap();
            flow.send(packet, &destination).unwrap();
        }
        let waiting = metrics.num_alive_tasks() - before;
        assert!(waiting <= STREAMS, "{waiting} tasks wait for a stream");
    }
}
