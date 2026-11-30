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
use tokio::sync::mpsc;

use crate::protocol::{self, Defragger, Message};

/// What a message is cut to before the connection says what it can carry.
const UDP_MTU: usize = 1200 - 3;
/// Packets a flow holds unread before more are dropped.
const QUEUE: usize = 64;

type Packet = (Vec<u8>, Destination);

#[derive(Default)]
struct State {
    flows: HashMap<u16, mpsc::Sender<Packet>>,
    defragger: Defragger,
}

/// The flows of a connection by session, and the fragments of packets still arriving.
#[derive(Clone, Default)]
pub(crate) struct Sessions(Arc<Mutex<State>>);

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

/// Sends `bytes` on a unidirectional stream of its own.
fn send_stream(connection: Connection, bytes: Vec<u8>) {
    ours_api::task::spawn(async move {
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
            send_stream(self.connection.clone(), protocol::dissociate(self.session));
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
            send_stream(self.connection.clone(), message.encode()?);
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
