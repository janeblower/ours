//! UDP over QUIC datagrams (`sing-quic/hysteria/packet.go`): each flow a session the server
//! numbered, held open by the stream that asked for it.

use std::collections::HashMap;
use std::io;
use std::sync::{Arc, Mutex, MutexGuard};
use std::task::{Context, Poll};

use bytes::Bytes;
use ours_api::{Destination, PacketConn};
use ours_bufpool::{Buf, packet_buf};
use ours_quic::{Connection, RecvStream, SendDatagramError, SendStream};
use tokio::sync::mpsc;
use tokio::task::JoinHandle;

use crate::protocol::{Defragger, Message, destination};

/// What a message is cut to before the connection says what it can carry.
const UDP_MTU: usize = 1200 - 3;
/// Packets a flow holds unread before more are dropped.
const QUEUE: usize = 64;

type Packet = (Vec<u8>, Destination);

#[derive(Default)]
struct State {
    flows: HashMap<u32, mpsc::Sender<Packet>>,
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

    /// Gives a packet to its flow; a packet of no flow is dropped.
    pub(crate) fn deliver(&self, message: Message) {
        let mut state = self.lock();
        let Some(message) = state.defragger.feed(message) else {
            return;
        };
        let Some(sender) = state.flows.get(&message.session) else {
            return;
        };
        if let Ok(destination) = destination(&message.host, message.port) {
            // A flow that is not read loses packets, as UDP does.
            let _ = sender.try_send((message.data, destination));
        }
    }

    /// Ends every flow: their reads fail from now on.
    pub(crate) fn clear(&self) {
        self.lock().flows.clear();
    }
}

/// One UDP flow of a connection.
pub(crate) struct Flow {
    connection: Connection,
    sessions: Sessions,
    session: u32,
    receiver: mpsc::Receiver<Packet>,
    packet: u32,
    mtu: usize,
    stream: SendStream,
    hold: JoinHandle<()>,
}

impl Flow {
    /// A flow that lasts as long as the stream that opened it.
    pub(crate) fn new(
        connection: Connection,
        sessions: Sessions,
        session: u32,
        stream: SendStream,
        mut held: RecvStream,
    ) -> Flow {
        let (sender, receiver) = mpsc::channel(QUEUE);
        sessions.lock().flows.insert(session, sender);
        let ended = sessions.clone();
        let hold = ours_api::task::spawn(async move {
            let mut buf = [0; 1024];
            while let Ok(Some(_)) = held.read(&mut buf).await {}
            ended.lock().flows.remove(&session);
        });
        Flow {
            connection,
            sessions,
            session,
            receiver,
            packet: 0,
            mtu: UDP_MTU,
            stream,
            hold,
        }
    }

    fn send_messages(&self, message: &Message, limit: usize) -> Result<(), SendDatagramError> {
        message
            .datagrams(limit)
            .try_for_each(|message| self.connection.send_datagram(Bytes::from(message.encode())))
    }
}

impl Drop for Flow {
    fn drop(&mut self) {
        self.hold.abort();
        self.sessions.lock().flows.remove(&self.session);
        let _ = self.stream.finish();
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
        if packet.len() > usize::from(u16::MAX) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "packet too large",
            ));
        }
        self.packet = self.packet.wrapping_add(1);
        let message = Message {
            session: self.session,
            host: destination.address().host.to_string(),
            port: destination.port(),
            packet: (self.packet % u32::from(u16::MAX)) as u16,
            fragment: 0,
            fragments: 1,
            data: packet.to_vec(),
        };
        match self.send_messages(&message, self.mtu) {
            Ok(()) => Ok(()),
            // The path carries less than was assumed: cut to what it carries from now on.
            Err(SendDatagramError::TooLarge) => match self.connection.max_datagram_size() {
                Some(limit) if limit > 3 && limit - 3 < self.mtu => {
                    self.mtu = limit - 3;
                    self.send_messages(&message, self.mtu)
                        .map_err(io::Error::other)
                }
                _ => Err(io::Error::other(SendDatagramError::TooLarge)),
            },
            Err(error) => Err(io::Error::other(error)),
        }
    }
}
