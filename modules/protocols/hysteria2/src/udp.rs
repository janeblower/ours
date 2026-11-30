//! UDP over QUIC datagrams (`sing-quic/hysteria2/packet.go`): each flow a session of the
//! connection, each packet a message or the fragments of one.

use std::collections::HashMap;
use std::io;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};

use bytes::Bytes;
use ours_api::{Destination, PacketConn};
use ours_bufpool::{Buf, packet_buf};
use ours_quic::{Connection, SendDatagramError};
use tokio::sync::mpsc;

use crate::protocol::{self, Defragger, MAX_UDP, Message};

/// What a message is cut to before the connection says what it can carry.
const UDP_MTU: usize = 1200 - 3;
/// Messages a flow holds unread before more are dropped.
const QUEUE: usize = 64;

/// The flows of a connection by session, each the sender of what arrives for it.
#[derive(Clone, Default)]
pub(crate) struct Sessions(Arc<Mutex<HashMap<u32, mpsc::Sender<Message>>>>);

impl Sessions {
    fn lock(&self) -> std::sync::MutexGuard<'_, HashMap<u32, mpsc::Sender<Message>>> {
        self.0
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    /// Gives `message` to its flow; false when the session has none.
    pub(crate) fn deliver(&self, message: Message) -> Result<(), Message> {
        let sender = self
            .lock()
            .get(&message.session)
            .filter(|sender| !sender.is_closed())
            .cloned();
        match sender {
            Some(sender) => {
                // A flow that is not read loses packets, as UDP does.
                let _ = sender.try_send(message);
                Ok(())
            }
            None => Err(message),
        }
    }

    /// Ends every flow: their reads fail from now on.
    pub(crate) fn clear(&self) {
        self.lock().clear();
    }
}

/// One UDP flow of a connection.
pub(crate) struct Flow {
    connection: Connection,
    sessions: Sessions,
    session: u32,
    receiver: mpsc::Receiver<Message>,
    defragger: Defragger,
    packet: u32,
}

impl Flow {
    pub(crate) fn new(connection: Connection, sessions: Sessions, session: u32) -> Flow {
        let (sender, receiver) = mpsc::channel(QUEUE);
        sessions.lock().insert(session, sender);
        Flow {
            connection,
            sessions,
            session,
            receiver,
            defragger: Defragger::default(),
            packet: 0,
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
        self.sessions.lock().remove(&self.session);
    }
}

impl PacketConn for Flow {
    fn poll_recv(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<(Buf, Destination)>> {
        loop {
            let Some(message) = std::task::ready!(self.receiver.poll_recv(cx)) else {
                return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
            };
            let Some(message) = self.defragger.feed(message) else {
                continue;
            };
            let Ok(destination) = protocol::destination(&message.destination) else {
                continue;
            };
            let mut packet = packet_buf(message.data.len());
            if packet.extend_from_slice(&message.data).is_err() {
                continue;
            }
            return Poll::Ready(Ok((packet, destination)));
        }
    }

    fn poll_send_ready(&mut self, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn send(&mut self, packet: Buf, destination: &Destination) -> io::Result<()> {
        if packet.len() > MAX_UDP {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "packet too large",
            ));
        }
        self.packet = self.packet.wrapping_add(1);
        let message = Message {
            session: self.session,
            packet: (self.packet % u32::from(u16::MAX)) as u16,
            fragment: 0,
            fragments: 1,
            destination: destination.address().to_string(),
            data: packet.to_vec(),
        };
        match self.send_messages(&message, UDP_MTU) {
            Ok(()) => Ok(()),
            // The path carries less than was assumed: cut to what it carries.
            Err(SendDatagramError::TooLarge) => match self.connection.max_datagram_size() {
                Some(limit) if limit > 3 => self
                    .send_messages(&message, limit - 3)
                    .map_err(io::Error::other),
                _ => Err(io::Error::other(SendDatagramError::TooLarge)),
            },
            Err(error) => Err(io::Error::other(error)),
        }
    }
}
