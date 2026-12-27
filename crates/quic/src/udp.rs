//! UDP over a QUIC connection as Hysteria, Hysteria 2 and TUIC carry it (`packet.go` of each in
//! sing-quic): each flow a session of the connection, each packet a QUIC datagram, or the
//! fragments of one when it does not fit, or (TUIC's `quic` mode) a unidirectional stream.
//! A protocol only writes and reads its messages ([`Codec`]).

use std::collections::HashMap;
use std::io;
use std::marker::PhantomData;
use std::sync::{Arc, Mutex, MutexGuard};
use std::task::{Context, Poll};
use std::time::Instant;

use bytes::Bytes;
use ours_api::{Destination, PacketConn, lock};
use ours_bufpool::{Buf, packet_buf};
use ours_wire::frag::{self, Fragment};
use quinn::{Connection, SendDatagramError};
use tokio::sync::{OwnedSemaphorePermit, Semaphore, mpsc};

/// What a message is cut to when the connection does not say what it carries.
const UDP_MTU: usize = 1200 - 3;
/// Packets a flow holds unread before more are dropped.
const QUEUE: usize = 64;
/// Packets a connection has on their way over streams before more are dropped.
pub const STREAMS: usize = 256;
/// Flows a client may open on one connection, as many as it may open streams.
pub const MAX_FLOWS: usize = 1024;

/// A UDP packet or a fragment of one.
#[derive(Clone, Debug, PartialEq)]
pub struct Message<D = Vec<u8>> {
    pub session: u32,
    pub packet: u16,
    pub fragment: u8,
    pub fragments: u8,
    /// None when the message names no address it may be sent to, or leaves it out (a TUIC
    /// fragment past the first).
    pub destination: Option<Destination>,
    pub data: D,
}

impl Message {
    fn borrowed(&self) -> Message<&[u8]> {
        Message {
            session: self.session,
            packet: self.packet,
            fragment: self.fragment,
            fragments: self.fragments,
            destination: self.destination.clone(),
            data: &self.data,
        }
    }
}

/// How a protocol writes a message and reads one from a datagram.
pub trait Codec: Send + 'static {
    /// The most a packet may carry.
    const MAX_PACKET: usize;

    fn encode(message: &Message<&[u8]>) -> io::Result<Vec<u8>>;

    /// None for a datagram that carries no packet.
    fn decode(datagram: &[u8]) -> io::Result<Option<Message>>;
}

/// `whole`, the encoded `message`, as datagrams that each fit `limit`: itself when it fits, or
/// when it cannot be cut so that it does and the connection is left to refuse it.
fn datagrams<C: Codec>(
    message: &Message<&[u8]>,
    whole: Vec<u8>,
    limit: usize,
    mut send: impl FnMut(Vec<u8>) -> Result<(), SendDatagramError>,
) -> io::Result<Result<(), SendDatagramError>> {
    if whole.len() <= limit {
        return Ok(send(whole));
    }
    let Some(pieces) = frag::pieces(message.data, whole.len() - message.data.len(), limit) else {
        return Ok(send(whole));
    };
    for piece in pieces {
        let fragment = C::encode(&Message {
            fragment: piece.index,
            fragments: piece.count,
            data: piece.data,
            ..message.clone()
        })?;
        if let Err(error) = send(fragment) {
            return Ok(Err(error));
        }
    }
    Ok(Ok(()))
}

/// `message` as the datagrams of at most `limit` bytes each that carry it.
pub fn split<C: Codec>(message: &Message, limit: usize) -> io::Result<Vec<Vec<u8>>> {
    let (message, mut out) = (message.borrowed(), Vec::new());
    datagrams::<C>(&message, C::encode(&message)?, limit, |datagram| {
        out.push(datagram);
        Ok(())
    })?
    .map_err(io::Error::other)?;
    Ok(out)
}

/// Puts fragments back together, by session and packet. A packet whose fragments stop
/// arriving is forgotten.
pub struct Defragger(frag::Defragger<(u32, u16), Option<Destination>>);

impl Default for Defragger {
    fn default() -> Self {
        // The three protocols put packets together alike.
        Defragger(frag::Defragger::new(frag::HYSTERIA2))
    }
}

impl Defragger {
    /// The packet `message` completes, if it does.
    pub fn feed(&mut self, message: Message) -> Option<Message> {
        if message.fragments <= 1 {
            return Some(message);
        }
        let (session, packet) = (message.session, message.packet);
        let (destination, data) = self.0.feed(
            Instant::now(),
            (session, packet),
            Fragment {
                index: message.fragment,
                count: message.fragments,
                meta: message.destination,
                data: message.data,
            },
        )?;
        Some(Message {
            session,
            packet,
            fragment: 0,
            fragments: 1,
            destination,
            data,
        })
    }
}

type Packet = (Vec<u8>, Destination);

#[derive(Default)]
struct State {
    flows: HashMap<u32, mpsc::Sender<Packet>>,
    defragger: Defragger,
}

struct Shared {
    state: Mutex<State>,
    /// Whether a packet of a session with no flow opens one.
    opens: bool,
    streams: Arc<Semaphore>,
}

/// The flows of a connection by session, the fragments of packets still arriving, and the
/// packets still being sent over streams.
#[derive(Clone)]
pub struct Sessions(Arc<Shared>);

impl Sessions {
    /// The flows of a connection whose peer opens them with a packet of a new session (`opens`,
    /// a Hysteria 2 or TUIC server), else only with what this side numbers.
    pub fn new(opens: bool) -> Sessions {
        Sessions(Arc::new(Shared {
            state: Mutex::default(),
            opens,
            streams: Arc::new(Semaphore::new(STREAMS)),
        }))
    }

    fn lock(&self) -> MutexGuard<'_, State> {
        lock(&self.0.state)
    }

    /// Takes a message in: none back when it went to its flow, waits for its other fragments
    /// or is dropped; the whole packet when it opens a flow.
    pub fn deliver(&self, message: Message) -> Option<Message> {
        let mut state = self.lock();
        let open = |state: &State| {
            state
                .flows
                .get(&message.session)
                .filter(|sender| !sender.is_closed())
                .is_some()
        };
        // A packet no flow takes is not put together, nor one past the flows a peer may open.
        if !open(&state) && !(self.0.opens && state.flows.len() < MAX_FLOWS) {
            return None;
        }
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

    /// Ends the flow of `session`.
    pub fn remove(&self, session: u32) {
        self.lock().flows.remove(&session);
    }

    /// Ends the flow of `session` that reads `receiver`. A new flow may have taken the session
    /// since (a TUIC `DISSOCIATE` and a packet after it); that one stays.
    fn release(&self, session: u32, receiver: &mut mpsc::Receiver<Packet>) {
        receiver.close();
        let mut state = self.lock();
        if state
            .flows
            .get(&session)
            .is_some_and(mpsc::Sender::is_closed)
        {
            state.flows.remove(&session);
        }
    }

    /// Ends every flow: their reads fail from now on.
    pub fn clear(&self) {
        self.lock().flows.clear();
    }
}

/// Decodes each datagram of `connection` for `each` until the connection ends or one does not
/// decode, which closes it and is returned; the flows end either way.
pub async fn receive<C: Codec>(
    connection: &Connection,
    flows: &Sessions,
    mut each: impl FnMut(Message),
) -> io::Result<()> {
    let mut result = Ok(());
    while let Ok(datagram) = connection.read_datagram().await {
        match C::decode(&datagram) {
            Ok(Some(message)) => each(message),
            Ok(None) => {}
            Err(error) => {
                connection.close(0u32.into(), b"");
                result = Err(error);
                break;
            }
        }
    }
    flows.clear();
    result
}

/// Sends `bytes` on a unidirectional stream of its own, holding `permit` until it is sent.
pub fn send_stream(connection: Connection, bytes: Vec<u8>, permit: Option<OwnedSemaphorePermit>) {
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

/// One UDP flow of a connection.
pub struct Flow<C> {
    connection: Connection,
    sessions: Sessions,
    session: u32,
    receiver: mpsc::Receiver<Packet>,
    packet: u32,
    /// What a datagram carries, as the connection last said.
    mtu: usize,
    over_stream: bool,
    /// What else the flow holds while it lasts.
    _guard: Option<Box<dyn Send>>,
    codec: PhantomData<fn() -> C>,
}

impl<C: Codec> Flow<C> {
    /// A flow of `session` whose packets go in datagrams, or over streams of their own.
    pub fn new(
        connection: Connection,
        sessions: Sessions,
        session: u32,
        over_stream: bool,
    ) -> Flow<C> {
        let (sender, receiver) = mpsc::channel(QUEUE);
        sessions.lock().flows.insert(session, sender);
        Flow {
            mtu: connection.max_datagram_size().unwrap_or(UDP_MTU),
            connection,
            sessions,
            session,
            receiver,
            packet: 0,
            over_stream,
            _guard: None,
            codec: PhantomData,
        }
    }

    /// The flow holding `guard` until it ends.
    pub fn holding(mut self, guard: impl Send + 'static) -> Flow<C> {
        self._guard = Some(Box::new(guard));
        self
    }

    fn send_datagrams(
        &mut self,
        message: &Message<&[u8]>,
    ) -> io::Result<Result<(), SendDatagramError>> {
        let whole = C::encode(message)?;
        // The path may carry more than when the flow last asked: a packet past that asks again,
        // so that it is not cut when it need not be.
        if whole.len() > self.mtu
            && let Some(limit) = self.connection.max_datagram_size()
        {
            self.mtu = limit;
        }
        let connection = &self.connection;
        datagrams::<C>(message, whole, self.mtu, |datagram| {
            connection.send_datagram(Bytes::from(datagram))
        })
    }
}

impl<C> Drop for Flow<C> {
    fn drop(&mut self) {
        self.sessions.release(self.session, &mut self.receiver);
    }
}

impl<C: Codec> PacketConn for Flow<C> {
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
        if packet.len() > C::MAX_PACKET {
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
            destination: Some(destination.clone()),
            data: &packet[..],
        };
        if self.over_stream {
            // A peer that takes no streams would otherwise hold a task per packet: drop it, as UDP.
            let bytes = C::encode(&message)?;
            let Ok(permit) = Arc::clone(&self.sessions.0.streams).try_acquire_owned() else {
                return Ok(());
            };
            send_stream(self.connection.clone(), bytes, Some(permit));
            return Ok(());
        }
        match self.send_datagrams(&message)? {
            Ok(()) => Ok(()),
            // The path carries less than was assumed: cut to what it carries from now on.
            Err(SendDatagramError::TooLarge) => match self.connection.max_datagram_size() {
                Some(limit) if limit < self.mtu => {
                    self.mtu = limit;
                    self.send_datagrams(&message)?.map_err(io::Error::other)
                }
                _ => Err(io::Error::other(SendDatagramError::TooLarge)),
            },
            Err(error) => Err(io::Error::other(error)),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn message(session: u32, fragment: u8, fragments: u8) -> Message {
        Message {
            session,
            packet: 1,
            fragment,
            fragments,
            destination: Some(Destination::Socket("192.0.2.1:53".parse().unwrap())),
            data: vec![fragment; 8],
        }
    }

    /// A flow as `Flow::new` registers it, without a connection.
    fn flow(sessions: &Sessions, session: u32) -> mpsc::Receiver<Packet> {
        let (sender, receiver) = mpsc::channel(QUEUE);
        sessions.lock().flows.insert(session, sender);
        receiver
    }

    #[test]
    fn a_peer_opens_no_more_flows_than_the_limit() {
        let sessions = Sessions::new(true);
        let _flows: Vec<_> = (0..MAX_FLOWS as u32 - 1)
            .map(|session| flow(&sessions, session))
            .collect();
        let last = MAX_FLOWS as u32;
        assert_eq!(
            sessions.deliver(message(last, 0, 1)),
            Some(message(last, 0, 1))
        );
        let _last = flow(&sessions, last);
        assert_eq!(sessions.deliver(message(last + 1, 0, 1)), None);
        let mut known = flow(&sessions, 0);
        assert_eq!(sessions.deliver(message(0, 0, 1)), None);
        assert!(
            known.try_recv().is_ok(),
            "a known flow still gets its packets"
        );
    }

    #[test]
    fn a_flow_ending_late_leaves_the_one_that_took_its_session() {
        let sessions = Sessions::new(true);
        let mut old = flow(&sessions, 3);
        sessions.remove(3);
        let mut new = flow(&sessions, 3);
        sessions.release(3, &mut old);
        assert_eq!(sessions.deliver(message(3, 0, 1)), None);
        assert!(new.try_recv().is_ok(), "the new flow lost its session");
    }

    /// A flow that kept its place once over would leave a peer none after [`MAX_FLOWS`] of them.
    #[test]
    fn a_flow_that_ended_frees_its_place_and_a_removed_one_ends() {
        use mpsc::error::TryRecvError;
        let sessions = Sessions::new(true);
        let mut over = flow(&sessions, 1);
        sessions.release(1, &mut over);
        assert!(sessions.lock().flows.is_empty(), "the flow kept its place");

        let (mut removed, mut other) = (flow(&sessions, 2), flow(&sessions, 3));
        sessions.remove(2);
        assert_eq!(removed.try_recv(), Err(TryRecvError::Disconnected));
        assert_eq!(other.try_recv(), Err(TryRecvError::Empty));
        sessions.clear();
        assert_eq!(other.try_recv(), Err(TryRecvError::Disconnected));
    }

    #[test]
    fn fragments_of_no_flow_are_not_kept() {
        let sessions = Sessions::new(false);
        assert_eq!(sessions.deliver(message(5, 0, 2)), None);
        let mut receiver = flow(&sessions, 5);
        assert_eq!(sessions.deliver(message(5, 1, 2)), None);
        assert!(
            receiver.try_recv().is_err(),
            "a packet came from half its fragments"
        );
        assert_eq!(sessions.deliver(message(5, 0, 2)), None);
        assert_eq!(sessions.deliver(message(5, 1, 2)), None);
        let (data, _) = receiver.try_recv().unwrap();
        assert_eq!(data, [vec![0; 8], vec![1; 8]].concat());
    }
}
