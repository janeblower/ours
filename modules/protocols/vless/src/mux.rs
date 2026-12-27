//! The mux.cool server carried by VLESS command Mux.
use std::collections::HashMap;
use std::io;
use std::net::SocketAddr;
use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
};
use std::task::{Context, Poll};
use std::time::Duration;

use ours_api::stream::AsyncStream;
use ours_api::{Access, Destination, Dispatch, Metadata, Network, PacketConn, Stream};
use ours_bufpool::{Buf, packet_buf};
use ours_wire::addr::Variant;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::{OwnedSemaphorePermit, Semaphore, mpsc};
use tokio::task::JoinSet;

use crate::protocol::address_error;

use ours_wire::cool::{
    NETWORK_TCP as TCP, NETWORK_UDP as UDP, OPTION_DATA as DATA, OPTION_ERROR as ERROR,
    STATUS_END as END, STATUS_KEEP as KEEP, STATUS_KEEP_ALIVE as KEEP_ALIVE, STATUS_NEW as NEW,
};

const QUEUE: usize = 64;
const MAX_SESSIONS: usize = 1024;
const UDP_FLOW_BYTES: usize = 256 * 1024;
const UDP_CARRIER_BYTES: usize = 8 * 1024 * 1024;

struct Packet {
    bytes: Vec<u8>,
    destination: Destination,
    _budget: Option<(OwnedSemaphorePermit, OwnedSemaphorePermit)>,
}

struct Session {
    network: u8,
    bytes: Option<Arc<Semaphore>>,
    destination: Destination,
    input: mpsc::Sender<Packet>,
    remote_closed: Arc<AtomicBool>,
}

fn frame(
    id: u16,
    status: u8,
    option: u8,
    address: Option<&[u8]>,
    payload: Option<&[u8]>,
) -> Vec<u8> {
    let mut meta = Vec::new();
    if let Some(address) = address {
        meta.push(UDP);
        meta.extend_from_slice(address);
    }
    let mut bytes = Vec::with_capacity(8 + meta.len() + payload.map_or(0, <[u8]>::len));
    bytes.extend_from_slice(&((4 + meta.len()) as u16).to_be_bytes());
    bytes.extend_from_slice(&id.to_be_bytes());
    bytes.extend_from_slice(&[status, option]);
    bytes.extend_from_slice(&meta);
    if let Some(payload) = payload {
        bytes.extend_from_slice(&(payload.len() as u16).to_be_bytes());
        bytes.extend_from_slice(payload);
    }
    bytes
}

struct MuxPacket {
    id: u16,
    input: mpsc::Receiver<Packet>,
    output: mpsc::Sender<Vec<u8>>,
    remote_closed: Arc<AtomicBool>,
}

impl Drop for MuxPacket {
    fn drop(&mut self) {
        if !self.remote_closed.swap(true, Ordering::AcqRel) {
            let end = frame(self.id, END, 0, None, None);
            // A full queue must not lose the END: the client would keep the session open.
            if let Err(mpsc::error::TrySendError::Full(end)) = self.output.try_send(end)
                && tokio::runtime::Handle::try_current().is_ok()
            {
                let output = self.output.clone();
                ours_api::task::spawn(async move {
                    let _ = output.send(end).await;
                });
            }
        }
    }
}

impl PacketConn for MuxPacket {
    fn poll_recv(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<(Buf, Destination)>> {
        match self.input.poll_recv(cx) {
            Poll::Ready(Some(Packet {
                bytes, destination, ..
            })) => {
                let mut packet = packet_buf(bytes.len());
                packet
                    .extend_from_slice(&bytes)
                    .expect("packet buffer fits");
                Poll::Ready(Ok((packet, destination)))
            }
            Poll::Ready(None) => Poll::Ready(Err(io::ErrorKind::UnexpectedEof.into())),
            Poll::Pending => Poll::Pending,
        }
    }
    fn poll_send_ready(&mut self, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if self.output.is_closed() {
            Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()))
        } else {
            Poll::Ready(Ok(()))
        }
    }
    fn send(&mut self, packet: Buf, destination: &Destination) -> io::Result<()> {
        if packet.len() > u16::MAX as usize {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        let mut address = Vec::with_capacity(32);
        destination.write(Variant::VMESS, &mut address)?;
        self.output
            .try_send(frame(self.id, KEEP, DATA, Some(&address), Some(&packet)))
            .or_else(|error| match error {
                mpsc::error::TrySendError::Closed(_) => Err(io::ErrorKind::BrokenPipe.into()),
                mpsc::error::TrySendError::Full(_) => Ok(()),
            })
    }
}

async fn bridge_tcp(
    id: u16,
    stream: tokio::io::DuplexStream,
    mut input: mpsc::Receiver<Packet>,
    output: mpsc::Sender<Vec<u8>>,
    closed: Arc<AtomicBool>,
) {
    let (mut reader, mut writer) = tokio::io::split(stream);
    let incoming = async {
        while let Some(packet) = input.recv().await {
            if writer.write_all(&packet.bytes).await.is_err() {
                break;
            }
        }
    };
    let outgoing = async {
        let mut buf = vec![0; 16384];
        loop {
            match reader.read(&mut buf).await {
                Ok(n) if n > 0 => {
                    if output
                        .send(frame(id, KEEP, DATA, None, Some(&buf[..n])))
                        .await
                        .is_err()
                    {
                        break;
                    }
                }
                _ => break,
            }
        }
    };
    tokio::select! { _ = incoming => {}, _ = outgoing => {} }
    if !closed.swap(true, Ordering::AcqRel) {
        let _ = output.send(frame(id, END, 0, None, None)).await;
    }
}

pub async fn serve(
    stream: Box<dyn AsyncStream>,
    dispatcher: Arc<dyn Dispatch>,
    tag: Arc<str>,
    user: Option<Arc<str>>,
    access: Access,
    source: SocketAddr,
    idle: Duration,
) -> io::Result<()> {
    let (mut reader, mut writer) = tokio::io::split(stream);
    let (output, mut outgoing) = mpsc::channel::<Vec<u8>>(QUEUE);
    let writer_task = ours_api::task::spawn(async move {
        while let Some(bytes) = outgoing.recv().await {
            writer.write_all(&bytes).await?;
            writer.flush().await?;
        }
        Ok::<(), io::Error>(())
    });
    let mut tasks = JoinSet::new();
    let mut sessions: HashMap<u16, Session> = HashMap::new();
    let udp_bytes = Arc::new(Semaphore::new(UDP_CARRIER_BYTES));
    let result = async {
        loop {
            while tasks.try_join_next().is_some() {}
            let length = usize::from(reader.read_u16().await?);
            if length < 4 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "mux: short header",
                ));
            }
            let mut header = vec![0; length];
            reader.read_exact(&mut header).await?;
            let id = u16::from_be_bytes([header[0], header[1]]);
            let (status, option) = (header[2], header[3]);
            let (network, destination) = if length > 4 {
                let address = Destination::read(Variant::VMESS, &header[5..])
                    .map_err(|error| {
                        io::Error::new(io::ErrorKind::InvalidData, address_error(error))
                    })?
                    .ok_or_else(|| {
                        io::Error::new(io::ErrorKind::InvalidData, "mux: short address")
                    })?
                    .0;
                (Some(header[4]), Some(address))
            } else {
                (None, None)
            };
            let payload = if option & DATA != 0 {
                let size = usize::from(reader.read_u16().await?);
                let mut payload = vec![0; size];
                reader.read_exact(&mut payload).await?;
                Some(payload)
            } else {
                None
            };
            match status {
                NEW => {
                    let network = network.ok_or_else(|| {
                        io::Error::new(io::ErrorKind::InvalidData, "mux: missing network")
                    })?;
                    let destination = destination.clone().ok_or_else(|| {
                        io::Error::new(io::ErrorKind::InvalidData, "mux: missing destination")
                    })?;
                    if !matches!(network, TCP | UDP) {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "mux: invalid network",
                        ));
                    }
                    sessions.retain(|_, session| !session.input.is_closed());
                    if sessions.len() >= MAX_SESSIONS || sessions.contains_key(&id) {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "mux: duplicate or too many sessions",
                        ));
                    }
                    let (input, incoming) = mpsc::channel(QUEUE);
                    let closed = Arc::new(AtomicBool::new(false));
                    let net = if network == TCP {
                        Network::Tcp
                    } else {
                        Network::Udp
                    };
                    let mut metadata =
                        Metadata::new(Arc::clone(&tag), "vless", net, source, destination.clone());
                    metadata.set_user(user.clone(), access.clone());
                    if network == TCP {
                        let (routed, bridge) = tokio::io::duplex(64 * 1024);
                        dispatcher.route_stream(Stream::Boxed(Box::new(routed)), metadata);
                        ours_api::task::spawn_in(
                            &mut tasks,
                            ours_api::panic::isolate(bridge_tcp(
                                id,
                                bridge,
                                incoming,
                                output.clone(),
                                Arc::clone(&closed),
                            )),
                        );
                    } else {
                        dispatcher.route_packet(
                            Box::new(MuxPacket {
                                id,
                                input: incoming,
                                output: output.clone(),
                                remote_closed: Arc::clone(&closed),
                            }),
                            metadata,
                            idle,
                        );
                    }
                    sessions.insert(
                        id,
                        Session {
                            network,
                            bytes: (network == UDP)
                                .then(|| Arc::new(Semaphore::new(UDP_FLOW_BYTES))),
                            destination,
                            input,
                            remote_closed: closed,
                        },
                    );
                }
                KEEP => {}
                END => {
                    if let Some(session) = sessions.remove(&id) {
                        session.remote_closed.store(true, Ordering::Release);
                    }
                }
                KEEP_ALIVE => {}
                _ => {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "mux: invalid status",
                    ));
                }
            }
            if matches!(status, NEW | KEEP)
                && let Some(payload) = payload.filter(|payload| !payload.is_empty())
            {
                if let Some(session) = sessions.get(&id) {
                    let to = destination.unwrap_or_else(|| session.destination.clone());
                    // Datagram overload is local to this session. Waiting here would stop the
                    // carrier reader and starve every other UDP/TCP session on it.
                    let closed = if session.network == UDP {
                        let charge = payload.capacity().max(1) as u32;
                        let Ok(total) = Arc::clone(&udp_bytes).try_acquire_many_owned(charge)
                        else {
                            continue;
                        };
                        let Ok(flow) = Arc::clone(session.bytes.as_ref().unwrap())
                            .try_acquire_many_owned(charge)
                        else {
                            continue;
                        };
                        matches!(
                            session.input.try_send(Packet {
                                bytes: payload,
                                destination: to,
                                _budget: Some((total, flow))
                            }),
                            Err(mpsc::error::TrySendError::Closed(_))
                        )
                    } else {
                        session
                            .input
                            .send(Packet {
                                bytes: payload,
                                destination: to,
                                _budget: None,
                            })
                            .await
                            .is_err()
                    };
                    if closed {
                        if let Some(session) = sessions.remove(&id) {
                            session.remote_closed.store(true, Ordering::Release);
                        }
                        let _ = output.send(frame(id, END, ERROR, None, None)).await;
                    }
                } else {
                    let _ = output.send(frame(id, END, ERROR, None, None)).await;
                }
            }
        }
    }
    .await;
    for session in sessions.values() {
        session.remote_closed.store(true, Ordering::Release);
    }
    tasks.abort_all();
    writer_task.abort();
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A connection carries a bounded number of sessions, each under an id of its own: what goes
    /// past either ends it.
    #[tokio::test]
    async fn sessions_are_bounded_and_their_ids_unique() {
        let open = |ids: std::ops::Range<u16>| -> Vec<u8> {
            let address = [0, 53, 1, 1, 1, 1, 1];
            ids.flat_map(|id| {
                let [high, low] = id.to_be_bytes();
                [&[0, 12, high, low, NEW, 0, UDP][..], &address].concat()
            })
            .collect()
        };
        let most = MAX_SESSIONS as u16;
        for (frames, refused) in [
            (open(0..most), false),
            (open(0..most + 1), true),
            ([open(0..2), open(1..2)].concat(), true),
        ] {
            let (mut client, server) = tokio::io::duplex(1 << 16);
            let (recorder, _routed) = ours_testkit::Recorder::new();
            client.write_all(&frames).await.unwrap();
            client.shutdown().await.unwrap();
            let served = serve(
                Box::new(server),
                Arc::new(recorder),
                "in".into(),
                None,
                Access::default(),
                "192.0.2.1:1".parse().unwrap(),
                Duration::from_secs(60),
            );
            let ended = tokio::time::timeout(Duration::from_secs(5), served)
                .await
                .unwrap()
                .unwrap_err();
            let expected = match refused {
                true => io::ErrorKind::InvalidData,
                false => io::ErrorKind::UnexpectedEof,
            };
            assert_eq!(ended.kind(), expected, "{ended}");
        }
    }

    #[tokio::test]
    async fn the_end_of_a_session_waits_for_room_in_a_full_queue() {
        let (output, mut written) = mpsc::channel(1);
        output.try_send(b"data".to_vec()).unwrap();
        let (_input, receiving) = mpsc::channel(1);
        drop(MuxPacket {
            id: 7,
            input: receiving,
            output,
            remote_closed: Arc::new(AtomicBool::new(false)),
        });
        assert_eq!(written.recv().await.unwrap(), b"data");
        assert_eq!(
            written.recv().await.unwrap(),
            frame(7, END, 0, None, None),
            "the END after the queued frame"
        );
    }
}
