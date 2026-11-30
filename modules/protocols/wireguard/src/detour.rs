//! `dial.detour`: the peers' datagrams go through another outbound.
//!
//! The device keeps sending from its own socket: each peer's endpoint is a loopback socket of
//! its own, which relays what the device sends there through a packet connection of the detour
//! to the peer's real endpoint, and what comes back to the device from the same loopback
//! address, which the device then takes as the peer's.

use ours_api::lock;
use std::io;
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::task::Poll;
use std::time::Duration;

use ours_api::{Destination, DialTable, Metadata, Network, Outbound, PacketConn};
use tokio::io::ReadBuf;
use tokio::net::UdpSocket;
use tracing::{debug, error};

/// What a detoured endpoint needs once it starts.
pub struct Detour {
    pub tag: String,
    table: Mutex<Option<Arc<DialTable>>>,
    bridges: Mutex<Vec<Bridge>>,
}

/// One peer's loopback socket, which the device takes as the peer's endpoint, and where the peer
/// really is.
struct Bridge {
    socket: std::net::UdpSocket,
    endpoint: SocketAddr,
}

/// The address the device's own socket takes when the peers are reached only through the detour.
pub const LOOPBACK: Ipv4Addr = Ipv4Addr::LOCALHOST;

impl Detour {
    pub fn new(tag: &str) -> Detour {
        Detour {
            tag: tag.to_string(),
            table: Mutex::default(),
            bridges: Mutex::default(),
        }
    }

    /// Takes the peer's endpoint over: returns the loopback address the device is to send to.
    pub fn bridge(&self, endpoint: SocketAddr) -> Result<SocketAddr, String> {
        let socket = std::net::UdpSocket::bind((LOOPBACK, 0))
            .map_err(|error| format!("dial.detour: bind a loopback socket: {error}"))?;
        let local = socket
            .local_addr()
            .map_err(|error| format!("dial.detour: {error}"))?;
        lock(&self.bridges).push(Bridge { socket, endpoint });
        Ok(local)
    }

    pub fn set_table(&self, table: &Arc<DialTable>) {
        *lock(&self.table) = Some(Arc::clone(table));
    }

    /// Starts relaying for every peer; once only, on the first shard.
    pub fn start(&self, tag: &Arc<str>) -> io::Result<Vec<tokio::task::JoinHandle<()>>> {
        let outbound = lock(&self.table)
            .as_ref()
            .and_then(|table| table.get(&self.tag))
            .ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::NotFound,
                    format!("dial.detour: outbound not found: {}", self.tag),
                )
            })?;
        let mut tasks = Vec::new();
        for bridge in lock(&self.bridges).drain(..) {
            bridge.socket.set_nonblocking(true)?;
            let socket = UdpSocket::from_std(bridge.socket)?;
            tasks.push(ours_api::task::spawn(relay(
                socket,
                bridge.endpoint,
                Arc::clone(&outbound),
                Arc::clone(tag),
            )));
        }
        Ok(tasks)
    }
}

/// How long a failed packet connection waits before the next datagram opens another.
const RETRY: Duration = Duration::from_secs(1);

enum Event {
    FromDevice(ours_bufpool::Buf, SocketAddr),
    FromPeer(ours_bufpool::Buf),
    Closed(io::Error),
}

/// Relays between the device, which sends to `socket`, and `endpoint` through `outbound`. The
/// packet connection opens with the first datagram and opens again after it fails.
pub async fn relay(
    socket: UdpSocket,
    endpoint: SocketAddr,
    outbound: Arc<dyn Outbound>,
    tag: Arc<str>,
) {
    let destination = Destination::Socket(endpoint);
    let source = socket
        .local_addr()
        .unwrap_or_else(|_| SocketAddr::from((LOOPBACK, 0)));
    let mut conn: Option<Box<dyn PacketConn>> = None;
    let mut device: Option<SocketAddr> = None;
    let mut buffer = vec![0u8; 65536];
    loop {
        let event = std::future::poll_fn(|cx| {
            let mut read = ReadBuf::new(&mut buffer);
            if let Poll::Ready(result) = socket.poll_recv_from(cx, &mut read) {
                return Poll::Ready(match result {
                    Ok(from) => {
                        let mut packet = ours_bufpool::packet_buf(read.filled().len());
                        let _ = packet.extend_from_slice(read.filled());
                        Event::FromDevice(packet, from)
                    }
                    Err(error) => Event::Closed(error),
                });
            }
            if let Some(open) = conn.as_mut()
                && let Poll::Ready(result) = open.poll_recv(cx)
            {
                return Poll::Ready(match result {
                    Ok((packet, _)) => Event::FromPeer(packet),
                    Err(error) => Event::Closed(error),
                });
            }
            Poll::Pending
        })
        .await;
        match event {
            Event::FromDevice(packet, from) => {
                device = Some(from);
                if conn.is_none() {
                    let metadata = Metadata::new(
                        Arc::clone(&tag),
                        "wireguard",
                        Network::Udp,
                        source,
                        destination.clone(),
                    );
                    match outbound.connect_packet(&metadata).await {
                        Ok(open) => conn = Some(open),
                        Err(error) => {
                            error!(
                                "endpoint/wireguard[{tag}]: dial.detour: connect to {endpoint}: {error}"
                            );
                            tokio::time::sleep(RETRY).await;
                            continue;
                        }
                    }
                }
                if let Some(open) = conn.as_mut()
                    && let Err(error) = send(open.as_mut(), packet, &destination).await
                {
                    debug!("endpoint/wireguard[{tag}]: dial.detour: send to {endpoint}: {error}");
                    conn = None;
                }
            }
            Event::FromPeer(packet) => {
                if let Some(device) = device {
                    let _ = socket.send_to(&packet, device).await;
                }
            }
            Event::Closed(error) => {
                debug!("endpoint/wireguard[{tag}]: dial.detour: {endpoint}: {error}");
                conn = None;
            }
        }
    }
}

async fn send(
    conn: &mut dyn PacketConn,
    packet: ours_bufpool::Buf,
    destination: &Destination,
) -> io::Result<()> {
    std::future::poll_fn(|cx| conn.poll_send_ready(cx)).await?;
    conn.send(packet, destination)?;
    std::future::poll_fn(|cx| conn.poll_flush(cx)).await
}

#[cfg(test)]
mod tests {
    use super::*;
    use ours_api::{BoxFuture, Stream};

    /// An outbound whose packet connection is a plain socket, recording where it was asked to go.
    struct Plain(Mutex<Vec<Destination>>);

    /// Receives through tokio, sends through a blocking duplicate: tokio's `try_send_to` waits
    /// for readiness the reactor has not reported yet on a fresh socket.
    struct Socket(UdpSocket, std::net::UdpSocket);

    impl PacketConn for Socket {
        fn poll_recv(
            &mut self,
            cx: &mut std::task::Context<'_>,
        ) -> Poll<io::Result<(ours_bufpool::Buf, Destination)>> {
            let mut buffer = [0u8; 2048];
            let mut read = ReadBuf::new(&mut buffer);
            let from = std::task::ready!(self.0.poll_recv_from(cx, &mut read))?;
            let mut packet = ours_bufpool::packet_buf(read.filled().len());
            let _ = packet.extend_from_slice(read.filled());
            Poll::Ready(Ok((packet, Destination::Socket(from))))
        }
        fn poll_send_ready(&mut self, _cx: &mut std::task::Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
        fn send(&mut self, packet: ours_bufpool::Buf, destination: &Destination) -> io::Result<()> {
            let Destination::Socket(to) = destination else {
                return Err(io::ErrorKind::Unsupported.into());
            };
            self.1.send_to(&packet, *to).map(drop)
        }
    }

    impl Outbound for Plain {
        fn kind(&self) -> &'static str {
            "test"
        }
        fn tag(&self) -> &str {
            "via"
        }
        fn connect_stream<'a>(
            &'a self,
            _metadata: &'a Metadata,
        ) -> BoxFuture<'a, io::Result<Stream>> {
            Box::pin(async { Err(io::ErrorKind::Unsupported.into()) })
        }
        fn connect_packet<'a>(
            &'a self,
            metadata: &'a Metadata,
        ) -> BoxFuture<'a, io::Result<Box<dyn PacketConn>>> {
            lock(&self.0).push(metadata.destination.clone());
            Box::pin(async {
                let socket = std::net::UdpSocket::bind("127.0.0.1:0")?;
                let sender = socket.try_clone()?;
                socket.set_nonblocking(true)?;
                Ok(Box::new(Socket(UdpSocket::from_std(socket)?, sender)) as Box<dyn PacketConn>)
            })
        }
    }

    #[tokio::test]
    async fn the_device_reaches_the_peer_through_the_detour_and_hears_back_from_its_bridge() {
        let peer = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let endpoint = peer.local_addr().unwrap();
        let outbound = Arc::new(Plain(Mutex::default()));
        let detour = Detour::new("via");
        let bridge = detour.bridge(endpoint).unwrap();
        let table = DialTable::new();
        table.set(
            [(
                "via".to_string(),
                Arc::clone(&outbound) as Arc<dyn Outbound>,
            )]
            .into(),
        );
        detour.set_table(&table);
        let tasks = detour.start(&Arc::from("wg")).unwrap();

        let device = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        device.send_to(b"initiation", bridge).await.unwrap();
        let mut buffer = [0u8; 64];
        let (read, via) = tokio::time::timeout(Duration::from_secs(5), peer.recv_from(&mut buffer))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&buffer[..read], b"initiation");
        assert_ne!(
            via,
            device.local_addr().unwrap(),
            "the datagram skipped the detour"
        );
        peer.send_to(b"response", via).await.unwrap();
        let (read, from) =
            tokio::time::timeout(Duration::from_secs(5), device.recv_from(&mut buffer))
                .await
                .unwrap()
                .unwrap();
        assert_eq!((&buffer[..read], from), (&b"response"[..], bridge));
        assert_eq!(*lock(&outbound.0), [Destination::Socket(endpoint)]);
        tasks.iter().for_each(tokio::task::JoinHandle::abort);
    }

    #[test]
    fn a_detour_that_names_no_outbound_fails_to_start() {
        let detour = Detour::new("missing");
        detour.set_table(&DialTable::new());
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let error = runtime.block_on(async { detour.start(&Arc::from("wg")).unwrap_err() });
        assert_eq!(
            error.to_string(),
            "dial.detour: outbound not found: missing"
        );
    }
}
