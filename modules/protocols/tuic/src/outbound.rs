//! The `tuic` outbound (`protocol/tuic/outbound.go` in sing-box 1.14.4 over
//! `sing-quic/tuic/client.go`): QUIC connections per runtime thread
//! ([`ours_quic::CONNECTIONS_PER_THREAD`]), a stream taking the one with the fewest streams,
//! each dialed again once it is gone.

use ours_config::dial::DialerContext;
use std::collections::HashMap;
use std::io;
use std::sync::Arc;
use std::sync::atomic::{AtomicU16, Ordering};
use std::thread::ThreadId;
use std::time::Duration;

use crate::options::TUICOutboundOptions;
use ours_api::{BoxFuture, Context, Destination, Metadata, Network, Outbound, PacketConn, Stream};
use ours_quic::{Connection, Endpoint, TransportConfig};
use ours_quinn_ext::BiStream;
use ours_uot as uot;
use tracing::debug;

use crate::protocol::{self, Message};
use crate::udp::{self, Flow, Sessions};
use crate::{HANDSHAKE_TIMEOUT, HEARTBEAT};

struct Session {
    _endpoint: Endpoint,
    connection: Connection,
    flows: Sessions,
    next_flow: AtomicU16,
    load: ours_quic::Load,
}

impl Drop for Session {
    fn drop(&mut self) {
        self.connection.close(0u32.into(), b"");
    }
}

#[derive(Clone, Copy, PartialEq)]
enum Relay {
    /// QUIC datagrams.
    Native,
    /// A unidirectional stream a packet.
    Quic,
    /// UDP-over-TCP in a stream of its own.
    Stream,
}

pub struct TUICOutbound {
    tag: String,
    dialer: Arc<dyn ours_api::dial::Dialer>,
    server: Destination,
    tls: ours_quic::tls::ClientTls,
    transport: Arc<TransportConfig>,
    uuid: [u8; 16],
    password: String,
    relay: Relay,
    zero_rtt: bool,
    heartbeat: Duration,
    tcp: bool,
    udp: bool,
    /// One connection per runtime thread: quinn drives a connection on the thread that opened it,
    /// so a single shared one caps every stream at one core.
    sessions: tokio::sync::Mutex<HashMap<(ThreadId, usize), Arc<Session>>>,
}

pub fn build(
    tag: &str,
    options: &TUICOutboundOptions,
    blocks: &ours_api::config::Blocks,
    cx: &Context<'_>,
) -> Result<Arc<dyn Outbound>, String> {
    let tls_block = ours_tls_options::block::outbound(blocks, &options.tls)?;
    let tls_options = tls_block
        .filter(|tls| tls.enabled)
        .ok_or("a `tls` block is required")?;
    let server = &options.server;
    if server.server.is_empty() {
        return Err("server is required".to_string());
    }
    if server.server_port == 0 {
        return Err("server_port is required".to_string());
    }
    let uuid = protocol::parse_uuid(&options.uuid)?;
    if options.udp_over_stream && !options.udp_relay_mode.is_empty() {
        return Err("udp_over_stream is conflict with udp_relay_mode".to_string());
    }
    let relay = match (options.udp_over_stream, options.udp_relay_mode.as_str()) {
        (true, _) => Relay::Stream,
        (false, "" | "native") => Relay::Native,
        (false, "quic") => Relay::Quic,
        (false, other) => return Err(format!("unknown udp relay mode: {other}")),
    };
    let destination = server.destination();
    let tls = ours_quic::tls::Factory::of(cx.services)?.client(tls_options, &server.server, &[])?;
    let networks = options.network.build();
    Ok(Arc::new(TUICOutbound {
        tag: tag.to_string(),
        dialer: cx.dialer(tag, blocks)?,
        server: destination,
        tls,
        transport: crate::transport(
            &options.congestion_control,
            &options.quic,
            false,
            &ours_quic::window_budget(cx.services),
        )?,
        uuid,
        password: options.password.clone(),
        relay,
        zero_rtt: options.zero_rtt_handshake,
        heartbeat: crate::duration(&options.heartbeat).unwrap_or(HEARTBEAT),
        tcp: networks.contains(&"tcp"),
        udp: networks.contains(&"udp"),
        sessions: tokio::sync::Mutex::new(HashMap::new()),
    }))
}

impl TUICOutbound {
    /// The one of this thread's connections with the fewest streams, dialed and authenticated if
    /// it is not alive, with a stream counted on it.
    async fn session(&self, metadata: &Metadata) -> io::Result<(Arc<Session>, ours_quic::Held)> {
        let thread = std::thread::current().id();
        let mut sessions = self.sessions.lock().await;
        let alive = |slot: usize| {
            sessions
                .get(&(thread, slot))
                .filter(|session| session.connection.close_reason().is_none())
        };
        // A connection to dial costs a handshake, so an idle one that is alive comes first.
        let slot = (0..ours_quic::CONNECTIONS_PER_THREAD)
            .min_by_key(|&slot| {
                alive(slot).map_or((0, true), |session| (session.load.streams(), false))
            })
            .unwrap_or(0);
        if let Some(session) = alive(slot) {
            return Ok((Arc::clone(session), session.load.hold()));
        }
        sessions.remove(&(thread, slot));
        let session = Arc::new(
            tokio::time::timeout(HANDSHAKE_TIMEOUT, self.connect(metadata))
                .await
                .map_err(|_| {
                    io::Error::new(io::ErrorKind::TimedOut, "QUIC handshake: timed out")
                })??,
        );
        sessions.insert((thread, slot), Arc::clone(&session));
        let held = session.load.hold();
        Ok((session, held))
    }

    async fn connect(&self, metadata: &Metadata) -> io::Result<Session> {
        let to_server = metadata.to_server(Network::Udp, &self.server);
        let dialed = ours_quic::dial(&*self.dialer, &to_server, None).await?;
        let config = self
            .tls
            .config(Arc::clone(&self.transport))
            .map_err(io::Error::other)?;
        let (endpoint, connection, handshake) = ours_quic::connect_early(
            dialed.socket,
            dialed.remote,
            config,
            self.tls.server_name(),
            self.zero_rtt,
        )
        .await?;

        // Streams may go out in 0-RTT before the authentication: the server holds them until
        // it is done.
        let (uuid, password, authenticating) =
            (self.uuid, self.password.clone(), connection.clone());
        ours_api::task::spawn(async move {
            if let Err(error) = authenticate(&authenticating, handshake, &uuid, &password).await {
                debug!("tuic: authenticate: {error}");
                authenticating.close(0u32.into(), b"");
            }
        });
        ours_api::task::spawn(heartbeat(connection.clone(), self.heartbeat));
        let flows = Sessions::default();
        if self.udp && self.relay != Relay::Stream {
            ours_api::task::spawn(receive_datagrams(connection.clone(), flows.clone()));
            ours_api::task::spawn(receive_streams(connection.clone(), flows.clone()));
        }
        Ok(Session {
            _endpoint: endpoint,
            connection,
            flows,
            next_flow: AtomicU16::new(0),
            load: ours_quic::Load::default(),
        })
    }

    async fn open(
        &self,
        metadata: &Metadata,
        destination: &Destination,
    ) -> io::Result<(BiStream, ours_quic::Held)> {
        let (session, held) = self.session(metadata).await?;
        let (mut send, receive) = session
            .connection
            .open_bi()
            .await
            .map_err(io::Error::other)?;
        send.write_all(&protocol::connect(destination)?).await?;
        Ok((BiStream::new(send, receive, Vec::new()), held))
    }
}

async fn authenticate(
    connection: &Connection,
    handshake: Option<ours_quic::ZeroRttAccepted>,
    uuid: &[u8; 16],
    password: &str,
) -> io::Result<()> {
    if let Some(handshake) = handshake {
        handshake.await;
    }
    let token = protocol::token(connection, uuid, password)?;
    let mut stream = connection.open_uni().await.map_err(io::Error::other)?;
    stream
        .write_all(&protocol::authenticate(uuid, &token))
        .await?;
    stream.finish().map_err(io::Error::other)
}

/// Keeps the connection alive with a datagram every `interval`, until it is gone.
pub(crate) async fn heartbeat(connection: Connection, interval: Duration) {
    let mut ticker = tokio::time::interval_at(tokio::time::Instant::now() + interval, interval);
    loop {
        ticker.tick().await;
        if connection
            .send_datagram(bytes::Bytes::from_static(&[
                protocol::VERSION,
                protocol::HEARTBEAT,
            ]))
            .is_err()
        {
            return;
        }
    }
}

/// Gives each datagram's packet to its flow until the connection ends, then ends the flows.
async fn receive_datagrams(connection: Connection, flows: Sessions) {
    while let Ok(datagram) = connection.read_datagram().await {
        let message = match datagram.get(..2) {
            Some([protocol::VERSION, protocol::PACKET]) => Message::decode(&datagram[2..]),
            Some([protocol::VERSION, protocol::HEARTBEAT]) => continue,
            _ => Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "unknown message",
            )),
        };
        match message {
            Ok(message) => drop(flows.deliver(message)),
            Err(error) => {
                debug!("tuic: handle message: {error}");
                connection.close(0u32.into(), b"");
                break;
            }
        }
    }
    flows.clear();
}

/// Gives the packet of each unidirectional stream to its flow.
async fn receive_streams(connection: Connection, flows: Sessions) {
    while let Ok(mut stream) = connection.accept_uni().await {
        let (connection, flows) = (connection.clone(), flows.clone());
        ours_api::task::spawn(async move {
            match udp::read_packet(&mut stream).await {
                Ok(message) => drop(flows.deliver(message)),
                Err(error) => {
                    debug!("tuic: handle uni stream: {error}");
                    connection.close(0u32.into(), b"");
                }
            }
        });
    }
}

impl Outbound for TUICOutbound {
    fn server(&self) -> Option<&Destination> {
        Some(&self.server)
    }

    fn supports(&self, network: Network) -> bool {
        match network {
            Network::Tcp => self.tcp,
            Network::Udp => self.udp,
        }
    }

    fn kind(&self) -> &'static str {
        "tuic"
    }

    fn tag(&self) -> &str {
        &self.tag
    }

    /// Streams share the connection, so a probe warms it rather than paying for a handshake.
    fn multiplex(&self) -> bool {
        true
    }

    fn connect_stream<'a>(&'a self, metadata: &'a Metadata) -> BoxFuture<'a, io::Result<Stream>> {
        Box::pin(async move {
            if !self.tcp {
                return Err(ours_api::Network::Tcp.unsupported());
            }
            let (stream, held) = self.open(metadata, &metadata.destination).await?;
            Ok(ours_quic::counted(stream, held))
        })
    }

    fn connect_packet<'a>(
        &'a self,
        metadata: &'a Metadata,
    ) -> BoxFuture<'a, io::Result<Box<dyn PacketConn>>> {
        Box::pin(async move {
            if !self.udp {
                return Err(ours_api::Network::Udp.unsupported());
            }
            if self.relay == Relay::Stream {
                let magic = Destination::Domain(Arc::from(uot::MAGIC_V2), 0);
                let (stream, held) = self.open(metadata, &magic).await?;
                let mut stream = ours_quic::counted(stream, held);
                tokio::io::AsyncWriteExt::write_all(
                    &mut stream,
                    &uot::request(&metadata.destination)?,
                )
                .await?;
                return Ok(Box::new(uot::PacketStream::new(stream)) as Box<dyn PacketConn>);
            }
            let (session, _) = self.session(metadata).await?;
            let flow = session.next_flow.fetch_add(1, Ordering::Relaxed);
            Ok(Box::new(Flow::new(
                session.connection.clone(),
                session.flows.clone(),
                flow,
                self.relay == Relay::Quic,
                true,
            )) as Box<dyn PacketConn>)
        })
    }

    fn host_cell(&self) -> Option<&ours_api::host::HostCell> {
        Some(self.dialer.host_cell())
    }
}
