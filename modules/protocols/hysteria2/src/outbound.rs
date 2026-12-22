//! The `hysteria2` outbound (`protocol/hysteria2/outbound.go` in sing-box 1.14.4 over
//! `sing-quic/hysteria2/client.go`): authenticated QUIC connections per runtime thread
//! ([`ours_quic::CONNECTIONS_PER_THREAD`]), a stream taking the one with the fewest streams,
//! each dialed again once it is gone.

use ours_config::dial::DialerContext;
use std::io;
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::Duration;

use crate::options::Hysteria2OutboundOptions;
use ours_api::{BoxFuture, Context, Destination, Metadata, Network, Outbound, PacketConn, Stream};
use ours_quic::pool::{Pool, Pooled};
use ours_quic::udp::{self, Flow, Sessions};
use ours_quic::{Connection, Endpoint, SendStream};
use ours_quinn_ext::{BiStream, Obfs, h3};
use tracing::debug;

use crate::HANDSHAKE_TIMEOUT;
use crate::protocol::{self, Codec};

/// An authenticated connection.
struct Session {
    _endpoint: Endpoint,
    connection: Connection,
    /// HTTP/3's control stream, which the connection needs open.
    _control: SendStream,
    udp_enabled: bool,
    flows: Sessions,
    next_flow: AtomicU32,
    load: ours_quic::Load,
}

impl Drop for Session {
    fn drop(&mut self) {
        self.connection.close(0u32.into(), b"");
    }
}

impl Pooled for Session {
    fn connection(&self) -> &Connection {
        &self.connection
    }

    fn load(&self) -> &ours_quic::Load {
        &self.load
    }
}

pub struct Hysteria2Outbound {
    tag: String,
    dialer: Arc<dyn ours_api::dial::Dialer>,
    server: Destination,
    tls: Tls,
    server_name: String,
    obfs: Option<Arc<dyn Obfs>>,
    ports: Vec<u16>,
    hop_interval: Duration,
    hop_interval_max: Duration,
    password: String,
    send_bps: u64,
    receive_bps: u64,
    tcp: bool,
    udp: bool,
    sessions: Pool<Session>,
}

enum Tls {
    Rustls(ours_quic::ClientConfig),
    /// sing-box's ChromeParrot: for a server over IPv4 and one over IPv6, whose datagrams Chrome
    /// sizes apart.
    Chrome {
        ipv4: ours_quic::ClientConfig,
        ipv6: ours_quic::ClientConfig,
    },
}

pub fn build(
    tag: &str,
    options: &Hysteria2OutboundOptions,
    blocks: &ours_api::config::Blocks,
    cx: &Context<'_>,
) -> Result<Arc<dyn Outbound>, String> {
    let tls_block = blocks.get::<ours_tls_options::OutboundTLSOptions>("tls");
    let tls_options = tls_block.ok_or("a `tls` block is required")?;
    if options
        .realm
        .0
        .as_ref()
        .is_some_and(|realm| realm.value != ours_json::Value::Null)
    {
        return Err("realm: not implemented".to_string());
    }
    let server = &options.server;
    if server.server.is_empty() {
        return Err("server is required".to_string());
    }
    let ports = ours_quic::parse_ports(&options.hop.ports.0)?;
    let port = match (server.server_port, ports.first()) {
        (0, None) => return Err("server_port is required".to_string()),
        (0, Some(&port)) => port,
        (port, _) => port,
    };
    let destination = server.destination_at(port);
    let quic = ours_quic::tls::Factory::of(cx.services)?;
    let brutal_debug = options
        .brutal_debug
        .then(|| format!("outbound/hysteria2[{tag}]"));
    let budget = ours_quic::window_budget(cx.services);
    let transport = || {
        crate::transport_config(
            &options.quic,
            false,
            &options.bbr_profile,
            brutal_debug.as_deref(),
            &budget,
        )
    };
    let (tls, server_name) = match options.disable_chrome_parrot {
        true => {
            let tls = quic.client(tls_options, &server.server, &["h3"])?;
            (
                Tls::Rustls(tls.config(Arc::new(transport()?))?),
                tls.server_name().to_string(),
            )
        }
        false => {
            let tls = quic.client_chrome(tls_options, &server.server, &["h3"])?;
            let config = |remote: std::net::SocketAddr| -> Result<ours_quic::ClientConfig, String> {
                let mut transport = transport()?;
                ours_quic::chrome::transport(&mut transport, remote);
                tls.config(Arc::new(transport))
            };
            let ipv4 = config((std::net::Ipv4Addr::UNSPECIFIED, 0).into())?;
            let ipv6 = config((std::net::Ipv6Addr::UNSPECIFIED, 0).into())?;
            (Tls::Chrome { ipv4, ipv6 }, tls.server_name().to_string())
        }
    };
    let duration = |value: &ours_codec::types::Duration| {
        u64::try_from(value.as_nanos())
            .map(Duration::from_nanos)
            .unwrap_or_default()
    };
    Ok(Arc::new(Hysteria2Outbound {
        tag: tag.to_string(),
        dialer: cx.dialer(tag, blocks)?,
        server: destination,
        tls,
        server_name,
        obfs: crate::obfs(&options.obfs)?,
        ports,
        hop_interval: duration(&options.hop.interval),
        hop_interval_max: duration(&options.hop.interval_max),
        password: options.password.clone(),
        send_bps: crate::bps("up_mbps", options.up_mbps)?,
        receive_bps: crate::bps("down_mbps", options.down_mbps)?,
        tcp: options.network.supports("tcp"),
        udp: options.network.supports("udp"),
        sessions: Pool::per_thread(HANDSHAKE_TIMEOUT),
    }))
}

impl Hysteria2Outbound {
    async fn connect(&self, metadata: &Metadata) -> io::Result<Session> {
        let to_server = metadata.to_server(Network::Udp, &self.server);
        let dialed = ours_quic::dial(&*self.dialer, &to_server, self.obfs.clone()).await?;
        let socket = match self.ports.is_empty() {
            true => dialed.socket,
            false => ours_quic::hopping(
                dialed.socket,
                dialed.remote,
                self.ports.clone(),
                self.hop_interval,
                self.hop_interval_max,
            )
            .map_err(io::Error::other)?,
        };
        let (endpoint, config) = match &self.tls {
            Tls::Rustls(config) => (ours_quic::go::endpoint_config(false), config.clone()),
            Tls::Chrome { ipv4, ipv6 } => {
                let config = if dialed.remote.ip().to_canonical().is_ipv6() {
                    ipv6
                } else {
                    ipv4
                };
                (ours_quic::chrome::endpoint_config(), config.clone())
            }
        };
        let (endpoint, connection, _) = ours_quic::connect_on(
            endpoint,
            socket,
            dialed.remote,
            config,
            &self.server_name,
            false,
        )
        .await?;

        // Until the server let this client in, any way out closes the connection: `drain_uni`
        // holds a copy of it that would keep it open on the server's keep-alive.
        let mut unfinished = Unfinished(Some(connection.clone()));
        let control = h3::open_control(&connection).await?;
        ours_api::task::spawn(h3::drain_uni(connection.clone()));
        let (receive, padding) = (self.receive_bps.to_string(), protocol::auth_padding());
        let response = h3::request(
            &connection,
            &[
                (":method", "POST"),
                (":scheme", "https"),
                (":authority", protocol::AUTHORITY),
                (":path", protocol::PATH),
                (protocol::HEADER_AUTH, &self.password),
                (protocol::HEADER_CC_RX, &receive),
                (protocol::HEADER_PADDING, &padding),
            ],
        )
        .await?;
        let status = h3::field(&response, ":status").unwrap_or_default();
        if status != protocol::STATUS_OK {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!("authentication failed, status code: {status}"),
            ));
        }
        // What the server can receive bounds what is sent to it; `auto` leaves it to BBR.
        let server_rx = h3::field(&response, protocol::HEADER_CC_RX).unwrap_or_default();
        let rate = match server_rx.parse::<u64>() {
            Ok(rx) if rx > 0 && rx <= self.send_bps => rx,
            _ => self.send_bps,
        };
        if server_rx != "auto" && rate > 0 {
            ours_quinn_ext::congestion::set_rate(&connection, rate);
        }
        let udp_enabled = matches!(
            h3::field(&response, protocol::HEADER_UDP),
            Some("1" | "t" | "T" | "true" | "TRUE" | "True")
        );

        unfinished.0 = None;
        let flows = Sessions::new(false);
        if self.udp {
            let (connection, flows) = (connection.clone(), flows.clone());
            ours_api::task::spawn(async move {
                let delivered = |message| drop(flows.deliver(message));
                if let Err(error) = udp::receive::<Codec>(&connection, &flows, delivered).await {
                    debug!("hysteria2: decode UDP message: {error}");
                }
            });
        }
        Ok(Session {
            _endpoint: endpoint,
            connection,
            _control: control,
            udp_enabled,
            flows,
            next_flow: AtomicU32::new(0),
            load: ours_quic::Load::default(),
        })
    }
}

/// A connection whose session setup has not finished; closed if it never does.
struct Unfinished(Option<Connection>);

impl Drop for Unfinished {
    fn drop(&mut self) {
        if let Some(connection) = self.0.take() {
            connection.close(0u32.into(), b"");
        }
    }
}

impl Outbound for Hysteria2Outbound {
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
        "hysteria2"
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
            let (session, held) = self.sessions.get(self.connect(metadata)).await?;
            let (mut send, mut receive) = session
                .connection
                .open_bi()
                .await
                .map_err(io::Error::other)?;
            // The reference sends the request with the first payload and reads the answer with
            // the first read; a server that speaks first needs the request to be there already.
            send.write_all(&protocol::tcp_request(&metadata.destination))
                .await?;
            protocol::read_tcp_response(&mut receive).await?;
            Ok(ours_quic::counted(
                BiStream::new(send, receive, Vec::new()),
                held,
            ))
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
            let (session, _) = self.sessions.get(self.connect(metadata)).await?;
            if !session.udp_enabled {
                return Err(io::Error::other("UDP disabled by server"));
            }
            let flow = session.next_flow.fetch_add(1, Ordering::Relaxed);
            Ok(Box::new(Flow::<Codec>::new(
                session.connection.clone(),
                session.flows.clone(),
                flow,
                false,
            )) as Box<dyn PacketConn>)
        })
    }

    fn host_cell(&self) -> Option<&ours_api::host::HostCell> {
        Some(self.dialer.host_cell())
    }
}
