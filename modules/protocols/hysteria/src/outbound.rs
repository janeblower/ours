//! The `hysteria` outbound (`protocol/hysteria/outbound.go` in sing-box 1.14.4 over
//! `sing-quic/hysteria/client.go`): one QUIC connection that every stream and flow shares,
//! dialed and greeted again once it is gone.

use ours_config::dial::DialerContext;
use std::io;
use std::sync::Arc;
use std::time::Duration;

use crate::options::HysteriaOutboundOptions;
use ours_api::{BoxFuture, Context, Destination, Metadata, Network, Outbound, PacketConn, Stream};
use ours_quic::pool::{Pool, Pooled};
use ours_quic::udp::{self, Sessions};
use ours_quic::{Connection, Endpoint, SendStream, TransportConfig};
use ours_quinn_ext::{BiStream, Obfs};
use tracing::debug;

use crate::protocol::{self, ClientHello, Codec, ServerHello};
use crate::{HANDSHAKE_TIMEOUT, PROTOCOL_TIMEOUT};

struct Session {
    _endpoint: Endpoint,
    connection: Connection,
    /// The stream the hellos went on, which the connection keeps open.
    _control: SendStream,
    flows: Sessions,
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

pub struct HysteriaOutbound {
    tag: String,
    dialer: Arc<dyn ours_api::dial::Dialer>,
    server: Destination,
    tls: ours_quic::tls::ClientTls,
    transport: Arc<TransportConfig>,
    obfs: Option<Arc<dyn Obfs>>,
    ports: Vec<u16>,
    hop_interval: Duration,
    auth: Vec<u8>,
    send_bps: u64,
    receive_bps: u64,
    tcp: bool,
    udp: bool,
    session: Pool<Session>,
}

pub fn build(
    tag: &str,
    options: &HysteriaOutboundOptions,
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
    let send_bps = crate::rate(options.up.as_ref(), options.up_mbps);
    let receive_bps = crate::rate(options.down.as_ref(), options.down_mbps);
    match send_bps {
        0 => return Err("missing upload speed".to_string()),
        bps if bps < protocol::MIN_SPEED => return Err("invalid upload speed".to_string()),
        _ => {}
    }
    match receive_bps {
        0 => return Err("missing download speed".to_string()),
        bps if bps < protocol::MIN_SPEED => return Err("invalid download speed".to_string()),
        _ => {}
    }
    let ports = protocol::parse_ports(&options.server_ports.0)?;
    let port = match (server.server_port, ports.first()) {
        (0, None) => return Err("server_port is required".to_string()),
        (0, Some(&port)) => port,
        (port, _) => port,
    };
    let destination = server.destination_at(port);
    let tls = ours_quic::tls::Factory::of(cx.services)?.client(
        tls_options,
        &server.server,
        &[crate::ALPN],
    )?;
    let legacy = crate::Legacy {
        connection_window: options.receive_window_conn,
        stream_window: options.receive_window,
        disable_mtu_discovery: options.disable_mtu_discovery,
        ..crate::Legacy::default()
    };
    let networks = options.network.build();
    Ok(Arc::new(HysteriaOutbound {
        tag: tag.to_string(),
        dialer: cx.dialer(tag, blocks)?,
        server: destination,
        tls,
        transport: crate::transport(
            &options.quic,
            legacy,
            false,
            &ours_quic::window_budget(cx.services),
        )?,
        obfs: crate::obfs(&options.obfs),
        ports,
        hop_interval: u64::try_from(options.hop_interval.as_nanos())
            .map(Duration::from_nanos)
            .unwrap_or_default(),
        auth: if options.auth_string.is_empty() {
            options.auth.0.clone().unwrap_or_default()
        } else {
            options.auth_string.clone().into_bytes()
        },
        send_bps,
        receive_bps,
        tcp: networks.contains(&"tcp"),
        udp: networks.contains(&"udp"),
        session: Pool::shared(HANDSHAKE_TIMEOUT),
    }))
}

impl HysteriaOutbound {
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
                Duration::ZERO,
            )
            .map_err(io::Error::other)?,
        };
        let config = self
            .tls
            .config(Arc::clone(&self.transport))
            .map_err(io::Error::other)?;
        let (endpoint, connection) =
            ours_quic::connect(socket, dialed.remote, config, self.tls.server_name(), false)
                .await?;

        let (mut control, mut answers) = connection.open_bi().await.map_err(io::Error::other)?;
        let hello = tokio::time::timeout(PROTOCOL_TIMEOUT, async {
            control
                .write_all(
                    &ClientHello {
                        send_bps: self.send_bps,
                        receive_bps: self.receive_bps,
                        auth: self.auth.clone(),
                    }
                    .encode(),
                )
                .await?;
            ServerHello::read(&mut answers).await
        })
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "server hello: timed out"))??;
        if !hello.ok {
            connection.close(0u32.into(), b"");
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!("remote error: {}", hello.message),
            ));
        }
        if hello.receive_bps == 0 {
            connection.close(0u32.into(), b"");
            return Err(io::Error::other("invalid receive bandwidth from server"));
        }
        ours_quinn_ext::congestion::set_rate(&connection, hello.receive_bps.min(self.send_bps));

        let flows = Sessions::new(false);
        if self.udp {
            let (connection, flows) = (connection.clone(), flows.clone());
            ours_api::task::spawn(async move {
                let delivered = |message| drop(flows.deliver(message));
                if let Err(error) = udp::receive::<Codec>(&connection, &flows, delivered).await {
                    debug!("hysteria: decode UDP message: {error}");
                }
            });
        }
        Ok(Session {
            _endpoint: endpoint,
            connection,
            _control: control,
            flows,
            load: ours_quic::Load::default(),
        })
    }
}

impl Outbound for HysteriaOutbound {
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
        "hysteria"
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
            let (session, _) = self.session.get(self.connect(metadata)).await?;
            let (mut send, mut receive) = session
                .connection
                .open_bi()
                .await
                .map_err(io::Error::other)?;
            send.write_all(&protocol::request(false, &metadata.destination))
                .await?;
            protocol::read_response(&mut receive).await?;
            Ok(ours_quic::stream(BiStream::new(send, receive, Vec::new())))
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
            let (session, _) = self.session.get(self.connect(metadata)).await?;
            if session.connection.max_datagram_size().is_none() {
                return Err(io::Error::other("UDP disabled by server"));
            }
            let (mut send, mut receive) = session
                .connection
                .open_bi()
                .await
                .map_err(io::Error::other)?;
            send.write_all(&protocol::request(true, &metadata.destination))
                .await?;
            let id = protocol::read_response(&mut receive).await?;
            Ok(Box::new(crate::udp::flow(
                session.connection.clone(),
                session.flows.clone(),
                id,
                send,
                receive,
            )) as Box<dyn PacketConn>)
        })
    }

    fn host_cell(&self) -> Option<&ours_api::host::HostCell> {
        Some(self.dialer.host_cell())
    }
}
