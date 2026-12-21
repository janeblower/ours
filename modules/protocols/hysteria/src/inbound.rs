//! The `hysteria` inbound (`protocol/hysteria/inbound.go` in sing-box 1.14.4 over
//! `sing-quic/hysteria/service.go`): a QUIC server that reads a client's hello on its first
//! stream and serves the rest of its streams once the hello named a user.

use std::collections::HashMap;
use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::Duration;

use crate::options::HysteriaInboundOptions;
use ours_api::component::{ComponentId, ComponentKind};
use ours_api::shard::Handover;
use ours_api::{
    BoxFuture, Destination, Dispatch, Inbound, Metadata, Network, ShardInfo, SocketIdentity,
};
use ours_quic::server::{Listen, Running};
use ours_quic::{Connection, Endpoint, RecvStream, SendStream};
use ours_quinn_ext::{BiStream, Obfs};
use tracing::{debug, error, info};

use crate::protocol::{self, ClientHello, Message, ServerHello};
use crate::udp::{Flow, Sessions};
use crate::{HANDSHAKE_TIMEOUT, PROTOCOL_TIMEOUT};

const TYPE: &str = "hysteria";

/// Names by password; a user without a name is not shown.
type Users = ours_proto::users::Users<Vec<u8>, Arc<str>>;

fn users_of(options: &HysteriaInboundOptions) -> HashMap<Vec<u8>, Arc<str>> {
    let password = |user: &crate::options::HysteriaUser| {
        if user.auth_string.is_empty() {
            user.auth.0.clone().unwrap_or_default()
        } else {
            user.auth_string.clone().into_bytes()
        }
    };
    options
        .users
        .iter()
        .map(|user| (password(user), Arc::from(user.name.as_str())))
        .collect()
}

struct Settings {
    tag: Arc<str>,
    users: Users,
    send_bps: u64,
    receive_bps: u64,
    udp_timeout: Duration,
}

pub struct HysteriaInbound {
    id: ComponentId,
    listen: Listen,
    config: ours_quic::ServerConfig,
    obfs: Option<Arc<dyn Obfs>>,
    settings: Arc<Settings>,
    running: Running,
}

pub fn build(
    tag: &str,
    options: &HysteriaInboundOptions,
    blocks: &ours_api::config::Blocks,
    services: &ours_api::Services,
) -> Result<Arc<dyn Inbound>, String> {
    let listen = Listen::new(&options.listen, services)?;
    let tls_block = ours_tls_options::block::inbound(blocks, &options.tls)?;
    let tls_options = tls_block
        .filter(|tls| tls.enabled)
        .ok_or("a `tls` block is required")?;
    let tls = ours_quic::tls::Factory::of(services)?.server(tls_options, &[crate::ALPN])?;
    let send_bps = crate::rate(options.up.as_ref(), options.up_mbps);
    let receive_bps = crate::rate(options.down.as_ref(), options.down_mbps);
    if send_bps == 0 {
        return Err("missing upload speed configuration".to_string());
    }
    if receive_bps == 0 {
        return Err("missing download speed configuration".to_string());
    }
    let legacy = crate::Legacy {
        connection_window: options.receive_window_conn,
        stream_window: options.receive_window_client,
        max_streams: options.max_conn_client,
        disable_mtu_discovery: options.disable_mtu_discovery,
    };
    Ok(Arc::new(HysteriaInbound {
        id: ComponentId::new(ComponentKind::Inbound, tag),
        config: tls.config(crate::transport(
            &options.quic,
            legacy,
            true,
            &ours_quic::window_budget(services),
        )?)?,
        obfs: crate::obfs(&options.obfs),
        settings: Arc::new(Settings {
            tag: tag.into(),
            users: Users::new(users_of(options)),
            send_bps,
            receive_bps,
            udp_timeout: listen.udp_timeout,
        }),
        listen,
        running: Running::default(),
    }))
}

impl Inbound for HysteriaInbound {
    fn socket_identity(&self) -> Option<SocketIdentity> {
        self.listen.identity.clone()
    }

    fn networks(&self) -> ours_api::Networks {
        ours_api::Networks::UDP
    }

    fn udp_listener_fragmentation(&self) -> Option<bool> {
        Some(self.listen.socket.udp_fragment)
    }

    fn start(
        &self,
        dispatcher: Arc<dyn Dispatch>,
        shard: &ShardInfo,
        sockets: &Handover,
    ) -> io::Result<()> {
        let udp = self.listen.bind(&self.id, shard, sockets)?;
        if shard.index == 0 {
            info!(
                "inbound/{TYPE}[{}]: udp server started at {}",
                self.settings.tag,
                udp.local_addr()?
            );
        }
        let endpoint = ours_quic::listen(udp, self.config.clone(), self.obfs.clone())?;
        let task = ours_api::task::spawn(accept(
            endpoint.clone(),
            self.listen.socket.max_handshakes,
            Arc::clone(&self.settings),
            ours_api::detour::detour(dispatcher, &self.listen.detour),
        ));
        self.running.push(endpoint, task);
        Ok(())
    }

    /// Users change without touching the socket: connections greeted after the reload are
    /// checked against the new list.
    fn hot_changed(&self, blocks: &ours_api::config::Blocks) {
        if let Ok(options) = blocks.protocol::<HysteriaInboundOptions>() {
            self.settings.users.replace(users_of(options));
        }
    }

    fn close(&self) -> BoxFuture<'static, ()> {
        self.running.close()
    }
}

async fn accept(
    endpoint: Endpoint,
    max_handshakes: Option<usize>,
    settings: Arc<Settings>,
    dispatcher: Arc<dyn Dispatch>,
) {
    let name = format!("inbound/{TYPE}[{}]", settings.tag);
    ours_quic::accept(
        endpoint,
        name,
        HANDSHAKE_TIMEOUT,
        max_handshakes,
        move |connection, source| {
            let (settings, dispatcher) = (Arc::clone(&settings), Arc::clone(&dispatcher));
            async move {
                let (tag, flows) = (Arc::clone(&settings.tag), Sessions::default());
                let session = Session {
                    connection,
                    source,
                    settings,
                    dispatcher,
                    flows: flows.clone(),
                    next_flow: AtomicU32::new(0),
                };
                if let Err(error) = session.serve().await {
                    debug!("inbound/{TYPE}[{tag}]: connection from {source} failed: {error}");
                }
                flows.clear();
            }
        },
    )
    .await;
}

struct Session {
    connection: Connection,
    source: SocketAddr,
    settings: Arc<Settings>,
    dispatcher: Arc<dyn Dispatch>,
    flows: Sessions,
    next_flow: AtomicU32,
}

impl Session {
    async fn serve(self) -> io::Result<()> {
        let (user, _control) = match tokio::time::timeout(PROTOCOL_TIMEOUT, self.greet()).await {
            Ok(Ok(Some(greeted))) => greeted,
            Ok(Ok(None)) => {
                self.connection
                    .close(protocol::ERROR_AUTH.into(), b"auth error");
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "authentication failed",
                ));
            }
            Ok(Err(error)) => {
                self.connection
                    .close(protocol::ERROR_PROTOCOL.into(), b"protocol error");
                return Err(error);
            }
            Err(_) => {
                self.connection
                    .close(protocol::ERROR_PROTOCOL.into(), b"protocol error");
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "read client hello: timed out",
                ));
            }
        };
        if !user.is_empty() {
            debug!(
                "inbound/{TYPE}[{}]: [{user}] authenticated connection from {}",
                self.settings.tag, self.source
            );
        }
        let session = Arc::new(self);
        ours_api::task::spawn_isolated(Arc::clone(&session).datagrams());
        loop {
            let (send, receive) = session
                .connection
                .accept_bi()
                .await
                .map_err(io::Error::other)?;
            let (session, user) = (Arc::clone(&session), Arc::clone(&user));
            ours_api::task::spawn_isolated(async move {
                if let Err(error) = session.stream(send, receive, &user).await {
                    error!(
                        "inbound/{TYPE}[{}]: handle stream request: {error}",
                        session.settings.tag
                    );
                }
            });
        }
    }

    /// Reads the client's hello and answers it: the user and the stream the hellos went on, or
    /// none for a password nobody has.
    async fn greet(&self) -> io::Result<Option<(Arc<str>, SendStream)>> {
        let (mut send, mut receive) = self
            .connection
            .accept_bi()
            .await
            .map_err(io::Error::other)?;
        let hello = ClientHello::read(&mut receive).await?;
        let Some(user) = self.settings.users.get(&hello.auth) else {
            let _ = send
                .write_all(
                    &ServerHello {
                        ok: false,
                        send_bps: 0,
                        receive_bps: 0,
                        message: "Wrong password".to_string(),
                    }
                    .encode(),
                )
                .await;
            return Ok(None);
        };
        send.write_all(
            &ServerHello {
                ok: true,
                send_bps: self.settings.send_bps,
                receive_bps: self.settings.receive_bps,
                message: String::new(),
            }
            .encode(),
        )
        .await?;
        ours_quinn_ext::congestion::set_rate(
            &self.connection,
            self.settings.send_bps.min(hello.receive_bps),
        );
        Ok(Some((user, send)))
    }

    fn metadata(&self, user: &Arc<str>, network: Network, destination: Destination) -> Metadata {
        let mut metadata = Metadata::new(
            Arc::clone(&self.settings.tag),
            TYPE,
            network,
            self.source,
            destination,
        );
        if !user.is_empty() {
            metadata.learn().user = Some(Arc::clone(user));
        }
        metadata
    }

    async fn stream(
        &self,
        mut send: SendStream,
        mut receive: RecvStream,
        user: &Arc<str>,
    ) -> io::Result<()> {
        let (udp, destination) =
            tokio::time::timeout(PROTOCOL_TIMEOUT, protocol::read_request(&mut receive))
                .await
                .map_err(|_| io::Error::other("read request: timed out"))??;
        let tag = &self.settings.tag;
        if !udp {
            // The reference answers once the outbound connected, with its error if it did not.
            // Routing owns the stream by then, so the answer is given now; a failure ends it.
            send.write_all(&protocol::response(true, 0, "")).await?;
            match user.is_empty() {
                true => info!("inbound/{TYPE}[{tag}]: inbound connection to {destination}"),
                false => {
                    info!("inbound/{TYPE}[{tag}]: [{user}] inbound connection to {destination}")
                }
            }
            self.dispatcher.route_stream(
                ours_quic::stream(BiStream::new(send, receive, Vec::new())),
                self.metadata(user, Network::Tcp, destination),
            );
            return Ok(());
        }
        let id = self
            .next_flow
            .fetch_add(1, Ordering::Relaxed)
            .wrapping_add(1);
        send.write_all(&protocol::response(true, id, "")).await?;
        let flow = Flow::new(
            self.connection.clone(),
            self.flows.clone(),
            id,
            send,
            receive,
        );
        match user.is_empty() {
            true => info!("inbound/{TYPE}[{tag}]: inbound packet connection to {destination}"),
            false => {
                info!("inbound/{TYPE}[{tag}]: [{user}] inbound packet connection to {destination}")
            }
        }
        self.dispatcher.route_packet(
            Box::new(flow),
            self.metadata(user, Network::Udp, destination),
            self.settings.udp_timeout,
        );
        Ok(())
    }

    async fn datagrams(self: Arc<Self>) {
        while let Ok(datagram) = self.connection.read_datagram().await {
            match Message::decode(&datagram) {
                Ok(message) => self.flows.deliver(message),
                Err(error) => {
                    debug!(
                        "inbound/{TYPE}[{}]: decode UDP message: {error}",
                        self.settings.tag
                    );
                    self.connection.close(0u32.into(), b"");
                    break;
                }
            }
        }
        self.flows.clear();
    }
}
