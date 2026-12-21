//! The `tuic` inbound (`protocol/tuic/inbound.go` in sing-box 1.14.4 over
//! `sing-quic/tuic/service.go`): a QUIC server that holds a connection's streams and packets
//! until its client authenticated, and closes a connection that does not in time.

use std::collections::HashMap;
use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;
use subtle::ConstantTimeEq;

use crate::options::TUICInboundOptions;
use ours_api::component::{ComponentId, ComponentKind};
use ours_api::shard::Handover;
use ours_api::{
    BoxFuture, Destination, Dispatch, Inbound, Metadata, Network, ShardInfo, SocketIdentity,
};
use ours_quic::server::{Listen, Running};
use ours_quic::{Connection, Endpoint, RecvStream};
use ours_quinn_ext::BiStream;
use ours_uot as uot;
use ours_wire::addr::Variant;
use tokio::io::AsyncReadExt;
use tokio::sync::watch;
use tracing::{debug, error, info};

use crate::protocol::{self, Message};
use crate::udp::{Flow, Sessions};
use crate::{HANDSHAKE_TIMEOUT, HEARTBEAT};

const TYPE: &str = "tuic";
/// `auth_timeout`'s default.
const AUTH_TIMEOUT: Duration = Duration::from_secs(3);

/// Name and password by UUID; a user without a name is not shown.
type Table = HashMap<[u8; 16], (Arc<str>, String)>;
type Users = ours_proto::users::Users<[u8; 16], (Arc<str>, String)>;

fn users_of(options: &TUICInboundOptions) -> Result<Table, String> {
    let mut users = HashMap::new();
    for (index, user) in options.users.iter().enumerate() {
        if user.uuid.is_empty() {
            return Err(format!("missing uuid for user {index}"));
        }
        let uuid = protocol::parse_uuid(&user.uuid)
            .map_err(|error| format!("{error} for user {index}"))?;
        users.insert(uuid, (Arc::from(user.name.as_str()), user.password.clone()));
    }
    Ok(users)
}

struct Settings {
    tag: Arc<str>,
    users: Users,
    auth_timeout: Duration,
    heartbeat: Duration,
    udp_timeout: Duration,
}

pub struct TUICInbound {
    id: ComponentId,
    listen: Listen,
    config: ours_quic::ServerConfig,
    settings: Arc<Settings>,
    running: Running,
}

pub fn build(
    tag: &str,
    options: &TUICInboundOptions,
    blocks: &ours_api::config::Blocks,
    services: &ours_api::Services,
) -> Result<Arc<dyn Inbound>, String> {
    let listen = Listen::new(&options.listen, services)?;
    let tls_block = ours_tls_options::block::inbound(blocks, &options.tls)?;
    let tls_options = tls_block
        .filter(|tls| tls.enabled)
        .ok_or("a `tls` block is required")?;
    let mut tls = ours_quic::tls::Factory::of(services)?.server(tls_options, &[])?;
    if !options.zero_rtt_handshake {
        tls = tls.without_early_data();
    }
    Ok(Arc::new(TUICInbound {
        id: ComponentId::new(ComponentKind::Inbound, tag),
        config: tls.config(crate::transport(
            &options.congestion_control,
            &options.quic,
            true,
            &ours_quic::window_budget(services),
        )?)?,
        settings: Arc::new(Settings {
            tag: tag.into(),
            users: Users::new(users_of(options)?),
            auth_timeout: crate::duration(options.auth_timeout).unwrap_or(AUTH_TIMEOUT),
            heartbeat: crate::duration(options.heartbeat).unwrap_or(HEARTBEAT),
            udp_timeout: listen.udp_timeout,
        }),
        listen,
        running: Running::default(),
    }))
}

impl Inbound for TUICInbound {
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
        let endpoint = ours_quic::listen(udp, self.config.clone(), None)?;
        let task = ours_api::task::spawn(accept(
            endpoint.clone(),
            self.listen.socket.max_handshakes,
            Arc::clone(&self.settings),
            ours_api::detour::detour(dispatcher, &self.listen.detour),
        ));
        self.running.push(endpoint, task);
        Ok(())
    }

    /// Users change without touching the socket: connections that authenticate after the reload
    /// are checked against the new list.
    fn validate_hot(&self, blocks: &ours_api::config::Blocks) -> Result<(), String> {
        users_of(blocks.protocol::<TUICInboundOptions>()?).map(drop)
    }

    fn hot_changed(&self, blocks: &ours_api::config::Blocks) {
        if let Ok(options) = blocks.protocol::<TUICInboundOptions>()
            && let Ok(users) = users_of(options)
        {
            self.settings.users.replace(users);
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
                let (auth, _) = watch::channel(None);
                let session = Arc::new(Session {
                    connection,
                    source,
                    settings,
                    dispatcher,
                    flows: Sessions::default(),
                    auth,
                });
                session.serve().await;
            }
        },
    )
    .await;
}

/// A client's connection.
struct Session {
    connection: Connection,
    source: SocketAddr,
    settings: Arc<Settings>,
    dispatcher: Arc<dyn Dispatch>,
    flows: Sessions,
    /// The user, once the client authenticated.
    auth: watch::Sender<Option<Arc<str>>>,
}

impl Session {
    async fn serve(self: Arc<Self>) {
        let tag = &self.settings.tag;
        ours_api::task::spawn_isolated(crate::outbound::heartbeat(
            self.connection.clone(),
            self.settings.heartbeat,
        ));
        ours_api::task::spawn_isolated(Arc::clone(&self).datagrams());
        ours_api::task::spawn_isolated(Arc::clone(&self).uni_streams());
        let deadline = Arc::clone(&self);
        ours_api::task::spawn_isolated(async move {
            if tokio::time::timeout(deadline.settings.auth_timeout, deadline.user())
                .await
                .is_err()
            {
                deadline.fail(&io::Error::other("authentication timeout"));
            }
        });
        loop {
            let (send, receive) = match self.connection.accept_bi().await {
                Ok(stream) => stream,
                Err(error) => {
                    break debug!(
                        "inbound/{TYPE}[{tag}]: connection from {} closed: {error}",
                        self.source
                    );
                }
            };
            let session = Arc::clone(&self);
            ours_api::task::spawn_isolated(async move {
                if let Err(error) = session.stream(send, receive).await {
                    error!(
                        "inbound/{TYPE}[{}]: handle stream request: {error}",
                        session.settings.tag
                    );
                }
            });
        }
        self.flows.clear();
    }

    fn fail(&self, error: &io::Error) {
        debug!(
            "inbound/{TYPE}[{}]: connection from {} failed: {error}",
            self.settings.tag, self.source
        );
        self.connection.close(0u32.into(), b"");
    }

    /// Waits for the client to authenticate; fails once the connection is gone.
    async fn user(&self) -> io::Result<Arc<str>> {
        let mut auth = self.auth.subscribe();
        tokio::select! {
            user = auth.wait_for(Option::is_some) => user.map(|user| user.clone().unwrap_or_default()).map_err(io::Error::other),
            error = self.connection.closed() => Err(io::Error::other(error)),
        }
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

    async fn stream(&self, send: ours_quic::SendStream, mut receive: RecvStream) -> io::Result<()> {
        let (destination, user) = tokio::time::timeout(HANDSHAKE_TIMEOUT, async {
            let mut head = [0; 2];
            AsyncReadExt::read_exact(&mut receive, &mut head).await?;
            if head[0] != protocol::VERSION {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("unknown version {}", head[0]),
                ));
            }
            if head[1] != protocol::CONNECT {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("unsupported stream command {}", head[1]),
                ));
            }
            let destination = Destination::read_optional_from(
                Variant::TUIC,
                &mut receive,
                protocol::address_error,
            )
            .await?
            .ok_or_else(|| {
                io::Error::new(io::ErrorKind::InvalidData, "read request destination")
            })?;
            Ok((destination, self.user().await?))
        })
        .await
        .map_err(|_| io::Error::other("read request: timed out"))??;
        let tag = &self.settings.tag;
        match user.is_empty() {
            true => info!("inbound/{TYPE}[{tag}]: inbound connection to {destination}"),
            false => info!("inbound/{TYPE}[{tag}]: [{user}] inbound connection to {destination}"),
        }
        let mut metadata = self.metadata(&user, Network::Tcp, destination);
        let stream = ours_quic::stream(BiStream::new(send, receive, Vec::new()));
        let Some(version) = uot::version_of(&metadata.destination) else {
            self.dispatcher.route_stream(stream, metadata);
            return Ok(());
        };
        let udp_timeout = self.settings.udp_timeout;
        let mut conn =
            tokio::time::timeout(udp_timeout, uot::PacketStream::server(stream, version)).await??;
        metadata.network = Network::Udp;
        metadata.destination =
            tokio::time::timeout(udp_timeout, conn.first_destination()).await??;
        self.dispatcher
            .route_packet(Box::new(conn), metadata, udp_timeout);
        Ok(())
    }

    async fn uni_streams(self: Arc<Self>) {
        while let Ok(stream) = self.connection.accept_uni().await {
            let session = Arc::clone(&self);
            ours_api::task::spawn_isolated(async move {
                if let Err(error) = session.uni_stream(stream).await {
                    session.fail(&error);
                }
            });
        }
    }

    async fn uni_stream(&self, mut stream: RecvStream) -> io::Result<()> {
        let mut head = [0; 2];
        AsyncReadExt::read_exact(&mut stream, &mut head).await?;
        if head[0] != protocol::VERSION {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("unknown version {}", head[0]),
            ));
        }
        match head[1] {
            protocol::AUTHENTICATE => {
                let mut request = [0; protocol::AUTHENTICATE_LEN - 2];
                AsyncReadExt::read_exact(&mut stream, &mut request).await?;
                let uuid: [u8; 16] = request[..16].try_into().expect("sixteen bytes");
                let users = self.settings.users.load();
                let (name, password) = users.get(&uuid).ok_or_else(|| {
                    io::Error::new(
                        io::ErrorKind::PermissionDenied,
                        "authentication: unknown user",
                    )
                })?;
                let expected = protocol::token(&self.connection, &uuid, password)?;
                if !bool::from(expected.ct_eq(&request[16..])) {
                    return Err(io::Error::new(
                        io::ErrorKind::PermissionDenied,
                        "authentication: token mismatch",
                    ));
                }
                if !self.auth.send_if_modified(|user| {
                    user.is_none() && user.replace(Arc::clone(name)).is_none()
                }) {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "authentication: multiple authentication requests",
                    ));
                }
                if !name.is_empty() {
                    debug!(
                        "inbound/{TYPE}[{}]: [{name}] authenticated connection from {}",
                        self.settings.tag, self.source
                    );
                }
                Ok(())
            }
            protocol::PACKET => {
                let user = self.user().await?;
                let message = Message::read(&mut stream).await?;
                self.packet(message, true, &user);
                Ok(())
            }
            protocol::DISSOCIATE => {
                self.user().await?;
                let session = AsyncReadExt::read_u16(&mut stream).await?;
                self.flows.remove(session);
                Ok(())
            }
            command => Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("unknown command {command}"),
            )),
        }
    }

    async fn datagrams(self: Arc<Self>) {
        let Ok(user) = self.user().await else { return };
        while let Ok(datagram) = self.connection.read_datagram().await {
            match datagram.get(..2) {
                Some([protocol::VERSION, protocol::PACKET]) => {
                    match Message::decode(&datagram[2..]) {
                        Ok(message) => self.packet(message, false, &user),
                        Err(error) => {
                            self.fail(&error);
                            break;
                        }
                    }
                }
                Some([protocol::VERSION, protocol::HEARTBEAT]) => {}
                _ => {
                    self.fail(&io::Error::new(
                        io::ErrorKind::InvalidData,
                        "unknown message",
                    ));
                    break;
                }
            }
        }
        self.flows.clear();
    }

    /// Gives a packet to its flow, opening one for a session not seen before. The flow answers
    /// the way the packet came.
    fn packet(&self, message: Message, over_stream: bool, user: &Arc<str>) {
        let Some(message) = self.flows.deliver(message) else {
            return;
        };
        let Some(destination) = message.destination.clone() else {
            return;
        };
        let mut flow = Flow::new(
            self.connection.clone(),
            self.flows.clone(),
            message.session,
            over_stream,
            false,
        );
        flow.first(message);
        let tag = &self.settings.tag;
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
    }
}
