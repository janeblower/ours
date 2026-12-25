//! The `hysteria2` inbound (`protocol/hysteria2/inbound.go` in sing-box 1.14.4 over
//! `sing-quic/hysteria2/service.go`): an HTTP/3 server to anyone who has not authenticated,
//! and a proxy to a client that has.

use std::collections::HashMap;
use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use crate::options::Hysteria2InboundOptions;
use ours_api::access::InboundAccess;
use ours_api::component::{ComponentId, ComponentKind};
use ours_api::shard::Handover;
use ours_api::{
    Access, BoxFuture, Dispatch, Inbound, Metadata, Network, ShardInfo, SocketIdentity,
};
use ours_quic::server::{Listen, Server, hold};
use ours_quic::udp::{self, Flow, Sessions};
use ours_quic::{Connection, RecvStream, SendStream};
use ours_quinn_ext::{BiStream, h3, varint};
use tracing::{debug, error, info};

use crate::HANDSHAKE_TIMEOUT;
use crate::masquerade::Masquerade;
use crate::protocol::{self, Codec};

const TYPE: &str = "hysteria2";
/// How many requests of one connection the masquerade answers at a time; the others wait. A
/// connection may open far more streams, and each answer holds a body, a file or a connection
/// to the site.
const MASQUERADES: usize = 16;

/// A user without a name is not shown.
#[derive(Clone)]
struct User {
    name: Arc<str>,
    access: Access,
}

/// Users by password.
type Users = ours_proto::users::Users<String, User>;

fn users_of(options: &Hysteria2InboundOptions, access: &InboundAccess) -> HashMap<String, User> {
    options
        .users
        .iter()
        .filter(|user| user.enabled != Some(false))
        .map(|user| {
            let known = User {
                name: Arc::from(user.name.as_str()),
                access: access.of(user),
            };
            (user.password.clone(), known)
        })
        .collect()
}

struct Settings {
    tag: Arc<str>,
    users: Users,
    access: InboundAccess,
    send_bps: u64,
    receive_bps: u64,
    ignore_client_bandwidth: bool,
    masquerade: Masquerade,
    clock: ours_clock::Clock,
    udp_timeout: Duration,
}

pub struct Hysteria2Inbound {
    server: Server,
    settings: Arc<Settings>,
}

pub fn build(
    tag: &str,
    options: &Hysteria2InboundOptions,
    blocks: &ours_api::config::Blocks,
    services: &ours_api::Services,
) -> Result<Arc<dyn Inbound>, String> {
    let listen = Listen::new(&options.listen, services)?;
    if options
        .realm
        .0
        .as_ref()
        .is_some_and(|realm| realm.value != ours_json::Value::Null)
    {
        return Err("realm: not implemented".to_string());
    }
    let tls_block = blocks.get::<ours_tls_options::InboundTLSOptions>("tls");
    let tls_options = tls_block.ok_or("a `tls` block is required")?;
    let tls = ours_quic::tls::Factory::of(services)?.server(tls_options, &["h3"])?;
    let config = tls.config(Arc::new(crate::transport_config(
        &options.quic,
        true,
        &options.bbr_profile,
        options
            .brutal_debug
            .then(|| format!("inbound/{TYPE}[{tag}]"))
            .as_deref(),
        &ours_quic::window_budget(services),
    )?))?;
    let udp_timeout = listen.udp_timeout;
    let access = InboundAccess::new(tag, services);
    Ok(Arc::new(Hysteria2Inbound {
        server: Server::new(
            ComponentId::new(ComponentKind::Inbound, tag),
            format!("inbound/{TYPE}[{tag}]"),
            listen,
            config,
            crate::obfs(&options.obfs)?,
        ),
        settings: Arc::new(Settings {
            tag: tag.into(),
            users: Users::new(users_of(options, &access)),
            access,
            send_bps: crate::bps("up_mbps", options.up_mbps)?,
            receive_bps: crate::bps("down_mbps", options.down_mbps)?,
            ignore_client_bandwidth: options.ignore_client_bandwidth,
            masquerade: Masquerade::new(options, services)?,
            clock: ours_config::options::clock(services),
            udp_timeout,
        }),
    }))
}

impl Inbound for Hysteria2Inbound {
    fn socket_identity(&self) -> Option<SocketIdentity> {
        self.server.socket_identity()
    }

    fn networks(&self) -> ours_api::Networks {
        ours_api::Networks::UDP
    }

    fn udp_listener_fragmentation(&self) -> Option<bool> {
        self.server.udp_listener_fragmentation()
    }

    fn start(
        &self,
        dispatcher: Arc<dyn Dispatch>,
        shard: &ShardInfo,
        sockets: &Handover,
    ) -> io::Result<()> {
        let settings = Arc::clone(&self.settings);
        self.server.start(
            dispatcher,
            shard,
            sockets,
            HANDSHAKE_TIMEOUT,
            move |connection, source, dispatcher| {
                let settings = Arc::clone(&settings);
                async move {
                    if let Err(error) = serve(&connection, source, &settings, &dispatcher).await {
                        debug!(
                            "inbound/{TYPE}[{}]: connection from {source} closed: {error}",
                            settings.tag
                        );
                    }
                    connection.close(0u32.into(), b"");
                }
            },
        )
    }

    /// Users change without touching the socket: connections that authenticate after the reload
    /// are checked against the new list, and those of a user no longer on it are closed.
    fn hot_changed(&self, blocks: &ours_api::config::Blocks) {
        if let Ok(options) = blocks.protocol::<Hysteria2InboundOptions>() {
            self.settings
                .users
                .replace(users_of(options, &self.settings.access));
        }
    }

    fn carries_connections(&self) -> bool {
        true
    }

    fn close(&self) -> BoxFuture<'static, ()> {
        self.server.close()
    }
}

async fn serve(
    connection: &Connection,
    source: SocketAddr,
    settings: &Arc<Settings>,
    dispatcher: &Arc<dyn Dispatch>,
) -> io::Result<()> {
    let _control = h3::open_server_control(connection).await?;
    ours_api::task::spawn_isolated(h3::drain_uni(connection.clone()));
    // Set by the request that authenticated the connection, for the tasks of its streams.
    let user = Arc::new(std::sync::OnceLock::<User>::new());
    let masquerades = Arc::new(tokio::sync::Semaphore::new(MASQUERADES));
    loop {
        let (send, mut receive) = connection.accept_bi().await.map_err(io::Error::other)?;
        let (connection, settings, dispatcher, user, masquerades) = (
            connection.clone(),
            Arc::clone(settings),
            Arc::clone(dispatcher),
            Arc::clone(&user),
            Arc::clone(&masquerades),
        );
        // A stream whose first bytes are late or never come holds only itself: quinn hands the
        // streams over in order, so reading here would hold the ones after it.
        ours_api::task::spawn_isolated(async move {
            let Ok(Ok(kind)) =
                tokio::time::timeout(HANDSHAKE_TIMEOUT, varint::read(&mut receive)).await
            else {
                return;
            };
            if let (protocol::FRAME_TCP_REQUEST, Some(user)) = (kind, user.get()) {
                if let Err(error) =
                    stream(send, receive, user, source, &settings, &dispatcher).await
                {
                    error!(
                        "inbound/{TYPE}[{}]: handle stream request: {error}",
                        settings.tag
                    );
                }
                return;
            }
            let Ok(Ok(fields)) = tokio::time::timeout(
                HANDSHAKE_TIMEOUT,
                h3::read_headers(&mut receive, Some(kind)),
            )
            .await
            else {
                return;
            };
            match request(
                fields,
                send,
                receive,
                user.get().is_some(),
                &connection,
                source,
                &settings,
                &masquerades,
            )
            .await
            {
                Ok(Some(authenticated)) => {
                    if user.set(authenticated.clone()).is_ok() {
                        hold(&connection, &authenticated.access);
                        ours_api::task::spawn_isolated(datagrams(
                            connection,
                            authenticated,
                            source,
                            settings,
                            dispatcher,
                        ));
                    }
                }
                Ok(None) => {}
                Err(error) => {
                    debug!(
                        "inbound/{TYPE}[{}]: connection from {source} closed: {error}",
                        settings.tag
                    );
                    connection.close(0u32.into(), b"");
                }
            }
        });
    }
}

/// Answers an HTTP/3 request: the authentication with what the two sides agreed on, anything
/// else with the masquerade. The user when the request authenticated the connection.
#[allow(
    clippy::too_many_arguments,
    reason = "the request and the state of its connection; a bundling struct would only restate them"
)]
async fn request(
    fields: h3::Fields,
    mut send: SendStream,
    mut receive: RecvStream,
    authenticated: bool,
    connection: &Connection,
    source: SocketAddr,
    settings: &Arc<Settings>,
    masquerades: &Arc<tokio::sync::Semaphore>,
) -> io::Result<Option<User>> {
    let field = |name: &str| h3::field(&fields, name).unwrap_or_default();
    let is_auth = field(":method") == "POST"
        && field(":authority") == protocol::AUTHORITY
        && field(":path") == protocol::PATH;
    let user = match is_auth && !authenticated {
        true => settings
            .users
            .load()
            .get(field(protocol::HEADER_AUTH))
            .cloned(),
        false => None,
    };
    let client_rx = field(protocol::HEADER_CC_RX).parse::<u64>().unwrap_or(0);
    let auto_only = settings.receive_bps == 0 && settings.ignore_client_bandwidth;
    let masquerade = !is_auth
        || (!authenticated && user.is_none())
        // A server with a rate that ignores the client's cannot serve a client that names none.
        || (!authenticated && settings.receive_bps > 0 && settings.ignore_client_bandwidth && client_rx == 0);
    if masquerade {
        let (settings, masquerades) = (Arc::clone(settings), Arc::clone(masquerades));
        ours_api::task::spawn_isolated(async move {
            let Ok(_turn) = masquerades.acquire_owned().await else {
                return;
            };
            if let Err(error) = settings
                .masquerade
                .serve(&fields, &mut send, &mut receive, settings.clock.now())
                .await
            {
                // H3_REQUEST_CANCELLED: what the answer still had queued is let go of.
                let _ = send.reset(0x10c_u32.into());
                let _ = receive.stop(0x10c_u32.into());
                debug!(
                    "inbound/{TYPE}[{}]: masquerade for {source}: {error}",
                    settings.tag
                );
            }
        });
        return Ok(None);
    }
    let rx_auto = match authenticated {
        true => auto_only,
        false if !auto_only && client_rx > 0 => {
            let rate = if settings.send_bps > 0 {
                client_rx.min(settings.send_bps)
            } else {
                client_rx
            };
            ours_quinn_ext::congestion::set_rate(connection, rate);
            false
        }
        false => true,
    };
    let (receive, padding) = (settings.receive_bps.to_string(), protocol::auth_padding());
    h3::respond(
        &mut send,
        &[
            (":status", protocol::STATUS_OK),
            (protocol::HEADER_UDP, "true"),
            (
                protocol::HEADER_CC_RX,
                if rx_auto { "auto" } else { &receive },
            ),
            (protocol::HEADER_PADDING, &padding),
        ],
        &[],
    )
    .await?;
    if let Some(user) = &user {
        debug!(
            "inbound/{TYPE}[{}]: [{}] authenticated connection from {source}",
            settings.tag, user.name
        );
    }
    Ok(user)
}

async fn stream(
    mut send: SendStream,
    mut receive: RecvStream,
    user: &User,
    source: SocketAddr,
    settings: &Settings,
    dispatcher: &Arc<dyn Dispatch>,
) -> io::Result<()> {
    let destination =
        tokio::time::timeout(HANDSHAKE_TIMEOUT, protocol::read_tcp_request(&mut receive))
            .await
            .map_err(|_| io::Error::other("read TCP request: timed out"))??;
    // The reference answers once the outbound connected, with its error if it did not.
    // Routing owns the stream by then, so the answer is given now; a failure ends the stream.
    send.write_all(&protocol::tcp_response(true, "")).await?;
    info!(
        "inbound/{TYPE}[{}]: {}inbound connection to {destination}",
        settings.tag,
        ours_quic::user_label(&user.name)
    );
    dispatcher.route_stream(
        ours_quic::stream(BiStream::new(send, receive, Vec::new())),
        metadata(settings, user, Network::Tcp, source, destination),
    );
    Ok(())
}

fn metadata(
    settings: &Settings,
    user: &User,
    network: Network,
    source: SocketAddr,
    destination: ours_api::Destination,
) -> Metadata {
    let mut metadata = Metadata::new(
        Arc::clone(&settings.tag),
        TYPE,
        network,
        source,
        destination,
    );
    let name = (!user.name.is_empty()).then(|| Arc::clone(&user.name));
    metadata.set_user(name, user.access.clone());
    metadata
}

/// Gives each datagram to its flow, opening one for a session not seen before.
async fn datagrams(
    connection: Connection,
    user: User,
    source: SocketAddr,
    settings: Arc<Settings>,
    dispatcher: Arc<dyn Dispatch>,
) {
    let flows = Sessions::new(true);
    let opened = |message| {
        let Some(message) = flows.deliver(message) else {
            return;
        };
        let Some(destination) = message.destination.clone() else {
            return;
        };
        let flow = Flow::<Codec>::new(connection.clone(), flows.clone(), message.session, false);
        let _ = flows.deliver(message);
        info!(
            "inbound/{TYPE}[{}]: {}inbound packet connection to {destination}",
            settings.tag,
            ours_quic::user_label(&user.name)
        );
        dispatcher.route_packet(
            Box::new(flow),
            metadata(&settings, &user, Network::Udp, source, destination),
            settings.udp_timeout,
        );
    };
    if let Err(error) = udp::receive::<Codec>(&connection, &flows, opened).await {
        debug!(
            "inbound/{TYPE}[{}]: decode UDP message: {error}",
            settings.tag
        );
    }
}
