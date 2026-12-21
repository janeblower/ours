//! The `hysteria2` inbound (`protocol/hysteria2/inbound.go` in sing-box 1.14.4 over
//! `sing-quic/hysteria2/service.go`): an HTTP/3 server to anyone who has not authenticated,
//! and a proxy to a client that has.

use std::collections::HashMap;
use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use crate::options::Hysteria2InboundOptions;
use ours_api::component::{ComponentId, ComponentKind};
use ours_api::shard::Handover;
use ours_api::{BoxFuture, Dispatch, Inbound, Metadata, Network, ShardInfo, SocketIdentity};
use ours_quic::server::{Listen, Running};
use ours_quic::{Connection, Endpoint, RecvStream, SendStream};
use ours_quinn_ext::{BiStream, Obfs, h3, varint};
use tracing::{debug, error, info};

use crate::masquerade::Masquerade;
use crate::protocol::{self, Message};
use crate::udp::{Flow, Sessions};
use crate::{HANDSHAKE_TIMEOUT, MBPS};

const TYPE: &str = "hysteria2";
/// How many requests of one connection the masquerade answers at a time; the others wait. A
/// connection may open far more streams, and each answer holds a body, a file or a connection
/// to the site.
const MASQUERADES: usize = 16;

/// Names by password; a user without a name is known by its index, which is not shown.
type Users = ours_proto::users::Users<String, Arc<str>>;

fn users_of(options: &Hysteria2InboundOptions) -> HashMap<String, Arc<str>> {
    options
        .users
        .iter()
        .map(|user| (user.password.clone(), Arc::from(user.name.as_str())))
        .collect()
}

struct Settings {
    tag: Arc<str>,
    users: Users,
    send_bps: u64,
    receive_bps: u64,
    ignore_client_bandwidth: bool,
    masquerade: Masquerade,
    clock: ours_clock::Clock,
    udp_timeout: Duration,
}

pub struct Hysteria2Inbound {
    id: ComponentId,
    listen: Listen,
    config: ours_quic::ServerConfig,
    obfs: Option<Arc<dyn Obfs>>,
    settings: Arc<Settings>,
    running: Running,
}

pub fn build(
    tag: &str,
    options: &Hysteria2InboundOptions,
    blocks: &ours_api::config::Blocks,
    services: &ours_api::Services,
) -> Result<Arc<dyn Inbound>, String> {
    let listen = ours_quic::server::Listen::new(&options.listen, services)?;
    if options.realm.is_some() {
        return Err("realm: not implemented".to_string());
    }
    let tls_block = ours_tls_options::block::inbound(blocks, &options.tls)?;
    let tls_options = tls_block
        .filter(|tls| tls.enabled)
        .ok_or("a `tls` block is required")?;
    let tls = ours_quic::tls::Factory::of(services)?.server(tls_options, &["h3"])?;
    Ok(Arc::new(Hysteria2Inbound {
        id: ComponentId::new(ComponentKind::Inbound, tag),
        config: tls.config(crate::transport(
            &options.quic,
            true,
            &options.bbr_profile,
            options
                .brutal_debug
                .then(|| format!("inbound/{TYPE}[{tag}]"))
                .as_deref(),
            &ours_quic::window_budget(services),
        )?)?,
        obfs: crate::obfs(options.obfs.as_ref())?,
        settings: Arc::new(Settings {
            tag: tag.into(),
            users: Users::new(users_of(options)),
            send_bps: u64::try_from(options.up_mbps).unwrap_or(0) * MBPS,
            receive_bps: u64::try_from(options.down_mbps).unwrap_or(0) * MBPS,
            ignore_client_bandwidth: options.ignore_client_bandwidth,
            masquerade: Masquerade::new(options, services)?,
            clock: ours_config::options::clock(services),
            udp_timeout: listen.udp_timeout,
        }),
        listen,
        running: Running::default(),
    }))
}

impl Inbound for Hysteria2Inbound {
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

    /// Users change without touching the socket: connections that authenticate after the reload
    /// are checked against the new list.
    fn hot_changed(&self, blocks: &ours_api::config::Blocks) {
        if let Ok(options) = blocks.protocol::<Hysteria2InboundOptions>() {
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
    .await;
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
    let user = Arc::new(std::sync::OnceLock::<Arc<str>>::new());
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
                if let Err(error) = stream(
                    send,
                    receive,
                    Arc::clone(user),
                    source,
                    &settings,
                    &dispatcher,
                )
                .await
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
                    if user.set(Arc::clone(&authenticated)).is_ok() {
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
) -> io::Result<Option<Arc<str>>> {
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
            "inbound/{TYPE}[{}]: [{user}] authenticated connection from {source}",
            settings.tag
        );
    }
    Ok(user)
}

async fn stream(
    mut send: SendStream,
    mut receive: RecvStream,
    user: Arc<str>,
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
    match user.is_empty() {
        true => info!(
            "inbound/{TYPE}[{}]: inbound connection to {destination}",
            settings.tag
        ),
        false => info!(
            "inbound/{TYPE}[{}]: [{user}] inbound connection to {destination}",
            settings.tag
        ),
    }
    dispatcher.route_stream(
        ours_quic::stream(BiStream::new(send, receive, Vec::new())),
        metadata(settings, &user, Network::Tcp, source, destination),
    );
    Ok(())
}

fn metadata(
    settings: &Settings,
    user: &Arc<str>,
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
    if !user.is_empty() {
        metadata.learn().user = Some(Arc::clone(user));
    }
    metadata
}

/// Gives each datagram to its flow, opening one for a session not seen before.
async fn datagrams(
    connection: Connection,
    user: Arc<str>,
    source: SocketAddr,
    settings: Arc<Settings>,
    dispatcher: Arc<dyn Dispatch>,
) {
    let flows = Sessions::default();
    while let Ok(datagram) = connection.read_datagram().await {
        let message = match Message::decode(&datagram) {
            Ok(message) => message,
            Err(error) => {
                debug!(
                    "inbound/{TYPE}[{}]: decode UDP message: {error}",
                    settings.tag
                );
                connection.close(0u32.into(), b"");
                break;
            }
        };
        let Err(message) = flows.deliver(message) else {
            continue;
        };
        let Ok(destination) = protocol::destination(&message.destination) else {
            continue;
        };
        let flow = Flow::new(connection.clone(), flows.clone(), message.session);
        let _ = flows.deliver(message);
        match user.is_empty() {
            true => info!(
                "inbound/{TYPE}[{}]: inbound packet connection to {destination}",
                settings.tag
            ),
            false => info!(
                "inbound/{TYPE}[{}]: [{user}] inbound packet connection to {destination}",
                settings.tag
            ),
        }
        dispatcher.route_packet(
            Box::new(flow),
            metadata(&settings, &user, Network::Udp, source, destination),
            settings.udp_timeout,
        );
    }
    flows.clear();
}
