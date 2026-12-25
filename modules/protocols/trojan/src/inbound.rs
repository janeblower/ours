//! The `trojan` inbound (`protocol/trojan/inbound.go` and `transport/trojan/service.go` in
//! sing-box 1.14.4): TLS on every connection, then a request that names a user by its key and a
//! destination, then a stream or a flow of packets.

use std::collections::HashMap;
use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use crate::options::TrojanInboundOptions;
use ours_api::access::InboundAccess;
use ours_api::dispatch::UDP_TIMEOUT;
use ours_api::session::unmap;
use ours_api::shard::Handover;
use ours_api::tls::TlsServer;
use ours_api::{Access, BoxFuture, Dispatch, Inbound, Network, ShardInfo, SocketIdentity, Stream};
use ours_proto::carrier::{Front, Peer};
use ours_runtime::listen;
use tokio::io::AsyncReadExt;
use tokio::net::TcpStream;
use tracing::info;

use crate::conn::{Conn, into_stream, read_request_after};
use crate::protocol::{COMMAND_TCP, COMMAND_UDP, KEY_LENGTH, Key, Request};
use crate::replay::ReplayFilter;
use crate::udp;
use ours_proto::fallback::{FallbackOptions, Fallbacks};

const TYPE: &str = "trojan";
/// The most a request can take: the key, its CRLF, the command, the longest destination and a CRLF.
const MAX_REQUEST: usize = 56 + 2 + 1 + (1 + 1 + 255 + 2) + 2;

struct User {
    /// The name, or the index when it has none; only a name goes into the metadata.
    label: Arc<str>,
    named: bool,
    access: Access,
}

/// Users by key; a later user with the same key takes it over, as it does in sing-box's service.
type Table = HashMap<Key, Arc<User>>;
type Users = ours_proto::users::Users<Key, Arc<User>>;

pub struct TrojanInbound {
    front: Arc<Front>,
    identity: Option<SocketIdentity>,
    users: Users,
    access: InboundAccess,
    tls: Arc<dyn TlsServer>,
    replay: Arc<ReplayFilter>,
    anti_replay: bool,
    handshake_timeout: Duration,
    udp_timeout: Duration,
    detour: String,
    fallbacks: Option<Arc<Fallbacks>>,
    #[cfg(feature = "mux")]
    multiplex: Option<Arc<dyn ours_api::mux::MuxServer>>,
    /// trojan-go's multiplexing, if the build has it.
    #[cfg(feature = "mux-smux")]
    smux: Option<ours_api::mux::SessionServer>,
}

fn users_of(options: &TrojanInboundOptions, access: &InboundAccess) -> Result<Table, String> {
    let mut users = Table::new();
    for (index, user) in options.users.iter().enumerate() {
        if user.password.is_empty() {
            return Err(format!("users[{index}]: password is required"));
        }
        let named = !user.name.is_empty();
        let label = if named {
            Arc::from(user.name.as_str())
        } else {
            Arc::from(index.to_string())
        };
        // A second user with the same password would be unreachable behind the first, and
        // sing-box's service refuses the pair rather than dropping one.
        let key = crate::protocol::key(&user.password);
        let known = User {
            label,
            named,
            access: access.of(user),
        };
        if let Some(previous) = users.insert(key, Arc::new(known)) {
            return Err(format!(
                "users[{index}]: user already exists: password used by {}",
                previous.label
            ));
        }
    }
    Ok(users)
}

/// Builds the inbound as the reference does: no anti-replay filter.
pub fn build(
    tag: &str,
    options: &TrojanInboundOptions,
    blocks: &ours_api::config::Blocks,
    services: &ours_api::Services,
) -> Result<Arc<dyn Inbound>, String> {
    Ok(build_with(tag, options, blocks, services, false)?)
}

/// Builds an inbound with the reference's anti-replay decision spelled out: sing-box 1.14.4 has
/// none, so `anti_replay` is off unless a caller asks for it. It is not a configuration field —
/// the reference would reject the key — so a build that wants it calls this directly.
pub fn build_with(
    tag: &str,
    options: &TrojanInboundOptions,
    blocks: &ours_api::config::Blocks,
    services: &ours_api::Services,
    anti_replay: bool,
) -> Result<Arc<TrojanInbound>, String> {
    let listen = &options.listen;
    if options
        .multiplex
        .as_ref()
        .is_some_and(|multiplex| multiplex.enabled)
    {
        return Err("multiplex: set it in the native configuration's `mux` block".to_string());
    }
    let fallbacks = Fallbacks::new(&fallback_rules(options))?.map(Arc::new);
    #[cfg(feature = "mux")]
    let multiplex = blocks
        .get::<ours_api::mux::Server>("mux")
        .map(|server| server.0.clone())
        .transpose()?;
    if options.users.is_empty() {
        return Err("users is required".to_string());
    }
    let access = InboundAccess::new(tag, services);
    let users = users_of(options, &access)?;
    // Trojan is TLS by definition; a configuration without it is refused here rather than opened
    // as a plain TCP port that no client can speak to.
    let tls_block = blocks.get::<ours_tls_options::InboundTLSOptions>("tls");
    let tls_options = tls_block.ok_or("a `tls` block is required")?;
    let clock = ours_config::options::clock(services);
    let setup = ours_transport_api::Setup {
        tls: true,
        server_name: tls_options.server_name.clone(),
        clock: Some(clock.clone()),
        ..Default::default()
    };
    let transport = ours_transport_api::server(blocks, &setup, ours_transport_api::Caps::STREAM)?;
    if transport.as_ref().is_some_and(|transport| transport.quic()) {
        return Err("transport: over QUIC only with vless".to_string());
    }
    let mut tls_options = tls_options.clone();
    if tls_options.alpn.is_empty()
        && let Some(transport) = &transport
    {
        tls_options.alpn =
            ours_codec::types::Listable(transport.alpn().iter().map(|v| v.to_string()).collect());
    }
    ours_proto::decoy::offer_alpn(&mut tls_options, fallbacks.is_some());

    let tls = ours_tls_options::Tls::of(services)?.server(services, &tls_options)?;
    let address = listen.address()?;
    let udp_timeout = listen.udp_timeout();
    let listen_at = SocketAddr::new(address, listen.listen_port);
    let front = Front {
        exposed: ours_proto::decoy::exposed(listen_at, &tls_options, fallbacks.is_some()),
        enforce_alpn: ours_proto::decoy::enforces_alpn(
            transport.as_ref().map(|transport| transport.kind()),
            &tls_options,
        ),
        transport,
        ..Front::new(
            TYPE,
            tag,
            listen_at,
            listen.socket_options(services)?,
            clock,
        )
    };
    Ok(Arc::new(TrojanInbound {
        front: Arc::new(front),
        identity: listen.socket_identity(),
        users: Users::new(users),
        access,
        tls,
        handshake_timeout: crate::handshake_timeout(&tls_options),
        replay: Arc::new(ReplayFilter::new()),
        anti_replay,
        udp_timeout: udp_timeout.map_or(UDP_TIMEOUT, Duration::from_nanos),
        detour: listen.detour.clone(),
        fallbacks,
        #[cfg(feature = "mux")]
        multiplex,
        #[cfg(feature = "mux-smux")]
        smux: crate::mux::server(services),
    }))
}

/// `fallbacks`, then sing-box's `fallback_for_alpn` and `fallback` as rules of the same list.
fn fallback_rules(options: &TrojanInboundOptions) -> Vec<FallbackOptions> {
    let mut rules = options.fallbacks.clone();
    for (alpn, server) in &options.fallback_for_alpn {
        if let Some(server) = server {
            rules.push(FallbackOptions {
                server: server.clone(),
                alpn: alpn.clone(),
                ..FallbackOptions::default()
            });
        }
    }
    if let Some(server) = &options.fallback {
        rules.push(FallbackOptions {
            server: server.clone(),
            ..FallbackOptions::default()
        });
    }
    rules
}

impl Inbound for TrojanInbound {
    fn socket_identity(&self) -> Option<SocketIdentity> {
        self.identity.clone()
    }

    fn start(
        &self,
        dispatcher: Arc<dyn Dispatch>,
        shard: &ShardInfo,
        sockets: &Handover,
    ) -> io::Result<()> {
        let shared = Arc::new(self.shared(dispatcher));
        self.front
            .start(Some(&self.tls), shard, sockets, move |stream, source| {
                // As sing-box's listener logs it: every accepted connection, before Trojan knows
                // anything about it. What the request then says is logged separately, with the
                // user.
                info!("{}: inbound connection from {source}", shared.front.name);
                serve(stream, source, Arc::clone(&shared))
            })
    }

    fn inject(
        &self,
        dispatcher: &Arc<dyn Dispatch>,
        stream: Stream,
        source: SocketAddr,
    ) -> io::Result<()> {
        let shared = Arc::new(self.shared(Arc::clone(dispatcher)));
        self.front.inject(source, serve(stream, source, shared));
        Ok(())
    }

    /// Users change without touching the sockets or the TLS settings: connections opened after the
    /// reload check the new list, and those of a user no longer on it are closed.
    fn validate_hot(&self, blocks: &ours_api::config::Blocks) -> Result<(), String> {
        users_of(blocks.protocol::<TrojanInboundOptions>()?, &self.access).map(drop)
    }

    fn hot_changed(&self, blocks: &ours_api::config::Blocks) {
        if let Ok(options) = blocks.protocol::<TrojanInboundOptions>()
            && let Ok(users) = users_of(options, &self.access)
        {
            self.users.replace(users);
        }
    }

    fn close(&self) -> BoxFuture<'static, ()> {
        self.tls.stop();
        self.front.tasks.close()
    }
}

impl TrojanInbound {
    fn shared(&self, dispatcher: Arc<dyn Dispatch>) -> Shared {
        Shared {
            front: Arc::clone(&self.front),
            users: self.users.clone(),
            tls: Arc::clone(&self.tls),
            replay: Arc::clone(&self.replay),
            anti_replay: self.anti_replay,
            udp_timeout: self.udp_timeout,
            handshake_timeout: self.handshake_timeout,
            #[cfg(feature = "mux")]
            multiplex: self.multiplex.clone(),
            #[cfg(feature = "mux-smux")]
            smux: self.smux,
            dispatcher: ours_api::detour::detour(dispatcher, &self.detour),
            fallbacks: self.fallbacks.clone(),
        }
    }
}

/// What the connections of one shard share.
struct Shared {
    front: Arc<Front>,
    users: Users,
    tls: Arc<dyn TlsServer>,
    replay: Arc<ReplayFilter>,
    anti_replay: bool,
    udp_timeout: Duration,
    handshake_timeout: Duration,
    #[cfg(feature = "mux")]
    multiplex: Option<Arc<dyn ours_api::mux::MuxServer>>,
    #[cfg(feature = "mux-smux")]
    smux: Option<ours_api::mux::SessionServer>,
    dispatcher: Arc<dyn Dispatch>,
    fallbacks: Option<Arc<Fallbacks>>,
}

async fn serve(stream: Stream, source: SocketAddr, shared: Arc<Shared>) -> io::Result<()> {
    let (stream, peer) = match stream {
        Stream::Tcp(tcp) => handshake_tcp(tcp, source, &shared).await?,
        // A connection another inbound hands over need not be a socket: there is nothing to peek
        // at before TLS, and nothing for the kernel to take.
        stream => {
            if shared.anti_replay {
                return Err(io::Error::new(
                    io::ErrorKind::Unsupported,
                    "anti-replay needs a TCP connection",
                ));
            }
            let mut peer = Peer::new(source, shared.front.listen);
            let accepted = listen::handshake(shared.tls.accept_stream(stream)).await?;
            (peer.accepted(accepted), peer)
        }
    };
    let front = Arc::clone(&shared.front);
    front
        .carry(stream, peer, |stream, peer| {
            serve_protocol(Conn::from(stream), peer, Arc::clone(&shared))
        })
        .await
}

async fn handshake_tcp(
    tcp: TcpStream,
    source: SocketAddr,
    shared: &Shared,
) -> io::Result<(Stream, Peer)> {
    // Off by default: sing-box 1.14.4 has no Trojan anti-replay, so a configuration that does not
    // ask for it behaves exactly as the reference does. On, the connection is read before it is
    // handed to TLS: a replayed handshake would otherwise be a second connection a peer could
    // copy and send again. Peeking leaves the bytes for the handshake, which then runs as
    // configured, kTLS included.
    // A random is kept once its handshake completes: one that never does is no client's, and
    // keeping it would let anyone fill the filter.
    let random = if shared.anti_replay {
        listen::handshake(crate::replay::peek_client_random(
            &tcp,
            shared.handshake_timeout,
        ))
        .await?
    } else {
        None
    };
    let replayed = || io::Error::new(io::ErrorKind::PermissionDenied, "replayed TLS handshake");
    if random.is_some_and(|random| shared.replay.seen(&random)) {
        return Err(replayed());
    }
    let mut peer = Peer::new(source, tcp.local_addr().map(unmap)?);
    let accepted = listen::handshake(shared.tls.accept_tcp(tcp, true)).await?;
    if random.is_some_and(|random| !shared.replay.check(&random)) {
        return Err(replayed());
    }
    Ok((peer.accepted(accepted), peer))
}

async fn serve_protocol(mut conn: Conn, peer: Peer, shared: Arc<Shared>) -> io::Result<()> {
    match read_head(&mut conn, &peer, &shared).await {
        Ok(Head::Trojan(request, pending, user)) => {
            route(conn, request, pending, &user, peer.source, &shared).await
        }
        Ok(Head::Fallback(first, target)) => {
            shared
                .front
                .fallback(&*shared.dispatcher, &peer, target, first, |prefix| {
                    into_stream(conn, prefix)
                });
            Ok(())
        }
        Err((error, read)) => {
            conn.refuse(read, &peer.alpn, &shared.front.clock).await;
            Err(error)
        }
    }
}

enum Head<'a> {
    Trojan(Request, Vec<u8>, Arc<User>),
    Fallback(Vec<u8>, &'a ours_proto::fallback::Target),
}

/// As sing-box's service: the first read decides. Too short for a key, or the key of no user,
/// is not Trojan and goes to a fallback if there is one; anything wrong after a known key is an
/// error as usual. An error comes with what was read of the connection.
async fn read_head<'a>(
    conn: &mut Conn,
    peer: &Peer,
    shared: &'a Shared,
) -> Result<Head<'a>, (io::Error, Vec<u8>)> {
    let mut first = vec![0u8; 4096];
    let read = listen::handshake(conn.read(&mut first))
        .await
        .map_err(|error| (error, Vec::new()))?;
    if read == 0 {
        return Err((io::ErrorKind::UnexpectedEof.into(), Vec::new()));
    }
    first.truncate(read);
    let user = first
        .get(..KEY_LENGTH)
        .and_then(|key| shared.users.get(&Key::from_bytes(key.try_into().ok()?)));
    let Some(user) = user else {
        let Some(fallbacks) = &shared.fallbacks else {
            let why = if read < KEY_LENGTH {
                "bad request size"
            } else {
                "invalid user"
            };
            return Err((io::Error::new(io::ErrorKind::PermissionDenied, why), first));
        };
        listen::handshake_done();
        let Some(target) = fallbacks.select(&peer.server_name, &peer.alpn, &first) else {
            let why = format!(
                "fallback disabled for server name `{}`, ALPN `{}`",
                peer.server_name, peer.alpn
            );
            return Err((crate::protocol::invalid(why), first));
        };
        return Ok(Head::Fallback(first, target));
    };
    let (request, pending) = listen::handshake(read_request_after(conn, first, MAX_REQUEST))
        .await
        .map_err(|error| (error, Vec::new()))?;
    listen::handshake_done();
    listen::authenticated();
    Ok(Head::Trojan(request, pending, user))
}

#[cfg_attr(
    not(feature = "mux"),
    expect(clippy::unused_async, reason = "it awaits only a multiplexed session")
)]
async fn route(
    conn: Conn,
    request: Request,
    pending: Vec<u8>,
    user: &User,
    source: SocketAddr,
    shared: &Shared,
) -> io::Result<()> {
    let destination = request.destination;
    let label = &user.label;
    match request.command {
        #[cfg(feature = "mux")]
        COMMAND_TCP
            if ours_api::mux::is_session(&destination, ours_wire::sing_mux::DESTINATION) =>
        {
            let config = shared
                .multiplex
                .as_ref()
                .ok_or_else(|| crate::protocol::invalid("multiplex is disabled"))?;
            let socket = if config.socket() { conn.socket() } else { None };
            let route = ours_api::mux::Route {
                dispatcher: Arc::clone(&shared.dispatcher),
                tag: Arc::clone(&shared.front.tag),
                kind: TYPE,
                user: user.named.then(|| Arc::clone(&user.label)),
                access: Some(user.access.clone()),
                source,
                udp_timeout: shared.udp_timeout,
            };
            let stream = user.access.stream(into_stream(conn, pending));
            return config.serve(stream, socket, route).await;
        }
        COMMAND_TCP => {
            let stream = into_stream(conn, pending);
            info!(
                "{}: [{label}] inbound connection to {destination}",
                shared.front.name
            );
            let metadata = metadata(shared, user, Network::Tcp, source, destination);
            shared.dispatcher.route_stream(stream, metadata);
        }
        COMMAND_UDP => {
            info!(
                "{}: [{label}] inbound packet connection to {destination}",
                shared.front.name
            );
            let conn = udp::server(conn, pending);
            let metadata = metadata(shared, user, Network::Udp, source, destination);
            shared
                .dispatcher
                .route_packet(Box::new(conn), metadata, shared.udp_timeout);
        }
        #[cfg(feature = "mux-smux")]
        crate::protocol::COMMAND_MUX if let Some(server) = shared.smux => {
            let router = crate::mux::Router {
                dispatcher: Arc::clone(&shared.dispatcher),
                tag: Arc::clone(&shared.front.tag),
                user: user.named.then(|| Arc::clone(&user.label)),
                access: user.access.clone(),
                source,
                udp_timeout: shared.udp_timeout,
            };
            let stream = Stream::Boxed(user.access.stream(into_stream(conn, pending)));
            return crate::mux::serve(server, stream, router).await;
        }
        command => {
            return Err(crate::protocol::invalid(format!(
                "unknown command: {command}"
            )));
        }
    }
    Ok(())
}

fn metadata(
    shared: &Shared,
    user: &User,
    network: Network,
    source: SocketAddr,
    destination: ours_api::Destination,
) -> ours_api::Metadata {
    let mut metadata = shared.front.metadata(network, source, destination);
    let name = user.named.then(|| Arc::clone(&user.label));
    metadata.set_user(name, user.access.clone());
    metadata
}
