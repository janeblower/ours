//! The `vless` inbound (`protocol/vless/inbound.go` in sing-box 1.14.4 and the service of
//! sing-vmess).

use std::collections::HashMap;
use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use crate::options::VLESSInboundOptions;
use ours_api::access::InboundAccess;
use ours_api::dispatch::UDP_TIMEOUT;
use ours_api::session::unmap;
use ours_api::shard::Handover;
use ours_api::{Access, BoxFuture, Dispatch, Inbound, Network, ShardInfo, SocketIdentity, Stream};
use ours_proto::carrier::{Front, Peer};
use ours_runtime::listen;
use tokio::io::AsyncReadExt;
use tracing::info;

use crate::conn::{Conn, VlessStream};
use crate::packet::{Encoding, PacketStream};
use crate::protocol::{
    COMMAND_MUX, COMMAND_TCP, COMMAND_UDP, FLOW_VISION, Request, configured_uuid, read_request,
};
use crate::vision::Vision;
use ours_proto::fallback::Fallbacks;

const TYPE: &str = "vless";
/// The most a request can take: the header, addons and the longest address.
const MAX_REQUEST: usize = 1 + 16 + 1 + 255 + 1 + 2 + 1 + 1 + 255;

struct User {
    /// The name, or the index when it has none; only a name goes into the metadata.
    label: Arc<str>,
    named: bool,
    flow: String,
    access: Access,
}

/// Users by UUID; a later user with the same UUID takes it over, as in sing-vmess.
type Table = HashMap<[u8; 16], Arc<User>>;
type Users = ours_proto::users::Users<[u8; 16], Arc<User>>;

pub struct VlessInbound {
    front: Arc<Front>,
    identity: Option<SocketIdentity>,
    users: Users,
    access: InboundAccess,
    tls: Option<Arc<dyn ours_api::tls::TlsServer>>,
    #[cfg(feature = "vlessenc")]
    encryption: Option<Arc<ours_vlessenc::Server>>,
    udp_timeout: Duration,
    #[cfg(feature = "mux")]
    multiplex: Option<Arc<dyn ours_api::mux::MuxServer>>,
    detour: String,
    fallbacks: Option<Arc<Fallbacks>>,
    /// A transport over QUIC listens on UDP instead of TCP.
    quic: Option<Box<dyn ours_transport_api::QuicListener>>,
}

/// The users by UUID, as a later user with the same UUID taking it over does in sing-vmess.
fn users_of(options: &VLESSInboundOptions, access: &InboundAccess, what: &str) -> Table {
    options
        .users
        .iter()
        .enumerate()
        .filter(|(_, user)| user.enabled != Some(false))
        .map(|(index, user)| {
            let named = !user.name.is_empty();
            let label = if named {
                Arc::from(user.name.as_str())
            } else {
                Arc::from(index.to_string())
            };
            (
                configured_uuid(&user.uuid, &format!("{what}: users[{index}]")),
                Arc::new(User {
                    label,
                    named,
                    flow: user.flow.clone(),
                    access: access.of(user),
                }),
            )
        })
        .collect()
}

pub fn build(
    tag: &str,
    options: &VLESSInboundOptions,
    blocks: &ours_api::config::Blocks,
    services: &ours_api::Services,
) -> Result<Arc<dyn Inbound>, String> {
    let listen = &options.listen;
    if options
        .multiplex
        .as_ref()
        .is_some_and(|multiplex| multiplex.enabled)
    {
        return Err("multiplex: set it in the native configuration's `mux` block".to_string());
    }
    #[cfg(not(feature = "vlessenc"))]
    crate::check_encryption(&options.decryption)?;
    let fallbacks = Fallbacks::new(&options.fallbacks)?.map(Arc::new);
    // As Xray: the client's first bytes are plain VLESS only without encryption.
    if fallbacks.is_some() && !(options.decryption.is_empty() || options.decryption == "none") {
        return Err("fallbacks: need `decryption: none`".to_string());
    }
    #[cfg(feature = "mux")]
    let multiplex = blocks
        .get::<ours_api::mux::Server>("mux")
        .map(|server| server.0.clone())
        .transpose()?;
    let tls_block = blocks.get::<ours_tls_options::InboundTLSOptions>("tls");
    let clock = ours_config::options::clock(services);
    let setup = ours_transport_api::Setup {
        tls: tls_block.is_some(),
        server_name: tls_block.map_or_else(String::new, |tls| tls.server_name.clone()),
        alpn: tls_block.map_or_else(Vec::new, |tls| tls.alpn.0.clone()),
        clock: Some(clock.clone()),
        ..Default::default()
    };
    let transport = ours_transport_api::server(blocks, &setup, ours_transport_api::Caps::STREAM)?;

    let address = listen.address()?;
    let access = InboundAccess::new(tag, services);
    let users = users_of(options, &access, &format!("inbound/vless[{tag}]"));
    if transport.is_some()
        && (options.decryption.is_empty() || options.decryption == "none")
        && options.users.iter().any(|u| !u.flow.is_empty())
    {
        return Err("flow: Vision over transports is not supported".into());
    }
    let tls_options = tls_block.map(|tls| {
        let mut tls = tls.clone();
        if tls.alpn.is_empty()
            && let Some(transport) = &transport
        {
            tls.alpn = ours_codec::types::Listable(
                transport.alpn().iter().map(|v| v.to_string()).collect(),
            );
        }
        ours_proto::decoy::offer_alpn(&mut tls, fallbacks.is_some());
        tls
    });
    let tls = match &tls_options {
        Some(tls) => Some(ours_tls_options::Tls::of(services)?.server(services, tls)?),
        None => None,
    };
    let udp_timeout = listen.udp_timeout();
    let listen_at = SocketAddr::new(address, listen.listen_port);
    let exposed = tls_block
        .is_some_and(|tls| ours_proto::decoy::exposed(listen_at, tls, fallbacks.is_some()));
    let quic = match transport.as_ref().filter(|transport| transport.quic()) {
        Some(transport) => {
            let quic =
                crate::connector::quic(services).ok_or(crate::connector::QUIC_UNAVAILABLE)?;
            Some((quic.listen)(
                listen,
                Arc::clone(transport),
                services,
                tls_options.as_ref(),
            )?)
        }
        None => None,
    };
    let front = Front {
        exposed,
        enforce_alpn: tls_options.as_ref().is_some_and(|tls| {
            ours_proto::decoy::enforces_alpn(transport.as_ref().map(|t| t.kind()), tls)
        }),
        transport,
        ..Front::new(
            TYPE,
            tag,
            listen_at,
            listen.socket_options(services)?,
            clock,
        )
    };
    Ok(Arc::new(VlessInbound {
        front: Arc::new(front),
        identity: listen.socket_identity(),
        users: Users::new(users),
        access,
        tls,
        #[cfg(feature = "vlessenc")]
        encryption: ours_vlessenc::Server::new(&options.decryption)?.map(Arc::new),
        udp_timeout: udp_timeout.map_or(UDP_TIMEOUT, Duration::from_nanos),
        #[cfg(feature = "mux")]
        multiplex,
        detour: listen.detour.clone(),
        fallbacks,
        quic,
    }))
}

impl Inbound for VlessInbound {
    fn socket_identity(&self) -> Option<SocketIdentity> {
        self.identity.clone()
    }

    fn networks(&self) -> ours_api::Networks {
        if self.quic.is_some() {
            ours_api::Networks::UDP
        } else {
            ours_api::Networks::TCP
        }
    }

    fn start(
        &self,
        dispatcher: Arc<dyn Dispatch>,
        shard: &ShardInfo,
        sockets: &Handover,
    ) -> io::Result<()> {
        let shared = Arc::new(self.shared(dispatcher));
        if let Some(quic) = &self.quic {
            return quic.start(
                &self.front.id,
                shard,
                sockets,
                Arc::clone(&self.front.name),
                Arc::new(move |connection, source, local| {
                    let peer = Peer::new(source, local);
                    let serve =
                        serve_protocol(Conn::from(connection.stream), peer, Arc::clone(&shared));
                    Box::pin(shared.front.refusing(source, serve))
                }),
            );
        }
        self.front
            .start(self.tls.as_ref(), shard, sockets, move |stream, source| {
                serve(stream, source, Arc::clone(&shared))
            })
    }

    fn inject(
        &self,
        dispatcher: &Arc<dyn Dispatch>,
        stream: Stream,
        source: SocketAddr,
    ) -> io::Result<()> {
        if self.quic.is_some() {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "an inbound over QUIC cannot be a detour",
            ));
        }
        let shared = Arc::new(self.shared(Arc::clone(dispatcher)));
        self.front.inject(source, serve(stream, source, shared));
        Ok(())
    }

    /// Users change without touching the sockets or the TLS settings: connections opened after
    /// the reload check the new list, and those of a user no longer on it are closed.
    fn validate_hot(&self, blocks: &ours_api::config::Blocks) -> Result<(), String> {
        let options: &VLESSInboundOptions = blocks.protocol()?;
        #[cfg(feature = "vlessenc")]
        ours_vlessenc::Server::validate(&options.decryption)?;
        #[cfg(not(feature = "vlessenc"))]
        crate::check_encryption(&options.decryption)?;
        Ok(())
    }

    fn hot_changed(&self, blocks: &ours_api::config::Blocks) {
        let Ok(options) = blocks.protocol::<VLESSInboundOptions>() else {
            return;
        };
        #[cfg(feature = "vlessenc")]
        if let Some(encryption) = &self.encryption
            && let Err(error) = encryption.reload(&options.decryption)
        {
            tracing::error!("vlessenc reload: {error}");
            return;
        }
        self.users.replace(users_of(
            options,
            &self.access,
            &format!("inbound/vless[{}]", self.front.tag),
        ));
    }

    fn carries_connections(&self) -> bool {
        self.quic.is_some()
    }

    fn close(&self) -> BoxFuture<'static, ()> {
        if let Some(tls) = &self.tls {
            tls.stop();
        }
        let quic = self.quic.as_ref().map(|quic| quic.close());
        let tasks = self.front.tasks.close();
        Box::pin(async move {
            tasks.await;
            if let Some(quic) = quic {
                quic.await;
            }
        })
    }
}

impl VlessInbound {
    fn shared(&self, dispatcher: Arc<dyn Dispatch>) -> Shared {
        Shared {
            front: Arc::clone(&self.front),
            users: self.users.clone(),
            tls: self.tls.clone(),
            #[cfg(feature = "vlessenc")]
            encryption: self.encryption.clone(),
            udp_timeout: self.udp_timeout,
            #[cfg(feature = "mux")]
            multiplex: self.multiplex.clone(),
            dispatcher: ours_api::detour::detour(dispatcher, &self.detour),
            fallbacks: self.fallbacks.clone(),
        }
    }
}

/// What the connections of one shard share.
struct Shared {
    #[cfg(feature = "mux")]
    multiplex: Option<Arc<dyn ours_api::mux::MuxServer>>,
    front: Arc<Front>,
    users: Users,
    tls: Option<Arc<dyn ours_api::tls::TlsServer>>,
    #[cfg(feature = "vlessenc")]
    encryption: Option<Arc<ours_vlessenc::Server>>,
    udp_timeout: Duration,
    dispatcher: Arc<dyn Dispatch>,
    fallbacks: Option<Arc<Fallbacks>>,
}

async fn serve(stream: Stream, source: SocketAddr, shared: Arc<Shared>) -> io::Result<()> {
    let mut peer = Peer::new(source, shared.front.listen);
    let stream = match (stream, &shared.tls) {
        (Stream::Tcp(tcp), tls) => {
            peer.local = tcp.local_addr().map(unmap)?;
            match tls {
                Some(tls) => peer.accepted(listen::handshake(tls.accept_tcp(tcp, false)).await?),
                None => Stream::Tcp(tcp),
            }
        }
        // A connection another inbound hands over, which need not be a socket.
        (stream, Some(tls)) => peer.accepted(listen::handshake(tls.accept_stream(stream)).await?),
        (stream, None) => stream,
    };
    let front = Arc::clone(&shared.front);
    front
        .carry(stream, peer, |stream, peer| {
            serve_protocol(Conn::from(stream), peer, Arc::clone(&shared))
        })
        .await
}

async fn serve_protocol(mut conn: Conn, peer: Peer, shared: Arc<Shared>) -> io::Result<()> {
    let (peer, shared) = (&peer, &*shared);
    let source = peer.source;
    #[cfg(feature = "vlessenc")]
    if let Some(e) = &shared.encryption {
        conn = Conn::Encrypted(Box::new(
            listen::handshake(e.accept(conn.into_stream())).await?,
        ));
    }
    let (request, read, user, vision) = match read_head(&mut conn, peer, shared).await {
        Ok(Head::Vless(request, read, user, vision)) => (request, read, user, vision),
        Ok(Head::Fallback(first, target)) => {
            shared
                .front
                .fallback(&*shared.dispatcher, peer, target, first, |prefix| {
                    Stream::Boxed(Box::new(ours_api::stream::Prefixed::new(
                        prefix,
                        conn.into_stream(),
                    )))
                });
            return Ok(());
        }
        Err((error, read)) => {
            conn.refuse(read, &peer.alpn, &shared.front.clock).await;
            return Err(error);
        }
    };
    // The kernel takes over only now that the flow is known: with Vision, only a direction
    // where it ends padding without going direct, later.
    let (tx, rx) = shared
        .tls
        .as_ref()
        .map_or((false, false), |tls| tls.kernel());
    if (tx || rx)
        && !vision
        && let Some(tls) = conn.tls_mut()
    {
        std::future::poll_fn(|cx| tls.poll_kernel(cx, tx, rx)).await?;
    }
    #[cfg(feature = "mux")]
    let socket = shared
        .multiplex
        .as_ref()
        .filter(|server| server.socket())
        .and_then(|_| brutal_socket(&conn));
    let mut stream = VlessStream::server(conn, vision.then(|| Vision::new(request.uuid)), read);
    if vision {
        stream = stream.with_kernel(tx, rx);
    }
    let destination = request.destination.clone();
    let network = if request.command == COMMAND_TCP {
        Network::Tcp
    } else {
        Network::Udp
    };
    let label = &user.label;
    match request.command {
        COMMAND_TCP => {
            let destination = destination.expect("a TCP request names its destination");
            if matches!(&destination, ours_api::Destination::Domain(name, _) if name.as_ref() == "sp.mux.sing-box.arpa")
            {
                #[cfg(not(feature = "mux"))]
                return Err(invalid("multiplex is not built in (feature `mux`)".into()));
                #[cfg(feature = "mux")]
                {
                    let config = shared
                        .multiplex
                        .as_ref()
                        .ok_or_else(|| invalid("multiplex is disabled".into()))?;
                    let route = ours_api::mux::Route {
                        dispatcher: Arc::clone(&shared.dispatcher),
                        tag: Arc::clone(&shared.front.tag),
                        kind: TYPE,
                        user: user.named.then(|| Arc::clone(&user.label)),
                        access: Some(user.access.clone()),
                        source,
                        udp_timeout: shared.udp_timeout,
                    };
                    return config
                        .serve(user.access.stream(stream), socket, route)
                        .await;
                }
            }
            info!(
                "{}: [{label}] inbound connection to {destination}",
                shared.front.name
            );
            let metadata = metadata(shared, &user, network, source, destination);
            shared
                .dispatcher
                .route_stream(Stream::Spliced(Box::new(stream)), metadata);
        }
        COMMAND_UDP => {
            let mut destination = destination.expect("a UDP request names its destination");
            let packetaddr = matches!(&destination, ours_api::Destination::Domain(name, _) if name.as_ref() == "sp.packet-addr.v2fly.arpa");
            let mut conn = PacketStream::new(
                stream,
                if packetaddr {
                    Encoding::PacketAddr
                } else {
                    Encoding::Plain
                },
                destination.clone(),
            );
            if packetaddr {
                destination =
                    tokio::time::timeout(shared.udp_timeout, conn.first_destination()).await??;
            }
            info!(
                "{}: [{label}] inbound packet connection to {destination}",
                shared.front.name
            );
            let metadata = metadata(shared, &user, network, source, destination);
            shared
                .dispatcher
                .route_packet(Box::new(conn), metadata, shared.udp_timeout);
        }
        COMMAND_MUX => {
            #[cfg(not(feature = "mux-cool"))]
            return Err(invalid(
                "mux.cool is not built in (feature `mux-cool`)".into(),
            ));
            #[cfg(feature = "mux-cool")]
            return crate::mux::serve(
                user.access.stream(stream),
                Arc::clone(&shared.dispatcher),
                Arc::clone(&shared.front.tag),
                user.named.then(|| Arc::clone(&user.label)),
                user.access.clone(),
                source,
                shared.udp_timeout,
            )
            .await;
        }
        command => return Err(invalid(format!("unknown command: {command}"))),
    }
    Ok(())
}

/// The socket under the connection, for TCP Brutal; none under a transport, old TLS or
/// encryption.
#[cfg(feature = "mux")]
fn brutal_socket(conn: &Conn) -> Option<std::os::fd::OwnedFd> {
    match conn {
        Conn::Plain(conn) => conn.socket(),
        #[cfg(feature = "vlessenc")]
        Conn::Encrypted(_) => None,
    }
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

enum Head<'a> {
    Vless(Request, Vec<u8>, Arc<User>, bool),
    Fallback(Vec<u8>, &'a ours_proto::fallback::Target),
}

/// The request and the user it names, or what goes to a fallback; an error here refuses the
/// connection, with what was read of it.
async fn read_head<'a>(
    conn: &mut Conn,
    peer: &Peer,
    shared: &'a Shared,
) -> Result<Head<'a>, (io::Error, Vec<u8>)> {
    let mut data = Vec::new();
    if let Some(fallbacks) = &shared.fallbacks {
        // As Xray: the first read decides. Too short for a header, another version or the
        // UUID of no user is not VLESS; anything wrong after a known user is an error.
        let mut first = vec![0u8; 16 * 1024];
        let size = listen::handshake(conn.read(&mut first))
            .await
            .map_err(|error| (error, Vec::new()))?;
        if size == 0 {
            return Err((io::ErrorKind::UnexpectedEof.into(), Vec::new()));
        }
        first.truncate(size);
        let known = first.len() >= 18
            && first[0] == 0
            && first[1..17]
                .try_into()
                .is_ok_and(|uuid: [u8; 16]| shared.users.load().contains_key(&uuid));
        if !known {
            listen::handshake_done();
            let Some(target) = fallbacks.select(&peer.server_name, &peer.alpn, &first) else {
                return Err((
                    invalid(format!(
                        "fallback disabled for server name `{}`, ALPN `{}`",
                        peer.server_name, peer.alpn
                    )),
                    first,
                ));
            };
            return Ok(Head::Fallback(first, target));
        }
        data = first;
    }
    let users = shared.users.snapshot();
    let read = listen::handshake(read_request_from(conn, &mut data, &users)).await;
    let (request, read) = read.map_err(|error| (error, data))?;
    listen::handshake_done();
    let head = authorize(conn, request, read, shared).map_err(|error| (error, Vec::new()))?;
    listen::authenticated();
    Ok(head)
}

/// The user a request names and whether it goes through Vision.
fn authorize<'a>(
    conn: &Conn,
    request: Request,
    read: Vec<u8>,
    shared: &Shared,
) -> io::Result<Head<'a>> {
    let user = shared
        .users
        .get(&request.uuid)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "unknown VLESS user UUID"))?;
    if request.flow == FLOW_VISION && request.command == COMMAND_UDP {
        return Err(invalid(format!("{FLOW_VISION} flow does not support UDP")));
    }
    if request.flow != user.flow {
        return Err(invalid(format!(
            "flow mismatch: expected {}, but got {}",
            flow_name(&user.flow),
            flow_name(&request.flow)
        )));
    }
    let vision = match user.flow.as_str() {
        _ if request.command == COMMAND_UDP => false,
        FLOW_VISION => true,
        "" => false,
        flow => return Err(invalid(format!("unknown flow: {flow}"))),
    };
    if vision && !conn.supports_vision() {
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "initialize vision: vision: not a valid supported TLS connection",
        ));
    }
    Ok(Head::Vless(request, read, user, vision))
}

/// Reads up to the end of the request, after `data` that was read already; gives what came
/// after it too.
async fn read_request_from(
    conn: &mut Conn,
    data: &mut Vec<u8>,
    users: &Table,
) -> io::Result<(Request, Vec<u8>)> {
    let mut chunk = vec![0u8; 16 * 1024];
    loop {
        if !data.is_empty() {
            if let Some((request, used)) = read_request(data).map_err(invalid)? {
                return Ok((request, data.split_off(used)));
            }
            // The UUID of no user ends it here rather than when the request is whole.
            if let Some(uuid) = data
                .get(1..17)
                .and_then(|uuid| <[u8; 16]>::try_from(uuid).ok())
                && !users.contains_key(&uuid)
            {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "unknown VLESS user UUID",
                ));
            }
            if data.len() > MAX_REQUEST {
                return Err(invalid("request too long".to_string()));
            }
        }
        let read = conn.read(&mut chunk).await?;
        if read == 0 {
            return Err(io::ErrorKind::UnexpectedEof.into());
        }
        data.extend_from_slice(&chunk[..read]);
    }
}

fn flow_name(flow: &str) -> &str {
    if flow.is_empty() { "none" } else { flow }
}

fn invalid(message: String) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

/// Decodes the `vless` block of an inbound. A reload applies `users` and `decryption` in place:
/// the inbound keeps its sockets and new connections check the new users, so they are left out of
/// what tells it to rebuild; turning encryption on or off still does.
pub fn decode(node: &ours_json::Node) -> ours_codec::Result<ours_api::config::Decoded> {
    let mut members = ours_config::listener_members(node, "inbound")?;
    ours_proto::fallback::native(&mut members)?;
    ours_config::require_users(&members, node, "inbound")?;
    let mut decoded = ours_config::decode_members::<VLESSInboundOptions>(members, node.span)?;
    let mut cold = decoded.canonical.clone();
    if let ours_json::Value::Object(members) = &mut cold {
        members.retain(|member| member.key != "users" && member.key != "decryption");
        let encrypted = decoded
            .value
            .downcast_ref::<VLESSInboundOptions>()
            .is_some_and(|options| !options.decryption.is_empty() && options.decryption != "none");
        if encrypted {
            members.push(ours_json::Member::new(
                "vlessenc_enabled",
                ours_json::Value::Bool(true),
            ));
        }
    }
    decoded.cold = Some(cold);
    Ok(decoded)
}
