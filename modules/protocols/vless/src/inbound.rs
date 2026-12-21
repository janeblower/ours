//! The `vless` inbound (`protocol/vless/inbound.go` in sing-box 1.14.4 and the service of
//! sing-vmess).

use std::collections::HashMap;
use std::io;
use std::net::{Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use crate::options::VLESSInboundOptions;
use ours_api::component::{ComponentId, ComponentKind};
use ours_api::dispatch::UDP_TIMEOUT;
use ours_api::session::unmap;
use ours_api::shard::Handover;
use ours_api::{
    BoxFuture, Dispatch, Inbound, Metadata, Network, ShardInfo, SocketIdentity, Stream,
};
use ours_net_sys::SocketOptions;
use ours_runtime::listen::{self, Binding, Tasks};
use tokio::io::AsyncReadExt;
use tokio::net::TcpListener;
use tracing::{error, info};

use crate::conn::{Conn, VlessStream};
use crate::packet::{Encoding, PacketStream};
use crate::protocol::{
    COMMAND_MUX, COMMAND_TCP, COMMAND_UDP, FLOW_VISION, Request, parse_uuid, read_request,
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
}

/// Users by UUID; a later user with the same UUID takes it over, as in sing-vmess.
type Table = HashMap<[u8; 16], Arc<User>>;
type Users = ours_proto::users::Users<[u8; 16], Arc<User>>;

pub struct VlessInbound {
    id: ComponentId,
    tag: Arc<str>,
    listen: SocketAddr,
    socket: SocketOptions,
    identity: Option<SocketIdentity>,
    users: Users,
    tls: Option<Arc<dyn ours_api::tls::TlsServer>>,
    #[cfg(feature = "vlessenc")]
    encryption: Option<Arc<ours_vlessenc::Server>>,
    transport: Option<Arc<dyn ours_transport_api::ServerTransport>>,
    enforce_alpn: bool,
    udp_timeout: Duration,
    #[cfg(feature = "mux")]
    multiplex: Option<Arc<dyn ours_api::mux::MuxServer>>,
    detour: String,
    fallbacks: Option<Arc<Fallbacks>>,
    exposed: bool,
    clock: ours_clock::Clock,
    tasks: Tasks,
    /// A transport over QUIC listens on UDP instead of TCP.
    quic: Option<Box<dyn ours_transport_api::QuicListener>>,
}

/// The users by UUID, as a later user with the same UUID taking it over does in sing-vmess.
fn users_of(options: &VLESSInboundOptions) -> Table {
    options
        .users
        .iter()
        .enumerate()
        .map(|(index, user)| {
            let named = !user.name.is_empty();
            let label = if named {
                Arc::from(user.name.as_str())
            } else {
                Arc::from(index.to_string())
            };
            (
                parse_uuid(&user.uuid),
                Arc::new(User {
                    label,
                    named,
                    flow: user.flow.clone(),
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
    if options
        .transport
        .as_ref()
        .is_some_and(|transport| !transport.type_name.is_empty())
    {
        return Err(
            "transport: set it in the native configuration's `transport` block".to_string(),
        );
    }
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
    let tls_block = ours_tls_options::block::inbound(blocks, &options.tls)?;
    let clock = ours_config::options::clock(services);
    let setup = ours_transport_api::Setup {
        tls: tls_block.is_some_and(|tls| tls.enabled),
        server_name: tls_block.map_or_else(String::new, |tls| tls.server_name.clone()),
        alpn: tls_block
            .filter(|tls| tls.enabled)
            .map_or_else(Vec::new, |tls| tls.alpn.0.clone()),
        clock: Some(clock.clone()),
        ..Default::default()
    };
    let transport = ours_transport_api::server(blocks, &setup, ours_transport_api::Caps::STREAM)?;

    let address = match &listen.listen {
        Some(addr) => addr.0.to_std().ok_or("listen: invalid address")?,
        None => Ipv6Addr::UNSPECIFIED.into(),
    };
    let users = users_of(options);
    if transport.is_some()
        && (options.decryption.is_empty() || options.decryption == "none")
        && options.users.iter().any(|u| !u.flow.is_empty())
    {
        return Err("flow: Vision over transports is not supported".into());
    }
    let tls_options = tls_block.filter(|tls| tls.enabled).map(|tls| {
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
        Some(tls) => Some(ours_tls_options::Tls::of(services)?.server(tls)?),
        None => None,
    };
    let udp_timeout = u64::try_from(listen.udp_timeout.0.as_nanos())
        .ok()
        .filter(|&nanos| nanos > 0);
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
    Ok(Arc::new(VlessInbound {
        id: ComponentId::new(ComponentKind::Inbound, tag),
        tag: tag.into(),
        listen: listen_at,
        socket: listen.socket_options(services)?,
        identity: listen.socket_identity(),
        users: Users::new(users),
        tls,
        #[cfg(feature = "vlessenc")]
        encryption: ours_vlessenc::Server::new(&options.decryption)?.map(Arc::new),
        enforce_alpn: tls_options.as_ref().is_some_and(|tls| {
            ours_proto::decoy::enforces_alpn(transport.as_ref().map(|t| t.kind()), tls)
        }),
        transport,
        udp_timeout: udp_timeout.map_or(UDP_TIMEOUT, Duration::from_nanos),
        #[cfg(feature = "mux")]
        multiplex,
        detour: listen.detour.clone(),
        fallbacks,
        exposed,
        clock,
        tasks: Tasks::default(),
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
        if let Some(quic) = &self.quic {
            let shared = Arc::new(self.shared(dispatcher));
            let name = Arc::from(format!("inbound/{TYPE}[{}]", self.tag));
            return quic.start(
                &self.id,
                shard,
                sockets,
                name,
                Arc::new(move |connection, source, local| {
                    let shared = Arc::clone(&shared);
                    Box::pin(async move {
                        let peer = Peer {
                            source,
                            local,
                            server_name: String::new(),
                            alpn: String::new(),
                        };
                        serve_transport_stream(connection.stream, peer, shared).await;
                    })
                }),
            );
        }
        let mut binding = Binding::new(&self.id, self.listen, &self.socket, shard, sockets);
        let listener = binding.tcp()?;
        if shard.index == 0 {
            info!(
                "inbound/{TYPE}[{}]: tcp server started at {}",
                self.tag,
                listener.local_addr()?
            );
            if self.exposed {
                ours_proto::decoy::warn_exposed(
                    &format!("inbound/{TYPE}[{}]", self.tag),
                    self.listen,
                );
            }
            if let Some(tls) = &self.tls {
                Arc::clone(tls).watch();
            }
        }
        let shared = self.shared(dispatcher);
        binding.keep();
        self.tasks.spawn(accept(listener, Arc::new(shared)));
        Ok(())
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
        listen::serve_injected(&self.socket, async move {
            if let Err(error) = serve(stream, source, Arc::clone(&shared)).await {
                ours_runtime::listen::refused(
                    &format!("inbound/{TYPE}[{}]", shared.tag),
                    source,
                    &error,
                );
            }
        });
        Ok(())
    }

    /// Users change without touching the sockets or the TLS settings: connections opened after
    /// the reload check the new list, the ones running stay as they were authorised.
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
            error!("vlessenc reload: {error}");
            return;
        }
        self.users.replace(users_of(options));
    }

    fn close(&self) -> BoxFuture<'static, ()> {
        if let Some(tls) = &self.tls {
            tls.stop();
        }
        let quic = self.quic.as_ref().map(|quic| quic.close());
        let tasks = self.tasks.close();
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
            tag: Arc::clone(&self.tag),
            listen: self.listen,
            users: self.users.clone(),
            tls: self.tls.clone(),
            #[cfg(feature = "vlessenc")]
            encryption: self.encryption.clone(),
            transport: self.transport.clone(),
            enforce_alpn: self.enforce_alpn,
            udp_timeout: self.udp_timeout,
            #[cfg(feature = "mux")]
            multiplex: self.multiplex.clone(),
            dispatcher: ours_api::detour::detour(dispatcher, &self.detour),
            options: self.socket.clone(),
            fallbacks: self.fallbacks.clone(),
            clock: self.clock.clone(),
        }
    }
}

/// What the connections of one shard share.
struct Shared {
    #[cfg(feature = "mux")]
    multiplex: Option<Arc<dyn ours_api::mux::MuxServer>>,
    tag: Arc<str>,
    /// Where a connection that is not a socket is taken to have come to.
    listen: SocketAddr,
    users: Users,
    tls: Option<Arc<dyn ours_api::tls::TlsServer>>,
    #[cfg(feature = "vlessenc")]
    encryption: Option<Arc<ours_vlessenc::Server>>,
    transport: Option<Arc<dyn ours_transport_api::ServerTransport>>,
    /// A TLS connection that agreed on no ALPN is closed before the transport sees it.
    enforce_alpn: bool,
    udp_timeout: Duration,
    dispatcher: Arc<dyn Dispatch>,
    options: SocketOptions,
    fallbacks: Option<Arc<Fallbacks>>,
    clock: ours_clock::Clock,
}

/// What a fallback needs of a connection: who it is from, where it came to, and what TLS
/// learned of it.
#[derive(Clone)]
struct Peer {
    source: SocketAddr,
    local: SocketAddr,
    server_name: String,
    alpn: String,
}

async fn accept(listener: TcpListener, shared: Arc<Shared>) {
    let name = Arc::from(format!("inbound/{TYPE}[{}]", shared.tag));
    let options = shared.options.clone();
    listen::accept(listener, name, options, move |stream, source| {
        let shared = Arc::clone(&shared);
        let source = unmap(source);
        async move {
            if let Err(error) = serve(Stream::Tcp(stream), source, Arc::clone(&shared)).await {
                ours_runtime::listen::refused(
                    &format!("inbound/{TYPE}[{}]", shared.tag),
                    source,
                    &error,
                );
            }
        }
    })
    .await
}

async fn serve(stream: Stream, source: SocketAddr, shared: Arc<Shared>) -> io::Result<()> {
    let mut peer = Peer {
        source,
        local: shared.listen,
        server_name: String::new(),
        alpn: String::new(),
    };
    let conn = match (stream, &shared.tls) {
        (Stream::Tcp(tcp), tls) => {
            peer.local = tcp.local_addr().map(unmap)?;
            match tls {
                Some(tls) => {
                    let accepted = listen::handshake(tls.accept_tcp(tcp, false)).await?;
                    peer.server_name = accepted.server_name;
                    peer.alpn = accepted.alpn;
                    Conn::from(accepted.stream)
                }
                None => Conn::Tcp(tcp),
            }
        }
        // A connection another inbound hands over, which need not be a socket.
        (stream, Some(tls)) => {
            let accepted = listen::handshake(tls.accept_stream(stream)).await?;
            peer.server_name = accepted.server_name;
            peer.alpn = accepted.alpn;
            Conn::from(accepted.stream)
        }
        (stream, None) => Conn::from(stream),
    };
    if shared.enforce_alpn && peer.alpn.is_empty() {
        ours_proto::decoy::close(conn.into_stream()).await;
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "gRPC: no ALPN agreed",
        ));
    }
    if let Some(transport) = &shared.transport {
        let incoming =
            listen::handshake(transport.accept_session(conn.into_stream(), source)).await?;
        listen::handshake_done();
        incoming
            .serve(listen::handshake_timeout(&shared.options), |connection| {
                let peer = Peer {
                    source: connection.remote.unwrap_or(source),
                    ..peer.clone()
                };
                serve_transport_stream(connection.stream, peer, Arc::clone(&shared))
            })
            .await
    } else {
        serve_protocol(conn, &peer, &shared).await
    }
}

async fn serve_transport_stream(stream: Stream, peer: Peer, shared: Arc<Shared>) {
    if let Err(error) = serve_protocol(Conn::from(stream), &peer, &shared).await {
        ours_runtime::listen::refused(
            &format!("inbound/{TYPE}[{}]", shared.tag),
            peer.source,
            &error,
        );
    }
}

async fn serve_protocol(mut conn: Conn, peer: &Peer, shared: &Shared) -> io::Result<()> {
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
            fallback(conn, first, peer, target, shared);
            return Ok(());
        }
        Err((error, read)) => {
            conn.refuse(read, &peer.alpn, &shared.clock).await;
            return Err(error);
        }
    };
    // The kernel takes over only now that the flow is known: with Vision, only a direction
    // where it ends padding without going direct, later.
    let (tx, rx) = shared
        .tls
        .as_ref()
        .map_or((false, false), |tls| tls.kernel());
    let conn = match conn {
        Conn::Tls(mut stream) if (tx || rx) && !vision => {
            std::future::poll_fn(|cx| stream.poll_kernel(cx, tx, rx)).await?;
            Conn::Tls(stream)
        }
        conn => conn,
    };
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
                        tag: Arc::clone(&shared.tag),
                        kind: TYPE,
                        user: user.named.then(|| Arc::clone(&user.label)),
                        source,
                        udp_timeout: shared.udp_timeout,
                    };
                    return config.serve(Box::new(stream), socket, route).await;
                }
            }
            info!(
                "inbound/{TYPE}[{}]: [{label}] inbound connection to {destination}",
                shared.tag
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
                destination = conn.first_destination().await?;
            }
            info!(
                "inbound/{TYPE}[{}]: [{label}] inbound packet connection to {destination}",
                shared.tag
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
                stream,
                Arc::clone(&shared.dispatcher),
                Arc::clone(&shared.tag),
                user.named.then(|| Arc::clone(&user.label)),
                source,
                shared.udp_timeout,
            )
            .await;
        }
        command => return Err(invalid(format!("unknown command: {command}"))),
    }
    Ok(())
}

/// The socket under the connection, for TCP Brutal; none under a transport or old TLS.
#[cfg(feature = "mux")]
fn brutal_socket(conn: &Conn) -> Option<std::os::fd::OwnedFd> {
    use std::os::fd::AsFd;
    let socket = match conn {
        Conn::Tcp(tcp) => tcp,
        Conn::Tls(tls) => tls.get_ref(),
        _ => return None,
    };
    socket.as_fd().try_clone_to_owned().ok()
}

fn metadata(
    shared: &Shared,
    user: &User,
    network: Network,
    source: SocketAddr,
    destination: ours_api::Destination,
) -> Metadata {
    let mut metadata = Metadata::new(Arc::clone(&shared.tag), TYPE, network, source, destination);
    if user.named {
        metadata.learn().user = Some(Arc::clone(&user.label));
    }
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
    authorize(conn, request, read, shared).map_err(|error| (error, Vec::new()))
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

/// Hands a connection that is not VLESS to the rule's server through routing, with what was
/// read of it and the PROXY header the rule asks for in front.
fn fallback(
    conn: Conn,
    first: Vec<u8>,
    peer: &Peer,
    target: &ours_proto::fallback::Target,
    shared: &Shared,
) {
    info!(
        "inbound/{TYPE}[{}]: fallback connection to {}",
        shared.tag, target.destination
    );
    let mut prefix = ours_proto::fallback::proxy_header(target.xver, peer.source, peer.local);
    prefix.extend_from_slice(&first);
    let stream = Stream::Boxed(Box::new(ours_api::stream::Prefixed::new(
        prefix,
        Box::new(conn.into_stream()),
    )));
    let metadata = Metadata::new(
        Arc::clone(&shared.tag),
        TYPE,
        Network::Tcp,
        peer.source,
        target.destination.clone(),
    );
    shared.dispatcher.route_stream(stream, metadata);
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
