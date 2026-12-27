//! The `shadowsocks` inbound: TCP connections and UDP datagrams from clients.
//!
//! A TCP connection carries one request, read before the dispatcher sees it, and then a stream the
//! relay copies both ways. A datagram carries its own destination, and the inbound answers on the
//! same socket it received on, or through the flow another inbound handed it as its `detour`. The
//! 2022 methods also carry multi-user servers, where the identity header names the user; a relay
//! server (`destinations`) is refused until its service is built.

use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use crate::options::ShadowsocksInboundOptions;
use arc_swap::ArcSwap;
use ours_api::access::InboundAccess;
use ours_api::component::{ComponentId, ComponentKind};
use ours_api::dispatch::UDP_TIMEOUT;
use ours_api::session::unmap;
use ours_api::shard::Handover;
use ours_api::{
    Access, BoxFuture, Destination, Dispatch, Inbound, Metadata, Network, PacketConn, ShardInfo,
    SocketIdentity, Stream,
};
use ours_net_sys::SocketOptions;
use ours_relay::udpnat::{Injected, ReplySender, SocketReplies, UdpNat, UdpNatConfig};
use ours_runtime::listen::{self, Binding, Tasks};
use tokio::net::{TcpListener, UdpSocket};
use tracing::info;

use crate::method::Method;
use crate::replay::ReplayFilter;
use crate::request::{Identified, read_request, read_request_multi};
use crate::udp::{Opened, ServerWriter, Sessions};

const TYPE: &str = "shadowsocks";

/// A 2022 UDP session outlives a burst of packets as long as a flow does.
const UDP_SESSION_TIMEOUT: Duration = Duration::from_secs(300);

struct User {
    /// The name, or the index when it has none; only a name goes into the metadata.
    label: Arc<str>,
    named: bool,
    identity: Identified,
    access: Access,
}

impl User {
    fn name(&self) -> Option<Arc<str>> {
        self.named.then(|| Arc::clone(&self.label))
    }
}

impl AsRef<Identified> for Arc<User> {
    fn as_ref(&self) -> &Identified {
        &self.identity
    }
}

pub struct ShadowsocksInbound {
    id: ComponentId,
    tag: Arc<str>,
    listen: SocketAddr,
    socket: SocketOptions,
    identity: Option<SocketIdentity>,
    method: Arc<Method>,
    users: Arc<ArcSwap<Vec<Arc<User>>>>,
    access: InboundAccess,
    tcp: bool,
    udp: bool,
    udp_timeout: Duration,
    /// One filter for every shard, as sing-box's service has one: a salt replayed to a different
    /// shard is still a replay.
    replay: Arc<ReplayFilter>,
    /// The 2022 sessions of the packet flows other inbounds hand over, which no shard's socket
    /// sees.
    injected: Arc<Sessions>,
    detour: String,
    #[cfg(feature = "mux")]
    multiplex: Option<Arc<dyn ours_api::mux::MuxServer>>,
    tasks: Tasks,
}

fn users_of(
    options: &ShadowsocksInboundOptions,
    method: &Method,
    access: &InboundAccess,
) -> Result<Vec<Arc<User>>, String> {
    if options.users.is_empty() {
        // A single-key 2022 server takes one PSK; the colon form names a user and only a
        // multi-user server can open it, as sing-box's single-key service refuses the second
        // base64 part.
        if method.is_2022() && options.password.contains(':') {
            return Err("password: a multi-user password needs users".to_string());
        }
        return Ok(Vec::new());
    }
    if method.method_2022().is_none() {
        return Err("users: a multi-user server needs a 2022 method".to_string());
    }
    let mut users = Vec::with_capacity(options.users.len());
    for (index, user) in options.users.iter().enumerate() {
        let named = !user.name.is_empty();
        let label = if named {
            Arc::from(user.name.as_str())
        } else {
            Arc::from(index.to_string())
        };
        let user_method = Method::parse(&options.method, &user.password)
            .map_err(|error| format!("users[{index}]: {error}"))?
            .with_clock(method.clock());
        users.push(Arc::new(User {
            label,
            named,
            identity: Identified::new(user_method.client_psk().to_vec()),
            access: access.of(user),
        }));
    }
    Ok(users)
}

pub fn build(
    tag: &str,
    options: &ShadowsocksInboundOptions,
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
    #[cfg(feature = "mux")]
    let multiplex = blocks
        .get::<ours_api::mux::Server>("mux")
        .map(|server| server.0.clone())
        .transpose()?;
    #[cfg(not(feature = "mux"))]
    let _ = blocks;
    if options.managed {
        return Err("managed: not implemented yet".to_string());
    }
    if !options.destinations.is_empty() {
        return Err("destinations: relay is not implemented yet".to_string());
    }
    let method = Arc::new(
        Method::parse(&options.method, &options.password)?
            .with_clock(ours_config::options::clock(services)),
    );
    let access = InboundAccess::new(tag, services);
    let users = users_of(options, &method, &access)?;
    let injected = Sessions::new(UDP_SESSION_TIMEOUT, method.udp_block(method.client_psk()));
    let address = listen.address()?;
    let udp_timeout = listen.udp_timeout();
    Ok(Arc::new(ShadowsocksInbound {
        id: ComponentId::new(ComponentKind::Inbound, tag),
        tag: tag.into(),
        listen: SocketAddr::new(address, listen.listen_port),
        socket: listen.socket_options(services)?,
        identity: listen.socket_identity(),
        method,
        users: Arc::new(ArcSwap::from_pointee(users)),
        access,
        tcp: options.network.supports("tcp"),
        udp: options.network.supports("udp"),
        udp_timeout: udp_timeout.map_or(UDP_TIMEOUT, Duration::from_nanos),
        replay: Arc::new(ReplayFilter::new()),
        injected: Arc::new(injected),
        detour: listen.detour.clone(),
        #[cfg(feature = "mux")]
        multiplex,
        tasks: Tasks::default(),
    }))
}

impl Inbound for ShadowsocksInbound {
    fn socket_identity(&self) -> Option<SocketIdentity> {
        self.identity.clone()
    }

    fn networks(&self) -> ours_api::Networks {
        ours_api::Networks {
            tcp: self.tcp,
            udp: self.udp,
        }
    }

    fn udp_listener_fragmentation(&self) -> Option<bool> {
        self.udp.then_some(self.socket.udp_fragment)
    }

    fn start(
        &self,
        dispatcher: Arc<dyn Dispatch>,
        shard: &ShardInfo,
        sockets: &Handover,
    ) -> io::Result<()> {
        let mut binding = Binding::new(&self.id, self.listen, &self.socket, shard, sockets);
        let tcp = if self.tcp { Some(binding.tcp()?) } else { None };
        let udp = if self.udp { Some(binding.udp()?) } else { None };
        if shard.index == 0 {
            if let Some(listener) = &tcp {
                info!(
                    "inbound/{TYPE}[{}]: tcp server started at {}",
                    self.tag,
                    listener.local_addr()?
                );
            }
            if let Some(udp) = &udp {
                info!(
                    "inbound/{TYPE}[{}]: udp server started at {}",
                    self.tag,
                    udp.local_addr()?
                );
            }
        }
        binding.keep();
        let shared = Arc::new(self.shared(dispatcher));
        if let Some(listener) = tcp {
            self.tasks.spawn(accept(listener, Arc::clone(&shared)));
        }
        if let Some(udp) = udp {
            self.tasks.spawn(receive(udp, shared));
        }
        Ok(())
    }

    fn inject(
        &self,
        dispatcher: &Arc<dyn Dispatch>,
        stream: Stream,
        source: SocketAddr,
    ) -> io::Result<()> {
        let shared = self.shared(Arc::clone(dispatcher));
        listen::serve_injected(&self.socket, async move {
            if let Err(error) = serve(stream, source, &shared).await {
                ours_runtime::listen::refused(
                    &format!("inbound/{TYPE}[{}]", shared.tag),
                    source,
                    &error,
                );
            }
        });
        Ok(())
    }

    fn inject_packet(
        &self,
        dispatcher: &Arc<dyn Dispatch>,
        conn: Box<dyn PacketConn>,
        source: SocketAddr,
    ) -> io::Result<()> {
        let shared = self.shared(Arc::clone(dispatcher));
        let sessions = Arc::clone(&self.injected);
        ours_api::task::spawn_isolated(async move {
            let conn = Injected::new(conn);
            let nat = UdpNat::new(UdpNatConfig::default());
            let name = format!("inbound/{TYPE}[{}]", shared.tag);
            conn.serve(&nat, shared.udp_timeout, |datagram, local| {
                let replies = || conn.replies(local);
                if let Err(error) = push(&shared, &sessions, &nat, source, &datagram, replies) {
                    tracing::debug!("{name}: process packet from {source}: {error}");
                }
            })
            .await;
        });
        Ok(())
    }

    fn validate_hot(&self, blocks: &ours_api::config::Blocks) -> Result<(), String> {
        users_of(
            blocks.protocol::<ShadowsocksInboundOptions>()?,
            &self.method,
            &self.access,
        )
        .map(drop)
    }

    fn hot_changed(&self, blocks: &ours_api::config::Blocks) {
        if let Ok(options) = blocks.protocol::<ShadowsocksInboundOptions>()
            && let Ok(users) = users_of(options, &self.method, &self.access)
        {
            self.users.store(Arc::new(users));
        }
    }

    fn close(&self) -> BoxFuture<'static, ()> {
        self.tasks.close()
    }
}

impl ShadowsocksInbound {
    fn shared(&self, dispatcher: Arc<dyn Dispatch>) -> Shared {
        Shared {
            tag: Arc::clone(&self.tag),
            method: Arc::clone(&self.method),
            users: Arc::clone(&self.users),
            replay: Arc::clone(&self.replay),
            udp_timeout: self.udp_timeout,
            #[cfg(feature = "mux")]
            multiplex: self.multiplex.clone(),
            dispatcher: ours_api::detour::detour(dispatcher, &self.detour),
            options: self.socket.clone(),
        }
    }
}

struct Shared {
    tag: Arc<str>,
    method: Arc<Method>,
    /// None is a single-key server; a reload may give it users or take the last one away.
    users: Arc<ArcSwap<Vec<Arc<User>>>>,
    replay: Arc<ReplayFilter>,
    udp_timeout: Duration,
    #[cfg(feature = "mux")]
    multiplex: Option<Arc<dyn ours_api::mux::MuxServer>>,
    dispatcher: Arc<dyn Dispatch>,
    options: SocketOptions,
}

async fn accept(listener: TcpListener, shared: Arc<Shared>) {
    let name = Arc::from(format!("inbound/{TYPE}[{}]", shared.tag));
    let options = shared.options.clone();
    listen::accept(listener, name, options, move |stream, source| {
        let shared = Arc::clone(&shared);
        let source = unmap(source);
        async move {
            if let Err(error) = serve(Stream::Tcp(stream), source, &shared).await {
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

async fn serve(mut stream: Stream, source: SocketAddr, shared: &Shared) -> io::Result<()> {
    let users = shared.users.load();
    let read = listen::handshake(async {
        if !users.is_empty() {
            read_request_multi(&mut stream, &shared.method, &shared.replay, &users)
                .await
                .map(|(request, index)| (request, Some(Arc::clone(&users[index]))))
        } else {
            read_request(&mut stream, &shared.method, &shared.replay)
                .await
                .map(|request| (request, None))
        }
    })
    .await;
    // The request is read whole however it is segmented, so a peer that sent less than a header
    // waits for the deadline. One whose request does not open must wait the same, or the length
    // at which the server reacts gives it away: what it sends is read and dropped until it closes
    // or the deadline passes, and the connection then closes as a timed-out one does.
    let read = match (read, &mut stream) {
        (Err(error), Stream::Tcp(tcp)) if error.kind() != io::ErrorKind::TimedOut => {
            let _ = listen::handshake(tokio::io::copy(tcp, &mut tokio::io::sink())).await;
            Err(error)
        }
        (read, _) => read,
    };
    listen::handshake_done();
    let (request, user) = read?;
    let psk = match &user {
        Some(user) => user.identity.psk.clone(),
        None => shared.method.client_psk().to_vec(),
    };
    let name = user.as_ref().and_then(|user| user.name());
    let destination = request.destination.clone();
    let payload = request.payload.clone();
    if let Some(name) = &name {
        info!(
            "inbound/{TYPE}[{}]: [{name}] inbound connection to {destination}",
            shared.tag
        );
    } else {
        info!(
            "inbound/{TYPE}[{}]: inbound connection to {destination}",
            shared.tag
        );
    }
    #[cfg(feature = "mux")]
    let socket = match &stream {
        Stream::Tcp(tcp)
            if shared
                .multiplex
                .as_ref()
                .is_some_and(|server| server.socket()) =>
        {
            std::os::fd::AsFd::as_fd(tcp).try_clone_to_owned().ok()
        }
        _ => None,
    };
    let mut ss =
        crate::stream::Stream::server(stream, Arc::clone(&shared.method), psk, request.read);
    ours_api::stream::Splice::put_back(&mut ss, payload);
    let stream = Stream::Spliced(Box::new(ss));
    #[cfg(feature = "mux")]
    if ours_api::mux::is_session(&destination, ours_wire::sing_mux::DESTINATION) {
        let config = shared
            .multiplex
            .as_ref()
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "multiplex is disabled"))?;
        let route = ours_api::mux::Route {
            dispatcher: Arc::clone(&shared.dispatcher),
            tag: Arc::clone(&shared.tag),
            kind: TYPE,
            user: name,
            access: user.as_ref().map(|user| user.access.clone()),
            source,
            udp_timeout: shared.udp_timeout,
        };
        let stream = match &user {
            Some(user) => user.access.stream(stream),
            None => Box::new(stream),
        };
        return config.serve(stream, socket, route).await;
    }
    if let Some(version) = ours_uot::version_of(&destination) {
        let mut conn =
            tokio::time::timeout(shared.udp_timeout, ours_uot::server(stream, version)).await??;
        let destination =
            tokio::time::timeout(shared.udp_timeout, conn.first_destination()).await??;
        let mut metadata = Metadata::new(
            Arc::clone(&shared.tag),
            TYPE,
            Network::Udp,
            source,
            destination,
        );
        if let Some(user) = &user {
            metadata.set_user(name, user.access.clone());
        }
        shared
            .dispatcher
            .route_packet(Box::new(conn), metadata, shared.udp_timeout);
        return Ok(());
    }
    let mut metadata = Metadata::new(
        Arc::clone(&shared.tag),
        TYPE,
        Network::Tcp,
        source,
        destination,
    );
    if let Some(user) = &user {
        metadata.set_user(name, user.access.clone());
    }
    shared.dispatcher.route_stream(stream, metadata);
    Ok(())
}

async fn receive(socket: UdpSocket, shared: Arc<Shared>) {
    let socket = Arc::new(socket);
    let sessions = Arc::new(Sessions::new(
        UDP_SESSION_TIMEOUT,
        shared.method.udp_block(shared.method.client_psk()),
    ));
    let nat = UdpNat::new(UdpNatConfig::default());
    let mut receiver = ours_net_sys::batch::Receiver::default();
    let name = format!("inbound/{TYPE}[{}]", shared.tag);
    let mut last_rejected = None;
    let mut rejected = |source, error: &dyn std::fmt::Display| {
        if last_rejected.is_none_or(|at: std::time::Instant| at.elapsed() >= Duration::from_secs(1))
        {
            tracing::debug!("{name}: process packet from {source}: {error}");
            last_rejected = Some(std::time::Instant::now());
        }
    };
    loop {
        let (datagram, meta) = receiver.recv_retry(&socket, &name).await;
        let source = meta.source;
        let source = unmap(source);
        let replies = || SocketReplies::new(Arc::clone(&socket));
        if let Err(error) = push(&shared, &sessions, &nat, source, &datagram, replies) {
            rejected(source, &error);
        }
    }
}

/// Opens a client's datagram and hands it to its flow in `nat`, routing the flow it opens;
/// `out` makes where that flow's sealed replies go.
fn push<T: ReplySender + 'static>(
    shared: &Shared,
    sessions: &Arc<Sessions>,
    nat: &Arc<UdpNat>,
    source: SocketAddr,
    datagram: &[u8],
    out: impl FnOnce() -> T,
) -> io::Result<()> {
    // The identity header names which user the packet belongs to.
    let users = shared.users.load();
    let user = match users.is_empty() {
        true => None,
        false => Some(identify(shared, &users, datagram)?),
    };
    let psk = match &user {
        Some(user) => user.identity.psk.as_slice(),
        None => shared.method.client_psk(),
    };
    // A packet that does not open, or repeats an id, is dropped as sing-box drops it.
    let opened = if user.is_some() {
        Opened::multi(&shared.method, psk, 1, datagram, sessions)
    } else {
        Opened::client(&shared.method, psk, datagram, sessions)
    }?;
    // Existing NAT flows already own a reply sender. Do not clone its keys
    // or method for each datagram; push calls this only when opening a flow.
    let reply = || {
        Box::new(UdpReplies {
            out: out(),
            writer: ServerWriter::new(Arc::clone(sessions)),
            psk: psk.to_vec(),
            method: Arc::clone(&shared.method),
            client_session: opened.session_id,
        }) as Box<dyn ReplySender>
    };
    if let Some(flow) = nat.push(
        source,
        opened.destination.clone(),
        packet_of(&opened.payload),
        reply,
    ) {
        let mut metadata = Metadata::new(
            Arc::clone(&shared.tag),
            TYPE,
            Network::Udp,
            source,
            opened.destination,
        );
        metadata.learn().protocol = Some("shadowsocks");
        if let Some(user) = &user {
            metadata.set_user(user.name(), user.access.clone());
        }
        shared
            .dispatcher
            .route_packet(flow, metadata, shared.udp_timeout);
    }
    Ok(())
}

/// The user a multi-user datagram belongs to, by the hash its identity header hides.
fn identify(shared: &Shared, users: &[Arc<User>], datagram: &[u8]) -> io::Result<Arc<User>> {
    if shared.method.method_2022().is_none() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "not a 2022 method",
        ));
    }
    let Some(block) = shared.method.udp_block(shared.method.client_psk()) else {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "identity headers need an AES method",
        ));
    };
    if datagram.len() < 2 * crate::crypto::BLOCK {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "packet too short",
        ));
    }
    let mut header = [0u8; crate::crypto::BLOCK];
    header.copy_from_slice(&datagram[..crate::crypto::BLOCK]);
    block.decrypt(&mut header);
    let mut hash = [0u8; crate::crypto::BLOCK];
    hash.copy_from_slice(&datagram[crate::crypto::BLOCK..2 * crate::crypto::BLOCK]);
    block.decrypt(&mut hash);
    for (index, byte) in hash.iter_mut().enumerate() {
        *byte ^= header[index];
    }
    users
        .iter()
        .find(|user| user.identity.is(&hash))
        .cloned()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "invalid request: unknown user"))
}

fn packet_of(payload: &[u8]) -> ours_bufpool::Buf {
    let mut buf = ours_bufpool::packet_buf(payload.len());
    let _ = buf.extend_from_slice(payload);
    buf
}

/// The reply side of a flow: seals each answer under the server's session id for the client
/// and hands it to `out`.
struct UdpReplies<T> {
    out: T,
    writer: ServerWriter,
    psk: Vec<u8>,
    method: Arc<Method>,
    client_session: u64,
}

impl<T: ReplySender> ReplySender for UdpReplies<T> {
    fn enable_batching(&mut self) {
        self.out.enable_batching();
    }
    fn poll_ready(&mut self, cx: &mut std::task::Context<'_>) -> std::task::Poll<io::Result<()>> {
        self.out.poll_ready(cx)
    }
    fn poll_flush(&mut self, cx: &mut std::task::Context<'_>) -> std::task::Poll<io::Result<()>> {
        self.out.poll_flush(cx)
    }
    fn send_reply(
        &mut self,
        packet: ours_bufpool::Buf,
        from: &Destination,
        to: SocketAddr,
    ) -> io::Result<()> {
        let sealed =
            self.writer
                .seal(&self.method, &self.psk, self.client_session, from, &packet)?;
        self.out.send_reply(packet_of(&sealed), from, to)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parsed(config: &str) -> ShadowsocksInboundOptions {
        ours_codec::entities(config.as_bytes(), "inbounds")
            .unwrap()
            .remove(0)
    }

    #[tokio::test]
    async fn an_injected_stream_routes_without_a_listener() {
        use ours_testkit::{Recorder, Routed, duplex};
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let options = parsed(
            r#"{"inbounds":[{"type":"shadowsocks","method":"aes-128-gcm","password":"test"}]}"#,
        );
        let inbound = build(
            "ss",
            &options,
            &ours_api::config::Blocks::new(),
            &ours_api::Services::new(),
        )
        .unwrap();
        let (recorder, mut routed) = Recorder::new();
        let (server, peer) = duplex(1024);
        let source = "192.0.2.1:1234".parse().unwrap();
        let destination = Destination::Domain("example.test".into(), 443);
        let dispatcher: Arc<dyn Dispatch> = Arc::new(recorder);
        inbound.inject(&dispatcher, server, source).unwrap();

        let method = Method::parse(&options.method, &options.password).unwrap();
        let mut client =
            crate::Stream::client(Stream::Boxed(Box::new(peer)), method, &destination).unwrap();
        tokio::time::timeout(Duration::from_secs(2), async {
            client.write_all(b"hello").await.unwrap();
            client.flush().await.unwrap();
            let Some(Routed::Stream(mut stream, metadata)) = routed.recv().await else {
                panic!("expected a routed stream");
            };
            assert_eq!(metadata.source, source);
            assert_eq!(metadata.destination, destination);
            assert_eq!(&*metadata.inbound, "ss");
            let mut request = [0; 5];
            stream.read_exact(&mut request).await.unwrap();
            assert_eq!(&request, b"hello");
            stream.write_all(b"world").await.unwrap();
            stream.flush().await.unwrap();
            let mut response = [0; 5];
            client.read_exact(&mut response).await.unwrap();
            assert_eq!(&response, b"world");
        })
        .await
        .expect("exchange on injected stream");
    }

    #[tokio::test]
    async fn a_datagram_s_flow_is_its_user_s() {
        let options = parsed(
            r#"{"inbounds": [{"type": "shadowsocks", "method": "2022-blake3-aes-128-gcm",
                "password": "AAAAAAAAAAAAAAAAAAAAAA==",
                "users": [{"name": "alice", "password": "AQEBAQEBAQEBAQEBAQEBAQ=="}]}]}"#,
        );
        let services = ours_api::Services::new();
        let blocks = ours_api::config::Blocks::new();
        let mut served = ours_testkit::serve(build("ss", &options, &blocks, &services).unwrap());
        let client = served
            .send_packets("192.0.2.1:1234".parse().unwrap())
            .unwrap();
        let keys = "AAAAAAAAAAAAAAAAAAAAAA==:AQEBAQEBAQEBAQEBAQEBAQ==";
        let method = Method::parse(&options.method, keys).unwrap();
        let to = Destination::Domain("example.test".into(), 443);
        let sealed =
            crate::udp::seal_client(&method, method.client_psk(), 7, 1, &to, b"hello").unwrap();
        client.send(
            &sealed,
            Destination::Socket("192.0.2.2:8388".parse().unwrap()),
        );
        let (_, metadata, _) = served.routed_packet().await;
        assert_eq!(metadata.user(), Some("alice"));
        assert!(metadata.learned().access.is_some());
    }

    /// A reload may give a running single-key server its first user or take the last one away:
    /// with users the server's own key opens nothing, without them it is the only one that does.
    #[tokio::test]
    async fn a_reload_turns_users_on_and_off() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        const SERVER: &str = "AAAAAAAAAAAAAAAAAAAAAA==";
        const USER: &str = "AQEBAQEBAQEBAQEBAQEBAQ==";
        let blocks = |users: &str| {
            let options = parsed(&format!(
                r#"{{"inbounds": [{{"type": "shadowsocks", "method": "2022-blake3-aes-128-gcm",
                    "password": "{SERVER}", "users": [{users}]}}]}}"#
            ));
            ours_api::config::Blocks::of("shadowsocks", ours_api::config::Decoded::new(options))
        };
        let single = blocks("");
        let multi = blocks(&format!(r#"{{"name": "alice", "password": "{USER}"}}"#));
        let inbound = build(
            "ss",
            single.protocol().unwrap(),
            &single,
            &ours_api::Services::new(),
        )
        .unwrap();
        let mut served = ours_testkit::serve(Arc::clone(&inbound));
        let method = |keys: &str| Method::parse("2022-blake3-aes-128-gcm", keys).unwrap();
        let (server, alice) = (method(SERVER), method(&format!("{SERVER}:{USER}")));
        let to = Destination::Domain("example.test".into(), 443);
        let source = "192.0.2.1:1234".parse().unwrap();
        let mut session = 0;
        for (config, good, bad, user) in [
            (&single, &server, &alice, None),
            (&multi, &alice, &server, Some("alice")),
            (&single, &server, &alice, None),
        ] {
            inbound.validate_hot(config).unwrap();
            inbound.hot_changed(config);

            let client = served.send_packets(source).unwrap();
            for (method, payload) in [(bad, b"bad!"), (good, b"good")] {
                session += 1;
                let psk = method.client_psk();
                let sealed =
                    crate::udp::seal_client(method, psk, session, 1, &to, payload).unwrap();
                client.send(&sealed, to.clone());
            }
            let (mut conn, metadata, _) = served.routed_packet().await;
            let (packet, _) = std::future::poll_fn(|cx| conn.poll_recv(cx)).await.unwrap();
            assert_eq!((metadata.user(), &packet[..]), (user, &b"good"[..]));

            for (method, routed) in [(bad, false), (good, true)] {
                let stream = Stream::Boxed(Box::new(served.connect(source).unwrap()));
                let mut client = crate::Stream::client(stream, method.clone(), &to).unwrap();
                client.write_all(b"hello").await.unwrap();
                client.flush().await.unwrap();
                if routed {
                    let (_, metadata) = served.routed_stream().await;
                    assert_eq!(metadata.user(), user);
                } else {
                    let mut end = [0; 1];
                    let ended =
                        tokio::time::timeout(Duration::from_secs(5), client.read(&mut end)).await;
                    assert!(matches!(ended, Ok(Err(_))), "not refused: {ended:?}");
                }
            }
        }
        let two_keys = parsed(&format!(
            r#"{{"inbounds": [{{"type": "shadowsocks", "method": "2022-blake3-aes-128-gcm",
                "password": "{SERVER}:{USER}"}}]}}"#
        ));
        let two_keys =
            ours_api::config::Blocks::of("shadowsocks", ours_api::config::Decoded::new(two_keys));
        assert!(inbound.validate_hot(&two_keys).is_err());
    }

    #[test]
    fn a_2022_inbound_builds() {
        let options = parsed(
            r#"{"inbounds": [{"type": "shadowsocks", "listen": "127.0.0.1", "listen_port": 1080,
                "method": "2022-blake3-aes-128-gcm", "password": "AAAAAAAAAAAAAAAAAAAAAA=="}]}"#,
        );
        assert!(
            build(
                "ss",
                &options,
                &ours_api::config::Blocks::new(),
                &ours_api::Services::new(),
            )
            .is_ok()
        );
    }

    #[test]
    fn a_relay_inbound_is_refused() {
        let options = parsed(
            r#"{"inbounds": [{"type": "shadowsocks", "listen": "127.0.0.1", "listen_port": 1080,
                "method": "2022-blake3-aes-128-gcm", "password": "AAAAAAAAAAAAAAAAAAAAAA==",
                "destinations": [{"name": "t", "server": "example.com", "server_port": 80, "password": "AAAAAAAAAAAAAAAAAAAAAA=="}]}]}"#,
        );
        assert_eq!(
            build(
                "ss",
                &options,
                &ours_api::config::Blocks::new(),
                &ours_api::Services::new(),
            )
            .err()
            .unwrap(),
            "destinations: relay is not implemented yet"
        );
    }

    #[test]
    fn a_multi_user_password_without_users_is_refused() {
        let options = parsed(
            r#"{"inbounds": [{"type": "shadowsocks", "listen": "127.0.0.1", "listen_port": 1080,
                "method": "2022-blake3-aes-128-gcm", "password": "AAAAAAAAAAAAAAAAAAAAAA==:AAAAAAAAAAAAAAAAAAAAAA=="}]}"#,
        );
        assert_eq!(
            build(
                "ss",
                &options,
                &ours_api::config::Blocks::new(),
                &ours_api::Services::new(),
            )
            .err()
            .unwrap(),
            "password: a multi-user password needs users"
        );
    }

    #[test]
    fn users_on_a_legacy_method_are_refused() {
        let options = parsed(
            r#"{"inbounds": [{"type": "shadowsocks", "listen": "127.0.0.1", "listen_port": 1080,
                "method": "aes-256-gcm", "password": "p", "users": [{"name": "a", "password": "q"}]}]}"#,
        );
        assert_eq!(
            build(
                "ss",
                &options,
                &ours_api::config::Blocks::new(),
                &ours_api::Services::new(),
            )
            .err()
            .unwrap(),
            "users: a multi-user server needs a 2022 method"
        );
    }

    #[test]
    fn a_user_with_a_short_psk_is_refused() {
        let options = parsed(
            r#"{"inbounds": [{"type": "shadowsocks", "listen": "127.0.0.1", "listen_port": 1080,
                "method": "2022-blake3-aes-256-gcm", "password": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
                "users": [{"name": "a", "password": "AAAAAAAAAAAAAAAAAAAAAA=="}]}]}"#,
        );
        let error = build(
            "ss",
            &options,
            &ours_api::config::Blocks::new(),
            &ours_api::Services::new(),
        )
        .err()
        .unwrap();
        assert!(error.starts_with("users[0]:"), "{error}");
    }
}
