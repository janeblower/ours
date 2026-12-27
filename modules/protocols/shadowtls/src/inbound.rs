//! The `shadowtls` inbound (`protocol/shadowtls/inbound.go` in sing-box 1.14.4 over
//! `sing-shadowtls/service.go`): the client's handshake is relayed to a real TLS server until
//! the client proves itself, and the connection then goes to the inbound `detour` names.

use ours_config::dial::DialerContext;
use std::collections::HashMap;
use std::io;
use std::net::{Ipv4Addr, SocketAddr};
use std::pin::Pin;
use std::sync::atomic::Ordering;
use std::sync::{Arc, OnceLock};
use std::task::Poll;
use std::time::Duration;
use subtle::ConstantTimeEq;

use crate::options::{ShadowTLSHandshakeOptions, ShadowTLSInboundOptions, WildcardSNI};
use hmac::Mac;
use ours_api::access::InboundAccess;
use ours_api::component::{ComponentId, ComponentKind};
use ours_api::dial::Dialer;
use ours_api::session::unmap;
use ours_api::shard::Handover;
use ours_api::stream::Prefixed;
use ours_api::{
    Access, BoxFuture, Context, Destination, DialTable, Dispatch, Inbound, Metadata, Network,
    ShardInfo, SocketIdentity, Stream,
};
use ours_atomic64::AtomicU64;
use ours_config as config;
use ours_json::{Node, Value};
use ours_net_sys::SocketOptions;
use ours_runtime::listen::{self, Binding, Tasks};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::TcpListener;
use tracing::{error, info, warn};

use crate::Io;
use crate::frame::{
    APPLICATION_DATA, CHANGE_CIPHER_SPEC, Frames, HANDSHAKE, HEADER, HMAC, HmacSha1, hmac, invalid,
    kdf, selects_tls13, server_name, server_random, sum, verify_client_hello, xor,
};
use crate::v2::{Relayed, ShadowStream};
use crate::v3::{VerifiedStream, chains};

const TYPE: &str = "shadowtls";
/// Application data records a version 2 client may send unproven before it is taken for a
/// stranger.
const FALLBACK_AFTER: usize = 2;
/// A stranger with the handshake server that moved nothing either way for this long is let go,
/// as a REALITY visitor is; sing-box has no such limit.
const RELAY_IDLE: Duration = Duration::from_secs(5 * 60);

/// A real TLS server and how it is reached.
#[derive(Clone)]
struct Target {
    server: Option<Destination>,
    dialer: Arc<dyn Dialer>,
}

struct Targets {
    default: Target,
    by_name: HashMap<String, Target>,
}

fn destination_of(options: &ShadowTLSHandshakeOptions) -> Option<Destination> {
    let server = &options.server;
    if server.server.is_empty() || server.server_port == 0 {
        return None;
    }
    Some(server.destination())
}

#[derive(Clone)]
struct User {
    name: Arc<str>,
    password: String,
    access: Access,
}

struct Settings {
    tag: Arc<str>,
    version: i64,
    password: String,
    /// In the order a hello is checked against them.
    users: Vec<User>,
    strict_mode: bool,
    wildcard: WildcardSNI,
    detour: String,
    options: ShadowTLSInboundOptions,
    targets: OnceLock<Targets>,
    /// Set once the inbound closes: it ends the strangers relayed to the handshake server.
    closed: tokio::sync::watch::Sender<bool>,
}

pub struct ShadowTlsInbound {
    id: ComponentId,
    listen: SocketAddr,
    socket: SocketOptions,
    identity: Option<SocketIdentity>,
    settings: Arc<Settings>,
    tasks: Tasks,
}

/// A handshake server as the native configuration writes it, `server: host:port` and the shared
/// `dial` block, as the option type has it.
fn handshake(node: &Node, what: &str) -> ours_codec::Result<Node> {
    let mut members = config::members(node, what)?;
    let flat: Vec<(&str, &str)> = ["server_port", "bind_interface", "routing_mark", "detour"]
        .map(|name| (name, "server: host:port` or `dial"))
        .to_vec();
    config::refuse(&members, &flat)?;
    config::split_address(&mut members, "server", "server_port", true)?;
    if let Some(index) = members.iter().position(|member| member.key == "dial") {
        let dial = members.remove(index);
        members.extend(config::dial_members(&dial.value)?);
    }
    Ok(Node {
        value: Value::Object(members),
        span: node.span,
    })
}

/// Decodes the `shadowtls` block of an inbound.
pub fn decode(node: &Node) -> ours_codec::Result<ours_api::config::Decoded> {
    let mut members = config::listener_members(node, "shadowtls")?;
    if let Some(member) = members
        .iter()
        .find(|member| member.key == "handshake_for_server_name")
    {
        return Err(config::error(
            member.key_span,
            "`handshake_for_server_name` is `handshake.by_sni`",
        ));
    }
    // `handshake.by_sni`: the handshake servers for given server names, the same shape as the
    // default one beside them.
    if let Some(index) = members.iter().position(|member| member.key == "handshake") {
        let mut fields = config::members(&members[index].value, "handshake")?;
        let by_sni = fields
            .iter()
            .position(|field| field.key == "by_sni")
            .map(|at| fields.remove(at));
        let span = members[index].value.span;
        members[index].value = handshake(
            &Node {
                value: Value::Object(fields),
                span,
            },
            "handshake",
        )?;
        if let Some(by_sni) = by_sni {
            let mut servers = config::members(&by_sni.value, "by_sni")?;
            for server in &mut servers {
                server.value = handshake(&server.value, &server.key)?;
            }
            members.push(ours_json::Member {
                key: "handshake_for_server_name".to_string(),
                key_span: by_sni.key_span,
                value: Node {
                    value: Value::Object(servers),
                    span: by_sni.value.span,
                },
            });
        }
    }
    config::decode_members::<ShadowTLSInboundOptions>(members, node.span)
}

pub fn build(
    tag: &str,
    options: &ShadowTLSInboundOptions,
    services: &ours_api::Services,
) -> Result<Arc<dyn Inbound>, String> {
    let listen = &options.listen;
    let version = if options.version == 0 {
        1
    } else {
        options.version
    };
    if destination_of(&options.handshake).is_none() && options.wildcard_sni == WildcardSNI::Off {
        return Err("`handshake` is required, unless `wildcard_sni` is set".to_string());
    }
    match version {
        1 | 2 => {}
        3 if options.users.is_empty() => return Err("missing users".to_string()),
        3 => {}
        version => return Err(format!("unknown protocol version: {version}")),
    }
    let address = listen.address()?;
    let access = InboundAccess::new(tag, services);
    Ok(Arc::new(ShadowTlsInbound {
        id: ComponentId::new(ComponentKind::Inbound, tag),
        listen: SocketAddr::new(address, listen.listen_port),
        socket: listen.socket_options(services)?,
        identity: listen.socket_identity(),
        settings: Arc::new(Settings {
            tag: tag.into(),
            version,
            password: options.password.clone(),
            users: options
                .users
                .iter()
                .map(|user| User {
                    name: Arc::from(user.name.as_str()),
                    password: user.password.clone(),
                    access: access.of(user),
                })
                .collect(),
            strict_mode: options.strict_mode,
            wildcard: options.wildcard_sni,
            detour: listen.detour.clone(),
            options: options.clone(),
            targets: OnceLock::new(),
            closed: tokio::sync::watch::Sender::new(false),
        }),
        tasks: Tasks::default(),
    }))
}

impl Inbound for ShadowTlsInbound {
    fn socket_identity(&self) -> Option<SocketIdentity> {
        self.identity.clone()
    }

    fn attach(&self, cx: &Context<'_>, table: &Arc<DialTable>) -> Result<(), String> {
        let settings = &self.settings;
        let target = |options: &ShadowTLSHandshakeOptions| -> Result<Target, String> {
            let dialer = cx.dialer_of(&settings.tag, &options.dialer)?;
            dialer.set_table(table);
            Ok(Target {
                server: destination_of(options),
                dialer,
            })
        };
        let mut by_name = HashMap::new();
        // Version 1 relays before it has read a name.
        if settings.version > 1
            && let Some(entries) = &settings.options.handshake_for_server_name
        {
            for (name, options) in &entries.0 {
                by_name.insert(name.clone(), target(options)?);
            }
        }
        let _ = settings.targets.set(Targets {
            default: target(&settings.options.handshake)?,
            by_name,
        });
        Ok(())
    }

    fn start(
        &self,
        dispatcher: Arc<dyn Dispatch>,
        shard: &ShardInfo,
        sockets: &Handover,
    ) -> io::Result<()> {
        let mut binding = Binding::new(&self.id, self.listen, &self.socket, shard, sockets);
        let listener = binding.tcp_server(&format!("inbound/{TYPE}[{}]", self.settings.tag))?;
        binding.keep();
        self.tasks.spawn(accept(
            listener,
            Arc::clone(&self.settings),
            dispatcher,
            self.socket.clone(),
        ));
        Ok(())
    }

    fn close(&self) -> BoxFuture<'static, ()> {
        self.settings.closed.send_replace(true);
        self.tasks.close()
    }
}

async fn accept(
    listener: TcpListener,
    settings: Arc<Settings>,
    dispatcher: Arc<dyn Dispatch>,
    options: SocketOptions,
) {
    let name = Arc::from(format!("inbound/{TYPE}[{}]", settings.tag));
    listen::accept(listener, name, options, move |stream, source| {
        let (settings, dispatcher) = (Arc::clone(&settings), Arc::clone(&dispatcher));
        let source = unmap(source);
        async move {
            let Some(targets) = settings.targets.get() else {
                return;
            };
            let served = match settings.version {
                1 => v1(Box::new(stream), source, &settings, targets).await,
                2 => v2(Box::new(stream), source, &settings, targets).await,
                _ => v3(Box::new(stream), source, &settings, targets).await,
            };
            match served {
                Ok(Some((conn, user))) => {
                    if let Err(error) = route(conn, user, source, &settings, &dispatcher) {
                        error!(
                            "inbound/{TYPE}[{}]: process connection from {source}: {error}",
                            settings.tag
                        );
                    }
                }
                Ok(None) => {}
                Err(error) => ours_runtime::listen::refused(
                    &format!("inbound/{TYPE}[{}]", settings.tag),
                    source,
                    &error,
                ),
            }
        }
    })
    .await
}

fn route(
    conn: Io,
    user: Option<User>,
    source: SocketAddr,
    settings: &Settings,
    dispatcher: &Arc<dyn Dispatch>,
) -> io::Result<()> {
    let name = user
        .as_ref()
        .map(|user| Arc::clone(&user.name))
        .filter(|name| !name.is_empty());
    match &name {
        Some(user) => info!(
            "inbound/{TYPE}[{}]: [{user}] inbound connection from {source}",
            settings.tag
        ),
        None => info!(
            "inbound/{TYPE}[{}]: inbound connection from {source}",
            settings.tag
        ),
    }
    if !settings.detour.is_empty() {
        // The detour's inbound knows only its own users.
        let conn = match &user {
            Some(user) => user.access.stream(conn),
            None => conn,
        };
        return dispatcher.inject(&settings.detour, Stream::Boxed(conn), source);
    }
    // Without a detour the connection names no destination: a route to a `direct` outbound
    // that overrides the address is what gives it one.
    let destination = Destination::Socket(SocketAddr::new(Ipv4Addr::UNSPECIFIED.into(), 0));
    let mut metadata = Metadata::new(
        Arc::clone(&settings.tag),
        TYPE,
        Network::Tcp,
        source,
        destination,
    );
    if let Some(user) = user {
        metadata.set_user(name, user.access);
    }
    dispatcher.route_stream(Stream::Boxed(conn), metadata);
    Ok(())
}

fn context(error: io::Error, what: &str) -> io::Error {
    io::Error::new(error.kind(), format!("{what}: {error}"))
}

async fn dial(
    target: &Target,
    server: Option<Destination>,
    source: SocketAddr,
    settings: &Settings,
) -> io::Result<Io> {
    let server = server
        .or_else(|| target.server.clone())
        .ok_or_else(|| invalid("server handshake: no handshake server"))?;
    let metadata = Metadata::new(
        Arc::clone(&settings.tag),
        TYPE,
        Network::Tcp,
        source,
        server,
    );
    Ok(crate::into_io(
        target
            .dialer
            .stream(&metadata)
            .await
            .map_err(|error| context(error, "server handshake"))?,
    ))
}

/// Carries a connection that is not this protocol's to the real server and back, until either
/// side is done, [`RELAY_IDLE`] passes without a byte or the inbound closes. `from_server` and
/// `from_client` were read of each side already.
async fn relay(
    mut client: Io,
    from_server: &[u8],
    mut server: Io,
    from_client: &[u8],
    mut closed: tokio::sync::watch::Receiver<bool>,
) -> io::Result<()> {
    server.write_all(from_client).await?;
    client.write_all(from_server).await?;
    let moved = Arc::new(AtomicU64::new(0));
    let mut client = Counted(client, Arc::clone(&moved));
    let mut server = Counted(server, Arc::clone(&moved));
    let copy = tokio::io::copy_bidirectional(&mut client, &mut server);
    tokio::pin!(copy);
    let mut seen = 0;
    loop {
        tokio::select! {
            copied = &mut copy => return copied.map(|_| ()),
            _ = closed.wait_for(|closed| *closed) => return Ok(()),
            _ = tokio::time::sleep(RELAY_IDLE) => {
                let now = moved.load(Ordering::Relaxed);
                if now == seen {
                    return Ok(());
                }
                seen = now;
            }
        }
    }
}

/// A stream that adds what it reads to a count shared with the other side of a relay.
struct Counted(Io, Arc<AtomicU64>);

impl AsyncRead for Counted {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let before = buf.filled().len();
        let polled = Pin::new(&mut self.0).poll_read(cx, buf);
        self.1
            .fetch_add((buf.filled().len() - before) as u64, Ordering::Relaxed);
        polled
    }
}

impl AsyncWrite for Counted {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.0).poll_write(cx, buf)
    }
    fn poll_flush(
        mut self: Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_flush(cx)
    }
    fn poll_shutdown(
        mut self: Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_shutdown(cx)
    }
}

/// Gives a client that is not this protocol's to the handshake server, from its hello on.
async fn hand_over(
    client: Io,
    hello: &[u8],
    mut server: Io,
    from_client: Frames,
    settings: &Settings,
) -> Served {
    server.write_all(hello).await?;
    listen::handshake_done();
    relay(
        client,
        &[],
        server,
        &from_client.into_rest(),
        settings.closed.subscribe(),
    )
    .await
    .map(|()| None)
}

fn prefixed(conn: Io, read: Vec<u8>) -> Io {
    if read.is_empty() {
        conn
    } else {
        Box::new(Prefixed::new(read, Stream::Boxed(conn)))
    }
}

type Served = io::Result<Option<(Io, Option<User>)>>;

/// Version 1: the handshake is over, in each direction, with the record after the first
/// ChangeCipherSpec, which is TLS 1.2's Finished.
async fn v1(client: Io, source: SocketAddr, settings: &Settings, targets: &Targets) -> Served {
    let server = listen::handshake(dial(&targets.default, None, source, settings)).await?;
    let (mut client_read, mut client_write) = tokio::io::split(client);
    let (mut server_read, mut server_write) = tokio::io::split(server);
    let (mut from_client, mut from_server) = (Frames::default(), Frames::default());
    // Whether a ChangeCipherSpec was seen, and whether the direction is done.
    let (mut client_state, mut server_state) = ((false, false), (false, false));
    fn step(frame: &[u8], state: &mut (bool, bool)) -> io::Result<()> {
        if frame[0] != HANDSHAKE {
            if frame[0] != CHANGE_CIPHER_SPEC {
                return Err(invalid(format!("unexpected tls frame type: {}", frame[0])));
            }
            if !state.0 {
                state.0 = true;
                return Ok(());
            }
        }
        state.1 = state.0;
        Ok(())
    }
    listen::handshake(async {
        while !(client_state.1 && server_state.1) {
            tokio::select! {
                frame = from_client.next(&mut client_read), if !client_state.1 => {
                    let frame = frame?;
                    server_write.write_all(&frame).await?;
                    step(&frame, &mut client_state)?;
                }
                frame = from_server.next(&mut server_read), if !server_state.1 => {
                    let frame = frame?;
                    client_write.write_all(&frame).await?;
                    step(&frame, &mut server_state)?;
                }
            }
        }
        Ok(())
    })
    .await?;
    listen::handshake_done();
    Ok(Some((
        prefixed(client_read.unsplit(client_write), from_client.into_rest()),
        None,
    )))
}

async fn v2(mut client: Io, source: SocketAddr, settings: &Settings, targets: &Targets) -> Served {
    let mut from_client = Frames::default();
    let hello = listen::handshake(from_client.next(&mut client))
        .await
        .map_err(|error| context(error, "read client handshake"))?;
    let target = server_name(&hello)
        .ok()
        .and_then(|name| targets.by_name.get(&name))
        .unwrap_or(&targets.default);
    let mut server = listen::handshake(dial(target, None, source, settings)).await?;
    server.write_all(&hello).await?;
    let mut relayed = Relayed::new(&settings.password);
    let mut unproven = 0;
    let mut closed = settings.closed.subscribe();
    let request = {
        let (mut client_read, mut client_write) = tokio::io::split(&mut client);
        let (mut server_read, mut server_write) = tokio::io::split(&mut server);
        let mut chunk = vec![0u8; 16 * 1024];
        let mut answered = false;
        loop {
            let timed = !answered;
            let turn = async {
                tokio::select! {
                    read = server_read.read(&mut chunk) => {
                        let read = read?;
                        if read == 0 {
                            // The client sees its server close, as it would without this one
                            // between them.
                            return Ok(Some(None));
                        }
                        answered = true;
                        relayed.write(&chunk[..read]);
                        client_write.write_all(&chunk[..read]).await?;
                    }
                    frame = from_client.next(&mut client_read) => {
                        let frame = frame?;
                        if frame[0] == APPLICATION_DATA {
                            let data = &frame[HEADER..];
                            if data.len() >= 8 && relayed.matches(&data[..8]) {
                                loop {
                                    let owed = relayed.owed(&data[..8]).min(chunk.len());
                                    if owed == 0 {
                                        break;
                                    }
                                    let read = server_read.read(&mut chunk[..owed]).await?;
                                    if read == 0 {
                                        return Err(io::ErrorKind::UnexpectedEof.into());
                                    }
                                    relayed.write(&chunk[..read]);
                                    client_write.write_all(&chunk[..read]).await?;
                                }
                                return Ok(Some(Some(data[8..].to_vec())));
                            }
                            unproven += 1;
                        }
                        server_write.write_all(&frame).await?;
                        if unproven > FALLBACK_AFTER {
                            return Ok(Some(None));
                        }
                    }
                }
                Ok::<_, io::Error>(None)
            };
            // Timed as a handshake until the handshake server answers, as a client of it would
            // be; from then on a browser that keeps its connection quiet is any server's client,
            // let go only once idle as a relay is.
            let turn = if !timed {
                tokio::select! {
                    turn = tokio::time::timeout(RELAY_IDLE, turn) => turn.unwrap_or_else(|_| {
                        Err(io::Error::new(io::ErrorKind::TimedOut, "idle before proving itself"))
                    }),
                    _ = closed.wait_for(|closed| *closed) => return Ok(None),
                }
            } else {
                listen::handshake(turn).await
            };
            if let Some(request) = turn? {
                break request;
            }
            if timed && answered {
                listen::handshake_done();
            }
        }
    };
    listen::handshake_done();
    match request {
        Some(request) => Ok(Some((
            Box::new(ShadowStream::new(client, from_client.into_rest(), request)),
            None,
        ))),
        None => {
            warn!(
                "inbound/{TYPE}[{}]: fallback connection from {source}",
                settings.tag
            );
            relay(
                client,
                &[],
                server,
                &from_client.into_rest(),
                settings.closed.subscribe(),
            )
            .await
            .map(|()| None)
        }
    }
}

async fn v3(mut client: Io, source: SocketAddr, settings: &Settings, targets: &Targets) -> Served {
    let mut from_client = Frames::default();
    let hello = listen::handshake(from_client.next(&mut client))
        .await
        .map_err(|error| context(error, "read client handshake"))?;
    // A hello without a name is not a client's: a real server would answer it, so the default
    // handshake server does.
    let Ok(name) = server_name(&hello) else {
        let server = listen::handshake(dial(&targets.default, None, source, settings)).await?;
        return hand_over(client, &hello, server, from_client, settings).await;
    };
    let custom = targets.by_name.get(&name);
    let target = custom.unwrap_or(&targets.default);
    // With a wildcard the client's own name is the server to shake hands with.
    let named = (custom.is_none() && settings.wildcard != WildcardSNI::Off)
        .then(|| Destination::Domain(Arc::from(name.as_str()), 443));

    let passwords: Vec<String> = settings
        .users
        .iter()
        .map(|user| user.password.clone())
        .collect();
    let user = match verify_client_hello(&hello, &passwords) {
        Ok(index) => &settings.users[index],
        Err(error) => {
            warn!(
                "inbound/{TYPE}[{}]: client hello verify failed: {error}",
                settings.tag
            );
            let server = match settings.wildcard == WildcardSNI::All || custom.is_some() {
                true => listen::handshake(dial(target, named, source, settings)).await?,
                false => listen::handshake(dial(&targets.default, None, source, settings)).await?,
            };
            return hand_over(client, &hello, server, from_client, settings).await;
        }
    };
    let password = &user.password;

    let mut server = listen::handshake(dial(target, named, source, settings)).await?;
    server
        .write_all(&hello)
        .await
        .map_err(|error| context(error, "write client handshake"))?;
    let mut from_server = Frames::default();
    let server_hello = listen::handshake(from_server.next(&mut server))
        .await
        .map_err(|error| context(error, "read server handshake"))?;
    client
        .write_all(&server_hello)
        .await
        .map_err(|error| context(error, "write server handshake"))?;
    let random = match server_random(&server_hello) {
        Some(random) if !settings.strict_mode || selects_tls13(&server_hello) => random,
        random => {
            let why = if random.is_some() {
                "TLS 1.3 is not supported"
            } else {
                "server random extract failed"
            };
            warn!(
                "inbound/{TYPE}[{}]: {why}, will copy bidirectional",
                settings.tag
            );
            listen::handshake_done();
            return relay(
                client,
                &from_server.into_rest(),
                server,
                &from_client.into_rest(),
                settings.closed.subscribe(),
            )
            .await
            .map(|()| None);
        }
    };

    let mut hmac_write = hmac(password);
    hmac_write.update(&random);
    let write_key = kdf(password, &random);
    let (hmac_add, hmac_client) = chains(password, &random, false);
    let (first, hmac_verify) = listen::handshake(async {
        let (mut client_read, mut client_write) = tokio::io::split(&mut client);
        let (mut server_read, mut server_write) = tokio::io::split(&mut server);
        let proven = loop {
            tokio::select! {
                frame = from_client.next(&mut client_read) => {
                    let frame = frame.map_err(|error| context(error, "handshake relay: read client record"))?;
                    if frame[0] == APPLICATION_DATA && frame.len() > HEADER + HMAC {
                        let mut verify = hmac_client.clone();
                        verify.update(&frame[HEADER + HMAC..]);
                        if bool::from(sum::<HMAC>(&verify).ct_eq(&frame[HEADER..HEADER + HMAC])) {
                            verify.update(&frame[HEADER..HEADER + HMAC]);
                            break (frame[HEADER + HMAC..].to_vec(), verify);
                        }
                    }
                    server_write.write_all(&frame).await.map_err(|error| context(error, "handshake relay: write client frame"))?;
                }
                frame = from_server.next(&mut server_read) => {
                    let mut frame = frame.map_err(|error| context(error, "handshake relay: read server record"))?;
                    if frame[0] == APPLICATION_DATA {
                        sign_server_record(&mut frame, &write_key, &mut hmac_write).map_err(|error| context(error, "handshake relay: sign server record"))?;
                    }
                    client_write.write_all(&frame).await.map_err(|error| context(error, "handshake relay: write server frame"))?;
                }
            }
        };
        Ok(proven)
    })
    .await?;
    listen::handshake_done();
    drop(server);
    let conn = VerifiedStream::new(
        client,
        from_client.into_rest(),
        first,
        hmac_add,
        hmac_verify,
        None,
    );
    Ok(Some((Box::new(conn), Some(user.clone()))))
}

/// Hides the handshake server's application data record from the client's TLS and signs it.
fn sign_server_record(frame: &mut Vec<u8>, key: &[u8], hmac: &mut HmacSha1) -> io::Result<()> {
    let length = u16::try_from(frame.len() - HEADER + HMAC)
        .map_err(|_| invalid("server record too long to sign"))?;
    xor(&mut frame[HEADER..], key);
    hmac.update(&frame[HEADER..]);
    frame[3..HEADER].copy_from_slice(&length.to_be_bytes());
    frame.splice(HEADER..HEADER, sum::<HMAC>(hmac));
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A stranger relay over in-memory pipes: the client's and the server's far ends.
    fn relayed(
        closed: tokio::sync::watch::Receiver<bool>,
    ) -> (
        tokio::io::DuplexStream,
        tokio::io::DuplexStream,
        tokio::task::JoinHandle<io::Result<()>>,
    ) {
        let (client, client_far) = tokio::io::duplex(64);
        let (server, server_far) = tokio::io::duplex(64);
        let task =
            ours_api::task::spawn(relay(Box::new(client), &[], Box::new(server), &[], closed));
        (client_far, server_far, task)
    }

    #[tokio::test(start_paused = true)]
    async fn a_stranger_is_let_go_once_idle() {
        let (_closing, closed) = tokio::sync::watch::channel(false);
        let (mut client, mut server, task) = relayed(closed);
        tokio::time::sleep(RELAY_IDLE / 2).await;
        client.write_all(b"ping").await.unwrap();
        let mut got = [0; 4];
        server.read_exact(&mut got).await.unwrap();
        tokio::time::sleep(RELAY_IDLE).await;
        assert!(
            !task.is_finished(),
            "ended though it moved bytes within the idle time"
        );
        tokio::time::sleep(RELAY_IDLE * 2).await;
        assert!(
            task.is_finished(),
            "still relaying after idling past the limit"
        );
    }

    /// Bytes read of a side before the relay go on to the other one, not back.
    #[tokio::test]
    async fn what_was_read_goes_to_the_other_side() {
        let (_closing, closed) = tokio::sync::watch::channel(false);
        let (client, mut client_far) = tokio::io::duplex(64);
        let (server, mut server_far) = tokio::io::duplex(64);
        ours_api::task::spawn(async move {
            relay(
                Box::new(client),
                b"answer",
                Box::new(server),
                b"request",
                closed,
            )
            .await
        });
        let (mut to_client, mut to_server) = ([0; 6], [0; 7]);
        tokio::time::timeout(Duration::from_secs(5), async {
            client_far.read_exact(&mut to_client).await.unwrap();
            server_far.read_exact(&mut to_server).await.unwrap();
        })
        .await
        .expect("bytes read before the relay did not reach the other side");
        assert_eq!((&to_client, &to_server), (b"answer", b"request"));
    }

    #[tokio::test]
    async fn closing_the_inbound_ends_its_strangers() {
        let (closing, closed) = tokio::sync::watch::channel(false);
        let (_client, _server, task) = relayed(closed);
        closing.send_replace(true);
        tokio::time::timeout(Duration::from_secs(5), task)
            .await
            .expect("the relay outlived the inbound")
            .unwrap()
            .unwrap();
    }

    fn record(length: usize) -> Vec<u8> {
        let mut frame = vec![APPLICATION_DATA, 3, 3];
        frame.extend_from_slice(&(length as u16).to_be_bytes());
        frame.resize(HEADER + length, 0xaa);
        frame
    }

    /// The handshake server is reached over the network, so its records are not trusted: one
    /// too long to carry the HMAC is an error, not a wrapped length.
    #[test]
    fn a_server_record_too_long_for_the_hmac_is_an_error() {
        let key = kdf("password", &[1; 32]);
        let mut frame = record(usize::from(u16::MAX) - HMAC);
        sign_server_record(&mut frame, &key, &mut hmac("password")).unwrap();
        assert_eq!(
            usize::from(u16::from_be_bytes([frame[3], frame[4]])),
            frame.len() - HEADER
        );
        for length in [usize::from(u16::MAX) - HMAC + 1, usize::from(u16::MAX)] {
            let mut frame = record(length);
            assert!(
                sign_server_record(&mut frame, &key, &mut hmac("password")).is_err(),
                "{length}"
            );
        }
    }

    /// The handshake server: each connection to it is handed to the test.
    struct Site(tokio::sync::mpsc::UnboundedSender<tokio::io::DuplexStream>);

    impl ours_api::udp::UdpDialer for Site {
        fn addresses<'a>(
            &'a self,
            _: &'a Metadata,
        ) -> BoxFuture<'a, io::Result<(Vec<std::net::IpAddr>, u16, bool)>> {
            unimplemented!()
        }
        fn udp_socket(
            &self,
            _: SocketAddr,
        ) -> BoxFuture<'_, io::Result<(tokio::net::UdpSocket, bool)>> {
            unimplemented!()
        }
        fn packet<'a>(
            &'a self,
            _: &'a Metadata,
        ) -> BoxFuture<'a, io::Result<Box<dyn ours_api::PacketConn>>> {
            unimplemented!()
        }
    }

    impl Dialer for Site {
        fn stream<'a>(&'a self, _: &'a Metadata) -> BoxFuture<'a, io::Result<Stream>> {
            let (near, far) = tokio::io::duplex(1 << 16);
            self.0.send(far).unwrap();
            Box::pin(async { Ok(Stream::Boxed(Box::new(near))) })
        }
        fn host_cell(&self) -> &ours_api::host::HostCell {
            unimplemented!()
        }
        fn set_table(&self, _: &Arc<DialTable>) {}
    }

    /// A connection to an inbound of `version`: the client's end, the handshake server's once it
    /// is dialled, and what the inbound makes of the client.
    fn serve(
        version: i64,
    ) -> (
        tokio::io::DuplexStream,
        tokio::sync::mpsc::UnboundedReceiver<tokio::io::DuplexStream>,
        tokio::task::JoinHandle<Served>,
    ) {
        let (dialled, sites) = tokio::sync::mpsc::unbounded_channel();
        let (server, client) = tokio::io::duplex(1 << 16);
        let settings = Settings {
            tag: "in".into(),
            version,
            password: "secret".into(),
            users: vec![User {
                name: "alice".into(),
                password: "secret".into(),
                access: Access::default(),
            }],
            strict_mode: true,
            wildcard: WildcardSNI::Off,
            detour: String::new(),
            options: ShadowTLSInboundOptions::default(),
            targets: OnceLock::new(),
            closed: tokio::sync::watch::Sender::new(false),
        };
        let targets = Targets {
            default: Target {
                server: Some(Destination::Domain("site.test".into(), 443)),
                dialer: Arc::new(Site(dialled)),
            },
            by_name: HashMap::new(),
        };
        let source = "192.0.2.1:1".parse().unwrap();
        let served = ours_api::task::spawn(async move {
            match version {
                2 => v2(Box::new(server), source, &settings, &targets).await,
                _ => v3(Box::new(server), source, &settings, &targets).await,
            }
        });
        (client, sites, served)
    }

    /// A ClientHello signed with `password`.
    fn hello(password: &str) -> Vec<u8> {
        let mut message = vec![1, 0, 0, 73, 3, 3];
        message.extend_from_slice(&[7; 32]);
        message.push(32);
        message.extend_from_slice(&[0; 32]);
        message.extend_from_slice(&[0, 2, 0x13, 0x01, 1, 0]);
        let mut session_id = [0; 32];
        crate::frame::sign_client_hello(password, &message, &mut session_id);
        message[39..71].copy_from_slice(&session_id);
        [&[HANDSHAKE, 3, 1, 0, message.len() as u8][..], &message].concat()
    }

    /// The TLS 1.3 ServerHello of random `[3; 32]`.
    fn answer() -> Vec<u8> {
        let mut frame = vec![HANDSHAKE, 3, 3, 0, 50, 2, 0, 0, 46, 3, 3];
        frame.extend_from_slice(&[3; 32]);
        frame.extend_from_slice(&[0, 0x13, 0x01, 0, 0, 6, 0, 43, 0, 2, 3, 4]);
        frame[4] = (frame.len() - HEADER) as u8;
        frame
    }

    async fn expect(stream: &mut tokio::io::DuplexStream, bytes: &[u8], what: &str) {
        let mut read = vec![0; bytes.len()];
        tokio::time::timeout(Duration::from_secs(5), stream.read_exact(&mut read))
            .await
            .unwrap_or_else(|_| panic!("{what}: nothing came"))
            .unwrap();
        assert!(read == bytes, "{what}: {read:02x?}");
    }

    /// Whoever cannot sign gets the handshake server, byte for byte: a hello of no user, and
    /// after a user's hello, data that its chain does not sign.
    #[tokio::test]
    async fn a_version_3_client_is_taken_only_by_its_signatures() {
        let (mut client, mut sites, served) = serve(3);
        let stranger = hello("guess");
        client.write_all(&stranger).await.unwrap();
        let mut site = sites.recv().await.unwrap();
        expect(&mut site, &stranger, "a stranger's hello").await;
        site.write_all(&answer()).await.unwrap();
        expect(&mut client, &answer(), "the site's answer").await;
        client.write_all(b"anything").await.unwrap();
        expect(&mut site, b"anything", "a stranger's data").await;
        drop((client, site));
        assert!(served.await.unwrap().unwrap().is_none());

        let (mut client, mut sites, served) = serve(3);
        let hello_of_alice = hello("secret");
        client.write_all(&hello_of_alice).await.unwrap();
        let mut site = sites.recv().await.unwrap();
        expect(&mut site, &hello_of_alice, "a user's hello").await;
        site.write_all(&answer()).await.unwrap();
        expect(&mut client, &answer(), "the site's answer").await;
        let signed = |password: &str| {
            let (mut chain, _) = chains(password, &[3; 32], true);
            chain.update(b"data");
            let mut frame = vec![APPLICATION_DATA, 3, 3, 0, 8];
            frame.extend_from_slice(&sum::<HMAC>(&chain));
            frame.extend_from_slice(b"data");
            frame
        };
        client.write_all(&signed("guess")).await.unwrap();
        expect(&mut site, &signed("guess"), "data nobody signed").await;
        client.write_all(&signed("secret")).await.unwrap();
        let (mut conn, user) = served.await.unwrap().unwrap().expect("a user's data");
        assert_eq!(&*user.unwrap().name, "alice");
        let mut data = [0; 4];
        conn.read_exact(&mut data).await.unwrap();
        assert_eq!(&data, b"data");
        assert_eq!(site.read(&mut data).await.unwrap(), 0, "the site is left");
    }

    /// A version 2 client proves itself by the hash of what it was sent: other data goes to the
    /// handshake server, and after a few such records so does the connection.
    #[tokio::test]
    async fn a_version_2_client_is_taken_only_by_its_proof() {
        let record = |data: &[u8]| {
            let length = (data.len() as u16).to_be_bytes();
            [&[APPLICATION_DATA, 3, 3][..], &length, data].concat()
        };
        for proven in [true, false] {
            let (mut client, mut sites, served) = serve(2);
            let hello = hello("any");
            client.write_all(&hello).await.unwrap();
            let mut site = sites.recv().await.unwrap();
            expect(&mut site, &hello, "the hello").await;
            site.write_all(&answer()).await.unwrap();
            expect(&mut client, &answer(), "the site's answer").await;
            let mut proof = hmac("secret");
            proof.update(&answer());
            let mut data = sum::<8>(&proof).to_vec();
            data.extend_from_slice(b"request");
            if proven {
                client.write_all(&record(&data)).await.unwrap();
                let (mut conn, _) = served.await.unwrap().unwrap().expect("a proven client");
                let mut request = [0; 7];
                conn.read_exact(&mut request).await.unwrap();
                assert_eq!(&request, b"request");
                continue;
            }
            data[0] ^= 1;
            for _ in 0..FALLBACK_AFTER + 1 {
                client.write_all(&record(&data)).await.unwrap();
                expect(&mut site, &record(&data), "an unproven record").await;
            }
            client.write_all(b"not even TLS").await.unwrap();
            expect(&mut site, b"not even TLS", "a stranger's bytes").await;
            drop((client, site));
            assert!(served.await.unwrap().unwrap().is_none());
        }
    }
}
