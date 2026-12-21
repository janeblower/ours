//! The `anytls` inbound (`protocol/anytls/inbound.go` in sing-box 1.14.4 over
//! `sing-anytls/service.go`): TLS when configured, a password's hash, then a session.

use std::collections::HashMap;
use std::io;
use std::net::{Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use crate::options::AnyTLSInboundOptions;
use arc_swap::ArcSwap;
use ours_api::component::{ComponentId, ComponentKind};
use ours_api::dispatch::UDP_TIMEOUT;
use ours_api::session::unmap;
use ours_api::shard::Handover;
use ours_api::tls::TlsServer;
use ours_api::{
    BoxFuture, Destination, Dispatch, Inbound, Metadata, Network, ShardInfo, SocketIdentity, Stream,
};
use ours_net_sys::SocketOptions;
use ours_runtime::listen::{self, Binding, Tasks};
use ours_uot as uot;
use ours_wire::addr::Variant;
use sha2::{Digest, Sha256};
use tokio::io::AsyncReadExt;
use tokio::net::{TcpListener, TcpStream};
use tracing::{error, info};

use crate::HANDSHAKE_TIMEOUT;
use crate::padding::{DEFAULT_SCHEME, Padding};
use crate::session::Session;

const TYPE: &str = "anytls";

/// Names by the SHA-256 of the password; a later user with the same password takes it over, as
/// in the reference's map.
type Users = ours_proto::users::Users<[u8; 32], Arc<str>>;

fn users_of(options: &AnyTLSInboundOptions) -> HashMap<[u8; 32], Arc<str>> {
    options
        .users
        .iter()
        .map(|user| {
            let mut key = [0u8; 32];
            key.copy_from_slice(&Sha256::digest(user.password.as_bytes()));
            (key, Arc::from(user.name.as_str()))
        })
        .collect()
}

pub struct AnyTlsInbound {
    id: ComponentId,
    tag: Arc<str>,
    listen: SocketAddr,
    socket: SocketOptions,
    identity: Option<SocketIdentity>,
    users: Users,
    tls: Option<Arc<dyn TlsServer>>,
    padding: Arc<ArcSwap<Padding>>,
    udp_timeout: Duration,
    detour: String,
    exposed: bool,
    clock: ours_clock::Clock,
    tasks: Tasks,
}

pub fn build(
    tag: &str,
    options: &AnyTLSInboundOptions,
    blocks: &ours_api::config::Blocks,
    services: &ours_api::Services,
) -> Result<Arc<dyn Inbound>, String> {
    let listen = &options.listen;
    let tls_block = ours_tls_options::block::inbound(blocks, &options.tls)?;
    let address = match &listen.listen {
        Some(addr) => addr.0.to_std().ok_or("listen: invalid address")?,
        None => Ipv6Addr::UNSPECIFIED.into(),
    };
    let listen_at = SocketAddr::new(address, listen.listen_port);
    let exposed = tls_block.is_some_and(|tls| ours_proto::decoy::exposed(listen_at, tls, false));
    let tls = match tls_block.filter(|tls| tls.enabled) {
        Some(tls) => {
            let mut tls = tls.clone();
            ours_proto::decoy::offer_alpn(&mut tls, false);
            Some(ours_tls_options::Tls::of(services)?.server(&tls)?)
        }
        None => None,
    };
    let scheme = match options.padding_scheme.0.is_empty() {
        true => DEFAULT_SCHEME.to_string(),
        false => options.padding_scheme.0.join("\n"),
    };
    let padding = Padding::new(scheme.as_bytes()).ok_or("incorrect padding scheme format")?;
    let duration = |value: &ours_codec::types::Duration| {
        u64::try_from(value.as_nanos())
            .ok()
            .filter(|&nanos| nanos > 0)
            .map(Duration::from_nanos)
    };
    Ok(Arc::new(AnyTlsInbound {
        id: ComponentId::new(ComponentKind::Inbound, tag),
        tag: tag.into(),
        listen: listen_at,
        socket: listen.socket_options(services)?,
        identity: listen.socket_identity(),
        users: Users::new(users_of(options)),
        tls,
        padding: Arc::new(ArcSwap::from_pointee(padding)),
        udp_timeout: duration(&listen.udp_timeout.0).unwrap_or(UDP_TIMEOUT),
        detour: listen.detour.clone(),
        exposed,
        clock: ours_config::options::clock(services),
        tasks: Tasks::default(),
    }))
}

impl Inbound for AnyTlsInbound {
    fn socket_identity(&self) -> Option<SocketIdentity> {
        self.identity.clone()
    }

    fn start(
        &self,
        dispatcher: Arc<dyn Dispatch>,
        shard: &ShardInfo,
        sockets: &Handover,
    ) -> io::Result<()> {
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
        let shared = Arc::new(Shared {
            tag: Arc::clone(&self.tag),
            users: self.users.clone(),
            tls: self.tls.clone(),
            padding: Arc::clone(&self.padding),
            udp_timeout: self.udp_timeout,
            dispatcher: ours_api::detour::detour(dispatcher, &self.detour),
            options: self.socket.clone(),
            clock: self.clock.clone(),
        });
        binding.keep();
        self.tasks.spawn(accept(listener, shared));
        Ok(())
    }

    /// Users change without touching the sockets: connections opened after the reload check the
    /// new list, the sessions running keep the user they authenticated as.
    fn hot_changed(&self, blocks: &ours_api::config::Blocks) {
        if let Ok(options) = blocks.protocol::<AnyTLSInboundOptions>() {
            self.users.replace(users_of(options));
        }
    }

    fn close(&self) -> BoxFuture<'static, ()> {
        if let Some(tls) = &self.tls {
            tls.stop();
        }
        self.tasks.close()
    }
}

struct Shared {
    tag: Arc<str>,
    users: Users,
    tls: Option<Arc<dyn TlsServer>>,
    padding: Arc<ArcSwap<Padding>>,
    udp_timeout: Duration,
    dispatcher: Arc<dyn Dispatch>,
    options: SocketOptions,
    clock: ours_clock::Clock,
}

async fn accept(listener: TcpListener, shared: Arc<Shared>) {
    let name = Arc::from(format!("inbound/{TYPE}[{}]", shared.tag));
    let options = shared.options.clone();
    listen::accept(listener, name, options, move |stream, source| {
        let shared = Arc::clone(&shared);
        let source = unmap(source);
        info!(
            "inbound/{TYPE}[{}]: inbound connection from {source}",
            shared.tag
        );
        async move {
            match authenticate(stream, &shared).await {
                Ok((conn, user)) => {
                    listen::handshake_done();
                    serve(Box::new(conn), user, source, shared)
                }
                Err(Refused { error, conn }) => {
                    ours_runtime::listen::refused(
                        &format!("inbound/{TYPE}[{}]", shared.tag),
                        source,
                        &error,
                    );
                    if let Some((conn, read, alpn)) = conn {
                        ours_proto::decoy::answer(conn, read, &alpn, &shared.clock).await;
                    }
                }
            }
        }
    })
    .await
}

/// Why a connection was refused; past TLS, the connection too, with what was read of it and
/// the ALPN TLS agreed on, for the answer a web server would give.
struct Refused {
    error: io::Error,
    conn: Option<(Stream, Vec<u8>, String)>,
}

/// A step of the handshake, in the time the listener and AnyTLS leave it.
async fn within<T>(
    deadline: tokio::time::Instant,
    step: impl std::future::Future<Output = io::Result<T>>,
) -> io::Result<T> {
    let step = async {
        tokio::time::timeout_at(deadline, step)
            .await
            .unwrap_or_else(|_| {
                Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "handshake timed out",
                ))
            })
    };
    listen::handshake(step).await
}

/// The connection past TLS, the password and its padding, with the user's name.
async fn authenticate(tcp: TcpStream, shared: &Shared) -> Result<(Stream, Arc<str>), Refused> {
    let deadline = tokio::time::Instant::now() + HANDSHAKE_TIMEOUT;
    let (mut conn, alpn) = match &shared.tls {
        None => (Stream::Tcp(tcp), String::new()),
        Some(tls) => {
            let accepted = within(deadline, tls.accept_tcp(tcp, true))
                .await
                .map_err(|error| Refused { error, conn: None })?;
            (accepted.stream, accepted.alpn)
        }
    };
    let mut read = Vec::new();
    match within(deadline, read_user(&mut conn, shared, &mut read)).await {
        Ok(user) => Ok((conn, user)),
        Err(error) => Err(Refused {
            error,
            conn: Some((conn, read, alpn)),
        }),
    }
}

/// The user the password names; what the first read took is left in `read`.
async fn read_user<S: tokio::io::AsyncRead + Unpin>(
    conn: &mut S,
    shared: &Shared,
    read: &mut Vec<u8>,
) -> io::Result<Arc<str>> {
    // As sing-anytls: the password comes in the first read, or the connection is no client's.
    let mut password = [0u8; 32];
    let size = conn.read(&mut password).await?;
    read.extend_from_slice(&password[..size]);
    if size < password.len() {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "fallback disabled: bad request size",
        ));
    }
    // The reference would hand the connection to a fallback here, and sing-box configures none.
    let user = shared.users.get(&password).ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::PermissionDenied,
            "fallback disabled: unknown user password",
        )
    })?;
    let padding = usize::from(conn.read_u16().await?);
    let mut waste = vec![0; padding];
    conn.read_exact(&mut waste).await?;
    Ok(user)
}

fn serve(
    conn: Box<dyn ours_api::stream::AsyncStream>,
    user: Arc<str>,
    source: SocketAddr,
    shared: Arc<Shared>,
) {
    let padding = Arc::clone(&shared.padding);
    Session::server(conn, padding, move |stream| {
        let (shared, user) = (Arc::clone(&shared), Arc::clone(&user));
        ours_api::task::spawn_isolated(async move {
            if let Err(error) = route(stream, user, source, &shared).await {
                error!(
                    "inbound/{TYPE}[{}]: stream from {source}: {error}",
                    shared.tag
                );
            }
        });
    });
}

async fn route(
    mut stream: crate::session::Stream,
    user: Arc<str>,
    source: SocketAddr,
    shared: &Shared,
) -> io::Result<()> {
    let read = Destination::read_from(Variant::SING, &mut stream, io::Error::from);
    let destination = tokio::time::timeout(HANDSHAKE_TIMEOUT, read).await??;
    // The reference acknowledges once the outbound connected and reports its failure in the
    // acknowledgement. Routing here owns the stream by then, and a client only waits for the
    // acknowledgement to keep the session, so it is given at once; a failure closes the stream.
    stream.acknowledge();
    match user.is_empty() {
        true => info!(
            "inbound/{TYPE}[{}]: inbound connection to {destination}",
            shared.tag
        ),
        false => info!(
            "inbound/{TYPE}[{}]: [{user}] inbound connection to {destination}",
            shared.tag
        ),
    }
    let mut metadata = Metadata::new(
        Arc::clone(&shared.tag),
        TYPE,
        Network::Tcp,
        source,
        destination,
    );
    if !user.is_empty() {
        metadata.learn().user = Some(user);
    }
    let stream = Stream::Spliced(Box::new(stream));
    let Some(version) = uot::version_of(&metadata.destination) else {
        shared.dispatcher.route_stream(stream, metadata);
        return Ok(());
    };
    let mut conn = tokio::time::timeout(
        shared.udp_timeout,
        uot::PacketStream::server(stream, version),
    )
    .await??;
    metadata.network = Network::Udp;
    metadata.destination =
        tokio::time::timeout(shared.udp_timeout, conn.first_destination()).await??;
    shared
        .dispatcher
        .route_packet(Box::new(conn), metadata, shared.udp_timeout);
    Ok(())
}
