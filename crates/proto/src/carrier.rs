//! What the protocols that run over TLS and a transport (VLESS, Trojan) share: on the inbound,
//! the listener, TLS and the transport's session around the protocol, and the fallback for what
//! is not it; on the outbound, the connection to the server.

use std::future::Future;
use std::io;
use std::net::SocketAddr;
use std::sync::Arc;

use ours_api::component::ComponentId;
use ours_api::dial::Dialer;
use ours_api::session::unmap;
use ours_api::shard::Handover;
use ours_api::tls::{Accepted, TlsClient, TlsServer};
use ours_api::{Destination, Dispatch, Metadata, Network, ShardInfo, Stream};
use ours_net_sys::SocketOptions;
use ours_runtime::listen::{self, Binding, Tasks};
use ours_transport_api::{ClientTransport, ServerTransport};
use tracing::info;

use crate::fallback::Target;

/// What a fallback needs of a connection: who it is from, where it came to, and what TLS
/// learned of it.
#[derive(Clone)]
pub struct Peer {
    pub source: SocketAddr,
    pub local: SocketAddr,
    pub server_name: String,
    pub alpn: String,
}

impl Peer {
    pub fn new(source: SocketAddr, local: SocketAddr) -> Peer {
        Peer {
            source,
            local,
            server_name: String::new(),
            alpn: String::new(),
        }
    }

    /// Takes what TLS learned of the connection, and gives the stream TLS carries.
    pub fn accepted(&mut self, accepted: Accepted) -> Stream {
        self.server_name = accepted.server_name;
        self.alpn = accepted.alpn;
        accepted.stream
    }
}

/// The part of an inbound that is not its protocol.
pub struct Front {
    pub id: ComponentId,
    pub tag: Arc<str>,
    pub kind: &'static str,
    /// `inbound/<kind>[<tag>]`, what its lines start with.
    pub name: Arc<str>,
    /// Where a connection that is not a socket is taken to have come to.
    pub listen: SocketAddr,
    pub socket: SocketOptions,
    /// Whether TLS answers probes with the built-in imitation only, which is worth a warning.
    pub exposed: bool,
    pub transport: Option<Arc<dyn ServerTransport>>,
    /// A TLS connection that agreed on no ALPN is closed before the transport sees it.
    pub enforce_alpn: bool,
    /// What dates the answer to a connection that is refused.
    pub clock: ours_clock::Clock,
    pub tasks: Tasks,
}

impl Front {
    pub fn new(
        kind: &'static str,
        tag: &str,
        listen: SocketAddr,
        socket: SocketOptions,
        clock: ours_clock::Clock,
    ) -> Front {
        Front {
            id: ComponentId::new(ours_api::component::ComponentKind::Inbound, tag),
            tag: tag.into(),
            kind,
            name: Arc::from(format!("inbound/{kind}[{tag}]")),
            listen,
            socket,
            exposed: false,
            transport: None,
            enforce_alpn: false,
            clock,
            tasks: Tasks::default(),
        }
    }

    /// Opens the TCP listener of one shard and serves each connection it accepts with `serve`.
    /// The first shard says where it listens and starts `tls` watching its files.
    pub fn start<S, F>(
        &self,
        tls: Option<&Arc<dyn TlsServer>>,
        shard: &ShardInfo,
        sockets: &Handover,
        serve: S,
    ) -> io::Result<()>
    where
        S: Fn(Stream, SocketAddr) -> F + Send + Sync + 'static,
        F: Future<Output = io::Result<()>> + Send + 'static,
    {
        let mut binding = Binding::new(&self.id, self.listen, &self.socket, shard, sockets);
        let listener = binding.tcp()?;
        if shard.index == 0 {
            info!(
                "{}: tcp server started at {}",
                self.name,
                listener.local_addr()?
            );
            if self.exposed {
                crate::decoy::warn_exposed(&self.name, self.listen);
            }
            if let Some(tls) = tls {
                Arc::clone(tls).watch();
            }
        }
        binding.keep();
        let name = Arc::clone(&self.name);
        let accept = listen::accept(
            listener,
            Arc::clone(&name),
            self.socket.clone(),
            move |stream, source| {
                let source = unmap(source);
                refusing(
                    Arc::clone(&name),
                    source,
                    serve(Stream::Tcp(stream), source),
                )
            },
        );
        self.tasks.spawn(accept);
        Ok(())
    }

    /// Serves a connection another inbound hands over.
    pub fn inject(
        &self,
        source: SocketAddr,
        serve: impl Future<Output = io::Result<()>> + Send + 'static,
    ) {
        listen::serve_injected(&self.socket, self.refusing(source, serve));
    }

    /// `serve`, with its error logged as a refused connection.
    pub fn refusing(
        &self,
        source: SocketAddr,
        serve: impl Future<Output = io::Result<()>> + Send + 'static,
    ) -> impl Future<Output = ()> + Send + 'static {
        refusing(Arc::clone(&self.name), source, serve)
    }

    /// Runs `protocol` on `stream`, or, under a transport, on each stream of the session the
    /// transport carries in it.
    pub async fn carry<P, F>(&self, stream: Stream, peer: Peer, protocol: P) -> io::Result<()>
    where
        P: Fn(Stream, Peer) -> F,
        F: Future<Output = io::Result<()>> + Send + 'static,
    {
        if self.enforce_alpn && peer.alpn.is_empty() {
            crate::decoy::close(stream).await;
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "gRPC: no ALPN agreed",
            ));
        }
        let Some(transport) = &self.transport else {
            return protocol(stream, peer).await;
        };
        let incoming = listen::handshake(transport.accept_session(stream, peer.source)).await?;
        listen::handshake_done();
        incoming
            .serve(listen::handshake_timeout(&self.socket), |connection| {
                let peer = Peer {
                    source: connection.remote.unwrap_or(peer.source),
                    ..peer.clone()
                };
                self.refusing(peer.source, protocol(connection.stream, peer))
            })
            .await
    }

    /// Hands a connection that is not the protocol to the rule's server through routing, with
    /// `first`, what was read of it, and the PROXY header the rule asks for in front; `stream`
    /// makes the connection a stream that carries what it is given first.
    pub fn fallback(
        &self,
        dispatcher: &dyn Dispatch,
        peer: &Peer,
        target: &Target,
        first: Vec<u8>,
        stream: impl FnOnce(Vec<u8>) -> Stream,
    ) {
        info!(
            "{}: fallback connection to {}",
            self.name, target.destination
        );
        let mut prefix = crate::fallback::proxy_header(target.xver, peer.source, peer.local);
        prefix.extend_from_slice(&first);
        let metadata = self.metadata(Network::Tcp, peer.source, target.destination.clone(), None);
        dispatcher.route_stream(stream(prefix), metadata);
    }

    /// The metadata of a connection or flow, with the user's name when it has one.
    pub fn metadata(
        &self,
        network: Network,
        source: SocketAddr,
        destination: Destination,
        user: Option<&Arc<str>>,
    ) -> Metadata {
        let mut metadata = Metadata::new(
            Arc::clone(&self.tag),
            self.kind,
            network,
            source,
            destination,
        );
        if let Some(user) = user {
            metadata.learn().user = Some(Arc::clone(user));
        }
        metadata
    }
}

async fn refusing(name: Arc<str>, source: SocketAddr, serve: impl Future<Output = io::Result<()>>) {
    if let Err(error) = serve.await {
        listen::refused(&name, source, &error);
    }
}

/// A stream to `server` for the connection `metadata` describes: dialed and put under `tls` if
/// any, or a stream of `transport`'s session, which may be one it already has. `kernel` lets the
/// kernel take over the TLS of the connection dialed here; one the transport dials again later
/// always gives it.
pub async fn connect(
    dialer: &Arc<dyn Dialer>,
    tls: Option<&Arc<dyn TlsClient>>,
    transport: Option<&Arc<dyn ClientTransport>>,
    server: &Destination,
    metadata: &Metadata,
    kernel: bool,
) -> io::Result<Stream> {
    let to_server = || metadata.to_server(Network::Tcp, server);
    let Some(transport) = transport else {
        return dial(dialer.as_ref(), tls, &to_server(), kernel).await;
    };
    ours_transport_api::connect_client(
        transport.as_ref(),
        ours_transport_api::Request::new(server.clone()),
        async || dial(dialer.as_ref(), tls, &to_server(), kernel).await,
        || {
            let dialer = Arc::clone(dialer);
            let tls = tls.cloned();
            let metadata = to_server();
            Arc::new(move || {
                let dialer = Arc::clone(&dialer);
                let tls = tls.clone();
                let metadata = metadata.clone();
                Box::pin(async move { dial(dialer.as_ref(), tls.as_ref(), &metadata, true).await })
            })
        },
    )
    .await
}

// A detour can return an arbitrary stream. Only our own TLS takes a plain TCP socket.
async fn dial(
    dialer: &dyn Dialer,
    tls: Option<&Arc<dyn TlsClient>>,
    metadata: &Metadata,
    kernel: bool,
) -> io::Result<Stream> {
    let stream = dialer.stream(metadata).await?;
    match (tls, stream) {
        (Some(tls), Stream::Tcp(tcp)) => tls.connect_tcp(tcp, kernel).await,
        (Some(tls), stream) => tls.connect(stream).await,
        (None, stream) => Ok(stream),
    }
}
