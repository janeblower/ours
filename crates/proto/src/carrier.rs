//! What the protocols that run over TLS and a transport (VLESS, Trojan) share: on the inbound,
//! the listener, TLS and the transport's session around the protocol, and the fallback for what
//! is not it; on the outbound, the connection to the server.

use std::future::Future;
use std::io;
use std::net::SocketAddr;
use std::os::fd::{AsFd, OwnedFd};
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};

use ours_api::component::ComponentId;
use ours_api::dial::Dialer;
use ours_api::session::unmap;
use ours_api::shard::Handover;
use ours_api::stream::{AsyncStream, Splice};
use ours_api::tls::{Accepted, TlsClient, TlsServer};
use ours_api::{Destination, Dispatch, Metadata, Network, ShardInfo, Stream};
use ours_net_sys::SocketOptions;
use ours_runtime::listen::{self, Binding, Tasks};
use ours_tls13::KernelStream;
use ours_transport_api::{ClientTransport, ServerTransport};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::TcpStream;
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

/// The connection under the protocol.
pub enum Conn {
    Tcp(TcpStream),
    /// TLS 1.3 carried on by the TLS module's own stream, in the process or in the kernel.
    Tls(Box<KernelStream>),
    /// Older TLS, which only rustls carries, or a stream another outbound produced.
    Other(Box<dyn AsyncStream>),
    /// A transport that retains its splice sides and buffered bytes.
    Transport(Stream),
}

impl From<Stream> for Conn {
    fn from(stream: Stream) -> Conn {
        match stream {
            Stream::Tcp(tcp) => Conn::Tcp(tcp),
            Stream::Spliced(stream) => match downcast_tls(stream) {
                Ok(tls) => Conn::Tls(tls),
                Err(stream) => Conn::Transport(Stream::Spliced(stream)),
            },
            Stream::Boxed(stream) => Conn::Other(stream),
        }
    }
}

/// The TLS 1.3 stream of the TLS module, which the relay, Vision and the kernel reach under.
fn downcast_tls(stream: Box<dyn Splice>) -> Result<Box<KernelStream>, Box<dyn Splice>> {
    use std::any::Any;

    if (stream.as_ref() as &dyn Any).is::<KernelStream>() {
        Ok((stream as Box<dyn Any>)
            .downcast()
            .expect("checked the TLS stream type"))
    } else {
        Err(stream)
    }
}

impl Conn {
    pub fn into_stream(self) -> Stream {
        match self {
            Conn::Tcp(tcp) => Stream::Tcp(tcp),
            Conn::Tls(tls) => Stream::Spliced(tls),
            Conn::Other(other) => Stream::Boxed(other),
            Conn::Transport(stream) => stream,
        }
    }

    /// The TCP connection under it, if it is reachable: not under a transport or older TLS.
    pub fn tcp(&self) -> Option<&TcpStream> {
        match self {
            Conn::Tcp(tcp) => Some(tcp),
            Conn::Tls(tls) => Some(tls.get_ref()),
            Conn::Other(_) | Conn::Transport(_) => None,
        }
    }

    /// A duplicate of the socket under the connection, for TCP Brutal.
    pub fn socket(&self) -> Option<OwnedFd> {
        self.tcp()?.as_fd().try_clone_to_owned().ok()
    }

    /// What was read off the connection and not returned yet.
    pub fn take_pending(&mut self) -> Vec<u8> {
        match self {
            Conn::Tls(tls) => tls.take_pending(),
            Conn::Transport(stream) => stream.take_read_pending(),
            Conn::Tcp(_) | Conn::Other(_) => Vec::new(),
        }
    }

    /// Ends a connection the inbound refuses, of which `read` was read: what a web server
    /// answers, then close_notify and FIN; a transport's stream closes as the transport closes
    /// one. `alpn` is what TLS agreed on; the answer is dated by `clock`.
    pub async fn refuse(self, read: Vec<u8>, alpn: &str, clock: &ours_clock::Clock) {
        match self {
            Conn::Transport(stream) => crate::decoy::close(stream).await,
            conn => crate::decoy::answer(conn.into_stream(), read, alpn, clock).await,
        }
    }
}

impl AsyncRead for Conn {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Conn::Tcp(tcp) => Pin::new(tcp).poll_read(cx, buf),
            Conn::Tls(tls) => Pin::new(tls.as_mut()).poll_read(cx, buf),
            Conn::Other(other) => Pin::new(other.as_mut()).poll_read(cx, buf),
            Conn::Transport(stream) => Pin::new(stream).poll_read(cx, buf),
        }
    }
}

impl AsyncWrite for Conn {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        match self.get_mut() {
            Conn::Tcp(tcp) => Pin::new(tcp).poll_write(cx, buf),
            Conn::Tls(tls) => Pin::new(tls.as_mut()).poll_write(cx, buf),
            Conn::Other(other) => Pin::new(other.as_mut()).poll_write(cx, buf),
            Conn::Transport(stream) => Pin::new(stream).poll_write(cx, buf),
        }
    }

    fn poll_write_vectored(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        match self.get_mut() {
            Conn::Tcp(tcp) => Pin::new(tcp).poll_write_vectored(cx, bufs),
            Conn::Tls(tls) => Pin::new(tls.as_mut()).poll_write_vectored(cx, bufs),
            Conn::Other(other) => Pin::new(other.as_mut()).poll_write_vectored(cx, bufs),
            Conn::Transport(stream) => Pin::new(stream).poll_write_vectored(cx, bufs),
        }
    }

    fn is_write_vectored(&self) -> bool {
        match self {
            Conn::Tcp(tcp) => tcp.is_write_vectored(),
            Conn::Tls(tls) => tls.is_write_vectored(),
            Conn::Other(other) => other.is_write_vectored(),
            Conn::Transport(stream) => stream.is_write_vectored(),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Conn::Tcp(tcp) => Pin::new(tcp).poll_flush(cx),
            Conn::Tls(tls) => Pin::new(tls.as_mut()).poll_flush(cx),
            Conn::Other(other) => Pin::new(other.as_mut()).poll_flush(cx),
            Conn::Transport(stream) => Pin::new(stream).poll_flush(cx),
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Conn::Tcp(tcp) => Pin::new(tcp).poll_shutdown(cx),
            Conn::Tls(tls) => Pin::new(tls.as_mut()).poll_shutdown(cx),
            Conn::Other(other) => Pin::new(other.as_mut()).poll_shutdown(cx),
            Conn::Transport(stream) => Pin::new(stream).poll_shutdown(cx),
        }
    }
}
