//! The server side of a multiplexed connection: accepts the connection's streams, reads the
//! request each begins with, and hands it to the router like any other connection.
//!
//! sing-mux `server.go` keeps one acceptor per connection and a task per stream; the same here,
//! over the session types of this crate.

use std::io;
use std::os::fd::OwnedFd;
use std::sync::Arc;
use std::time::Duration;

use ours_api::mux::{MuxServer, Route, Sessions};
use ours_api::stream::Splice;
use ours_api::{BoxFuture, Destination, Metadata, Network, Stream};

use crate::brutal::Rates;
use crate::packet::packet_conn;
use crate::session::{AnySession, ServerStream};

/// The destination a sing-mux client opens its connection to.
pub const DESTINATION: &str = ours_wire::sing_mux::DESTINATION;

/// How long a stream has to send its request, as a connection has for its first request.
pub const REQUEST_TIMEOUT: Duration = Duration::from_secs(60);

/// What a route does with a stream once its request is read.
pub trait StreamHandler: Send + Sync {
    /// Takes a stream to `destination`, and the one that answers it with data or an error. A
    /// handler that cannot route the stream answers it with [`ServerStream::fail`]; dropping the
    /// stream without an answer closes it, which the client reads as an end of stream.
    fn handle(
        &self,
        network: Network,
        destination: Destination,
        stream: ServerStream<Box<dyn Splice>>,
    );
}

/// Accepts streams from a session until it closes, handing each to `handler`.
pub async fn serve(session: Arc<AnySession>, handler: Arc<dyn StreamHandler>) -> io::Result<()> {
    serve_with(session, handler, None, None).await
}

/// Takes a connection whose destination was [`DESTINATION`]: reads the session request, then
/// serves its streams. `socket` is the TCP socket under the connection, for TCP Brutal.
pub async fn serve_connection(
    conn: Box<dyn crate::AsyncStream>,
    config: &crate::ServerConfig,
    socket: Option<OwnedFd>,
    handler: Arc<dyn StreamHandler>,
) -> io::Result<()> {
    let session = crate::accept_server(conn, config).await?;
    serve_with(session, handler, config.brutal, socket.map(Arc::new)).await
}

async fn serve_with(
    session: Arc<AnySession>,
    handler: Arc<dyn StreamHandler>,
    brutal: Option<Rates>,
    socket: Option<Arc<OwnedFd>>,
) -> io::Result<()> {
    loop {
        let stream = session.accept().await?;
        let handler = Arc::clone(&handler);
        let socket = socket.clone();
        ours_api::task::spawn_isolated(async move {
            if let Err(error) = serve_stream(stream, handler, brutal, socket).await {
                tracing::debug!("multiplex stream failed: {error}");
            }
        });
    }
}

async fn serve_stream(
    stream: Box<dyn Splice>,
    handler: Arc<dyn StreamHandler>,
    brutal: Option<Rates>,
    socket: Option<Arc<OwnedFd>>,
) -> io::Result<()> {
    let timed_out = |_| io::Error::new(io::ErrorKind::TimedOut, "multiplex: no request in time");
    let (stream, request) = tokio::time::timeout(REQUEST_TIMEOUT, ServerStream::accept(stream))
        .await
        .map_err(timed_out)??;
    if !request.udp && crate::brutal::is_exchange(&request.destination) {
        let exchange = crate::brutal::server_exchange(stream, brutal, socket.as_deref());
        return tokio::time::timeout(REQUEST_TIMEOUT, exchange)
            .await
            .map_err(timed_out)?;
    }
    let network = if request.udp {
        Network::Udp
    } else {
        Network::Tcp
    };
    handler.handle(network, request.destination.clone(), stream);
    Ok(())
}

impl MuxServer for crate::ServerConfig {
    fn socket(&self) -> bool {
        self.brutal.is_some()
    }

    fn serve(
        &self,
        conn: Box<dyn crate::AsyncStream>,
        socket: Option<OwnedFd>,
        route: Route,
    ) -> BoxFuture<'_, io::Result<()>> {
        Box::pin(serve_connection(conn, self, socket, Arc::new(route)))
    }
}

/// Hands the streams of a session to the dispatcher, as from the inbound that took the session.
impl StreamHandler for Route {
    fn handle(
        &self,
        network: Network,
        destination: Destination,
        stream: ServerStream<Box<dyn Splice>>,
    ) {
        let mut metadata = Metadata::new(
            Arc::clone(&self.tag),
            self.kind,
            network,
            self.source,
            destination,
        );
        if let Some(access) = &self.access {
            metadata.set_user(self.user.clone(), access.clone());
        }
        if network == Network::Tcp {
            tracing::info!(
                "inbound/{}[{}]: inbound multiplex connection to {}",
                self.kind,
                self.tag,
                metadata.destination
            );
            self.dispatcher
                .route_stream(Stream::Spliced(Box::new(stream)), metadata);
            return;
        }
        let addressed = stream.request().is_some_and(|request| request.packet_addr);
        let dispatcher = Arc::clone(&self.dispatcher);
        let timeout = self.udp_timeout;
        let (kind, tag) = (self.kind, Arc::clone(&self.tag));
        ours_api::task::spawn_isolated(async move {
            let mut conn = packet_conn(stream, addressed, metadata.destination.clone());
            if addressed {
                match tokio::time::timeout(timeout, conn.first_destination()).await {
                    Ok(Ok(destination)) => metadata.destination = destination,
                    _ => return,
                }
            }
            tracing::info!(
                "inbound/{kind}[{tag}]: inbound multiplex packet connection to {}",
                metadata.destination
            );
            dispatcher.route_packet(Box::new(conn), metadata, timeout);
        });
    }
}

/// trojan-go's multiplexing: an smux session without keepalive.
pub(crate) static SESSIONS: Sessions = Sessions {
    #[cfg(feature = "smux")]
    server: Some(smux_server),
    #[cfg(not(feature = "smux"))]
    server: None,
};

#[cfg(feature = "smux")]
fn smux_server(conn: Stream) -> io::Result<Box<dyn ours_api::mux::Session>> {
    let session = crate::smux::Session::server(conn, crate::smux::Config::default())?;
    Ok(Box::new(SmuxSession(session)))
}

#[cfg(feature = "smux")]
struct SmuxSession(Arc<crate::smux::Session>);

#[cfg(feature = "smux")]
impl ours_api::mux::Session for SmuxSession {
    fn accept(&self) -> BoxFuture<'_, io::Result<Stream>> {
        Box::pin(async move { Ok(Stream::Boxed(Box::new(self.0.accept().await?))) })
    }
}
