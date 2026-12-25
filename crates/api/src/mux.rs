//! Multiplexers: the mux module implements them, and a protocol takes one from its `mux` block,
//! or trojan-go's smux server from the point `mux`, without naming the module.

use std::io;
use std::net::SocketAddr;
use std::os::fd::OwnedFd;
use std::sync::Arc;
use std::time::Duration;

use crate::access::Access;
use crate::adapter::{BoxFuture, Outbound};
use crate::dispatch::Dispatch;
use crate::session::Destination;
use crate::stream::{AsyncStream, Stream};

/// An outbound's `mux` block: the multiplexer the outbound is put behind.
#[derive(Clone)]
pub struct Client(pub Arc<dyn MuxClient>);

pub trait MuxClient: Send + Sync {
    /// Whether this is Xray's mux.cool rather than sing-mux.
    fn cool(&self) -> bool;

    /// Puts `base` behind the multiplexer; `tcp` and `udp` say what the outbound carries.
    fn wrap(
        &self,
        base: Arc<dyn Outbound>,
        tcp: bool,
        udp: bool,
    ) -> Result<Arc<dyn Outbound>, String>;
}

/// An inbound's `mux` block: the server of the sessions clients open, or why the build cannot
/// run it, which the inbound answers when it is built.
#[derive(Clone)]
pub struct Server(pub Result<Arc<dyn MuxServer>, String>);

pub trait MuxServer: Send + Sync {
    /// Whether the server takes the TCP socket under a connection, for TCP Brutal.
    fn socket(&self) -> bool;

    /// Reads the session request from `conn` and hands the session's streams to `route`.
    fn serve(
        &self,
        conn: Box<dyn AsyncStream>,
        socket: Option<OwnedFd>,
        route: Route,
    ) -> BoxFuture<'_, io::Result<()>>;
}

/// Where the streams of a session go: to the dispatcher, as from the inbound that took it.
pub struct Route {
    pub dispatcher: Arc<dyn Dispatch>,
    pub tag: Arc<str>,
    /// The inbound's type, for the metadata.
    pub kind: &'static str,
    pub user: Option<Arc<str>>,
    /// The user's access; none on an inbound without users.
    pub access: Option<Access>,
    pub source: SocketAddr,
    pub udp_timeout: Duration,
}

/// The variant `smux-server` of the point `mux`: smux sessions of trojan-go, if the build has
/// smux.
pub struct Sessions {
    pub server: Option<SessionServer>,
}

/// Starts the server's session over a connection.
pub type SessionServer = fn(Stream) -> io::Result<Box<dyn Session>>;

/// A server's session: the streams its client opens.
pub trait Session: Send + Sync {
    fn accept(&self) -> BoxFuture<'_, io::Result<Stream>>;
}

/// Whether a connection to `destination` is a session of the multiplexer whose client connects to
/// `name`.
pub fn is_session(destination: &Destination, name: &str) -> bool {
    matches!(destination, Destination::Domain(host, _) if host.as_ref() == name)
}
