//! TLS clients and servers as modules and shared crates take them: the TLS module implements
//! these traits, so a crate secures its connections without depending on the module.

use std::any::Any;
use std::io;
use std::sync::Arc;

use tokio::net::TcpStream;

use crate::adapter::BoxFuture;
use crate::stream::{AsyncStream, Stream};

/// A stream after the handshake, and the protocol ALPN settled on.
pub type Secured = (Box<dyn AsyncStream>, Option<Vec<u8>>);

/// A stream TLS runs over and hands back as it was given, for a protocol that reads the
/// handshake itself (ShadowTLS).
pub trait Inner: AsyncStream + Any {}

impl<T: AsyncStream + Any> Inner for T {}

/// A TLS client built from options.
pub trait TlsClient: Send + Sync {
    /// Runs the handshake over `stream`; `host` names the server unless the options do.
    fn secure<'a>(
        &'a self,
        stream: Stream,
        host: Option<&'a str>,
    ) -> BoxFuture<'a, io::Result<Secured>>;

    /// Runs the handshake over `stream`; the connection is carried in the process.
    fn connect(&self, stream: Stream) -> BoxFuture<'_, io::Result<Stream>>;

    /// Runs the handshake over a TCP connection: TLS 1.3 comes back as a stream the relay can
    /// splice through, and if `kernel`, the kernel takes over the directions of [`Self::kernel`].
    fn connect_tcp(&self, tcp: TcpStream, kernel: bool) -> BoxFuture<'_, io::Result<Stream>>;

    /// Runs the handshake over `stream` and hands it back, as it is under TLS.
    fn connect_inner(&self, stream: Box<dyn Inner>) -> BoxFuture<'_, io::Result<Box<dyn Inner>>>;

    /// The directions `kernel_tx` and `kernel_rx` hand to the kernel.
    fn kernel(&self) -> (bool, bool);
}

/// Runs the handshake of `client` over `stream` and hands it back.
pub async fn connect_inner<S: AsyncStream + Any>(
    client: &dyn TlsClient,
    stream: S,
) -> io::Result<S> {
    let inner: Box<dyn Any> = client.connect_inner(Box::new(stream)).await?;
    Ok(*inner
        .downcast()
        .expect("TLS hands back the stream it ran over"))
}

/// A TLS connection after the server's handshake.
pub struct Accepted {
    pub stream: Stream,
    /// The name the client asked for in SNI; empty without one.
    pub server_name: String,
    /// The protocol ALPN agreed on; empty without one.
    pub alpn: String,
}

/// A TLS server built from options.
pub trait TlsServer: Send + Sync {
    /// Runs the handshake over an accepted TCP connection; TLS 1.3 comes back as a stream the
    /// relay can splice through, and if `kernel`, the kernel takes over the directions of
    /// [`Self::kernel`].
    fn accept_tcp(&self, tcp: TcpStream, kernel: bool) -> BoxFuture<'_, io::Result<Accepted>>;

    /// Runs the handshake over a connection that need not be a socket.
    fn accept_stream(&self, stream: Stream) -> BoxFuture<'_, io::Result<Accepted>>;

    /// The directions `kernel_tx` and `kernel_rx` hand to the kernel.
    fn kernel(&self) -> (bool, bool);

    /// Builds the configuration again whenever one of its files changes, until [`Self::stop`].
    fn watch(self: Arc<Self>);

    /// Stops watching the files.
    fn stop(&self);
}
