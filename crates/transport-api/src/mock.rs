//! A transport that changes nothing, for tests of protocols and of this interface.
//!
//! [`Identity`] is what a protocol sees when it runs over no transport at all: the connection is
//! the stream, the early payload is written before anything else, and the server reports the
//! peer it was accepted from. A protocol's tests use it to run the real protocol code without a
//! WebSocket or an HTTP stack, and a transport's tests use it to check the interface itself.

use std::io;
use std::net::SocketAddr;

use ours_api::{BoxFuture, Stream};
use tokio::io::AsyncWriteExt;

use crate::{ClientTransport, Connection, Request, ServerTransport};

/// The transport that does nothing: `kind` answers `identity`.
#[derive(Clone, Copy, Debug, Default)]
pub struct Identity;

impl Identity {
    pub const fn new() -> Identity {
        Identity
    }
}

impl ClientTransport for Identity {
    fn kind(&self) -> &'static str {
        "identity"
    }

    fn connect<'a>(
        &'a self,
        mut stream: Stream,
        request: Request,
    ) -> BoxFuture<'a, io::Result<Connection>> {
        Box::pin(async move {
            stream.write_all(&request.early).await?;
            stream.flush().await?;
            Ok(Connection::new(stream))
        })
    }
}

impl ServerTransport for Identity {
    fn kind(&self) -> &'static str {
        "identity"
    }

    fn accept<'a>(
        &'a self,
        stream: Stream,
        peer: SocketAddr,
    ) -> BoxFuture<'a, io::Result<Connection>> {
        Box::pin(async move { Ok(Connection::with_remote(stream, peer)) })
    }
}
