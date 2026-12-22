//! gRPC-lite: HTTP/2 streams carrying protobuf byte messages, without service machinery.
#![forbid(unsafe_code)]
use ours_api::{BoxFuture, Stream};
pub use ours_proto::h2::GrpcConfig as Config;
use ours_transport_api::{ClientTransport, Connection, Incoming, Request, ServerTransport, Setup};
use std::{io, net::SocketAddr};
use tokio::io::AsyncWriteExt;

/// The pooled HTTP/2 client in its gRPC request shape.
pub struct Client(ours_proto::h2::Client, std::time::Duration);
/// The HTTP/2 acceptor in its gRPC request shape.
pub struct Server(ours_proto::h2::Server);
impl ClientTransport for Client {
    fn kind(&self) -> &'static str {
        "grpc"
    }
    fn alpn(&self) -> &'static [&'static str] {
        &["h2"]
    }
    fn multiplex(&self) -> bool {
        true
    }
    fn connect<'a>(
        &'a self,
        stream: Stream,
        mut request: Request,
    ) -> BoxFuture<'a, io::Result<Connection>> {
        Box::pin(async move {
            tokio::time::timeout(self.1, async move {
                let early = std::mem::take(&mut request.early);
                let mut c = self.0.connect(stream, request).await?;
                c.stream.write_all(&early).await?;
                c.stream.flush().await?;
                Ok(c)
            })
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "gRPC handshake timed out"))?
        })
    }
    fn reuse<'a>(&'a self, mut request: Request) -> BoxFuture<'a, io::Result<Option<Connection>>> {
        Box::pin(async move {
            tokio::time::timeout(self.1, async move {
                let early = std::mem::take(&mut request.early);
                let Some(mut c) = self.0.reuse(request).await? else {
                    return Ok(None);
                };
                c.stream.write_all(&early).await?;
                c.stream.flush().await?;
                Ok(Some(c))
            })
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "gRPC handshake timed out"))?
        })
    }
}
impl ServerTransport for Server {
    fn kind(&self) -> &'static str {
        "grpc"
    }
    fn alpn(&self) -> &'static [&'static str] {
        &["h2"]
    }
    fn accept<'a>(
        &'a self,
        stream: Stream,
        peer: SocketAddr,
    ) -> BoxFuture<'a, io::Result<Connection>> {
        self.0.accept(stream, peer)
    }
    fn accept_session<'a>(
        &'a self,
        stream: Stream,
        peer: SocketAddr,
    ) -> BoxFuture<'a, io::Result<Incoming>> {
        self.0.accept_session(stream, peer)
    }
}
/// Factories for validated gRPC-lite options.
pub mod options {
    use super::*;
    pub fn client(options: &Config, setup: &Setup) -> Result<Client, String> {
        Ok(Client(
            ours_proto::h2::Client::new(ours_proto::h2::Options::grpc(options)?, setup.clone()),
            setup.handshake_timeout,
        ))
    }
    pub fn server(options: &Config, setup: &Setup) -> Result<Server, String> {
        Ok(Server(ours_proto::h2::Server::new(
            ours_proto::h2::Options::grpc(options)?,
            setup.clone(),
        )))
    }
}

const KIND: ours_transport_api::Kind<Config> = ours_transport_api::Kind {
    name: "grpc",
    gives: ours_transport_api::Caps::STREAM,
    client: |o, s| Ok(std::sync::Arc::new(options::client(o, s)?)),
    server: |o, s| Ok(std::sync::Arc::new(options::server(o, s)?)),
};

pub const MODULE: ours_api::Module = ours_api::Module {
    name: "transport-grpc",
    requires: &["transport"],
    provides: &[
        ours_api::Provide::Block {
            block: "transport",
            key: "grpc",
            decode: |node| ours_transport_api::variant::decode(node, &KIND),
        },
        ours_api::Provide::Schema {
            name: "transport.grpc",
            schema: |_| {
                ours_config::schema::block(ours_config::schema::fields_of::<
                    ours_transport_api::options::V2RayGRPCOptions,
                >(&[]))
            },
        },
    ],
};
