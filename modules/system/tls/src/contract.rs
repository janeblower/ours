//! The TLS clients and servers of the contract, for the modules and shared crates that take them
//! from this module.

use std::io;
use std::sync::Arc;

use ours_api::adapter::BoxFuture;
use ours_api::stream::{AsyncStream, Stream};
use ours_api::tls::{Accepted, Inner, Secured, TlsClient, TlsServer};
use tokio::net::TcpStream;

use crate::{Certificates, Client, Server, TcpTls};
use ours_tls_options::{InboundTLSOptions, OutboundTLSOptions, SessionIdSeal, TlsFactory};

/// TLS 1.3 of this crate stays a stream the relay can splice; anything older is carried boxed.
fn tcp_stream(tls: TcpTls) -> Stream {
    match tls {
        TcpTls::Own(stream) => Stream::Spliced(stream),
        TcpTls::Other(stream, _) => Stream::Boxed(stream),
    }
}

impl TlsClient for Client {
    fn secure<'a>(
        &'a self,
        stream: Stream,
        host: Option<&'a str>,
    ) -> BoxFuture<'a, io::Result<Secured>> {
        Box::pin(async move {
            let stream = match host {
                Some(host) => self.connect_to(stream, host).await?,
                None => Client::connect(self, stream).await?,
            };
            let alpn = stream.alpn_protocol().map(<[u8]>::to_vec);
            Ok((Box::new(stream) as Box<dyn AsyncStream>, alpn))
        })
    }

    fn connect(&self, stream: Stream) -> BoxFuture<'_, io::Result<Stream>> {
        Box::pin(async move {
            Ok(Stream::Boxed(Box::new(
                Client::connect(self, stream).await?,
            )))
        })
    }

    fn connect_tcp(&self, tcp: TcpStream, kernel: bool) -> BoxFuture<'_, io::Result<Stream>> {
        Box::pin(async move { Client::connect_tcp(self, tcp, kernel).await.map(tcp_stream) })
    }

    fn connect_inner(&self, stream: Box<dyn Inner>) -> BoxFuture<'_, io::Result<Box<dyn Inner>>> {
        Box::pin(Client::connect_inner(self, stream))
    }

    fn kernel(&self) -> (bool, bool) {
        Client::kernel(self)
    }
}

impl TlsFactory for Certificates {
    fn client(
        self: Arc<Self>,
        options: &OutboundTLSOptions,
        server_name: &str,
    ) -> Result<Arc<dyn TlsClient>, String> {
        Ok(Arc::new(Client::new(options, server_name, &self)?))
    }

    fn client_sealed(
        self: Arc<Self>,
        options: &OutboundTLSOptions,
        server_name: &str,
        seal: SessionIdSeal,
    ) -> Result<Arc<dyn TlsClient>, String> {
        Ok(Arc::new(
            Client::new(options, server_name, &self)?.with_session_id(seal)?,
        ))
    }

    #[cfg_attr(
        not(feature = "implementation"),
        allow(clippy::redundant_clone, reason = "the stand-in clock is owned")
    )]
    fn server(
        &self,
        options: &InboundTLSOptions,
        site: Option<Arc<dyn ours_api::dial::Dialer>>,
    ) -> Result<Arc<dyn TlsServer>, String> {
        Ok(Server::timed(options, self.clock().clone(), site)?)
    }

    fn browser(&self, options: &OutboundTLSOptions) -> Option<&'static str> {
        crate::browser(options)
    }

    fn http(self: Arc<Self>, options: &OutboundTLSOptions) -> Result<Box<dyn TlsClient>, String> {
        Ok(Box::new(Client::http(options, &self)?))
    }

    fn available(&self) -> bool {
        crate::AVAILABLE
    }
}

impl TlsServer for Server {
    fn accept_tcp(&self, tcp: TcpStream, kernel: bool) -> BoxFuture<'_, io::Result<Accepted>> {
        Box::pin(async move {
            let (stream, server_name) = Server::accept_tcp(self, tcp, kernel).await?;
            let alpn = stream
                .alpn_protocol()
                .map(|alpn| String::from_utf8_lossy(alpn).into_owned())
                .unwrap_or_default();
            Ok(Accepted {
                stream: tcp_stream(stream),
                server_name,
                alpn,
            })
        })
    }

    fn accept_stream(&self, stream: Stream) -> BoxFuture<'_, io::Result<Accepted>> {
        Box::pin(async move {
            let accepted = Server::accept_stream(self, stream).await?;
            Ok(Accepted {
                stream: Stream::Boxed(accepted.stream),
                server_name: accepted.server_name,
                alpn: accepted.alpn,
            })
        })
    }

    fn kernel(&self) -> (bool, bool) {
        Server::kernel(self)
    }

    fn watch(self: Arc<Self>) {
        Server::watch(&self);
    }

    fn stop(&self) {
        Server::stop(self);
    }
}
