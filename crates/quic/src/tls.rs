//! TLS for QUIC connections, built from the options of a `tls` block by the module that
//! publishes it, for protocols and transports that do not name that module.

use std::sync::Arc;

use ours_api::Services;
use ours_tls_options::{InboundTLSOptions, OutboundTLSOptions};
use quinn::TransportConfig;
use rustls::pki_types::ServerName;

const UNAVAILABLE: &str = "TLS is not built in (feature `tls`)";

/// Builds the TLS of QUIC clients and servers from options.
pub trait QuicTls: Send + Sync {
    /// A client for the server `options` name, else `server_name`, offering `alpn` unless the
    /// options name protocols, with Go's hello unless the options shape it otherwise.
    fn client(
        self: Arc<Self>,
        options: &OutboundTLSOptions,
        server_name: &str,
        alpn: &[&str],
    ) -> Result<ClientTls, String>;

    /// As [`Self::client`], with rustls' hello, which can carry early data.
    fn client_early(
        self: Arc<Self>,
        options: &OutboundTLSOptions,
        server_name: &str,
        alpn: &[&str],
    ) -> Result<ClientTls, String>;

    /// As [`Self::client`], with Chrome's hello.
    fn client_chrome(
        self: Arc<Self>,
        options: &OutboundTLSOptions,
        server_name: &str,
        alpn: &[&str],
    ) -> Result<ClientTls, String>;

    /// A server with the certificate and keys of `options`, agreeing on `alpn` unless the
    /// options name protocols.
    fn server(&self, options: &InboundTLSOptions, alpn: &[&str]) -> Result<ServerTls, String>;
}

/// The QUIC TLS of the configuration being built.
#[derive(Clone)]
pub struct Factory(Arc<dyn QuicTls>);

impl Factory {
    pub fn new(tls: Arc<dyn QuicTls>) -> Factory {
        Factory(tls)
    }

    /// Publishes the factory for the components of the configuration being built.
    pub fn publish(self, services: &mut Services) {
        services.insert(Arc::new(self));
    }

    /// The factory the `tls` module published, or the error for a build without it.
    pub fn of(services: &Services) -> Result<Factory, String> {
        services
            .get::<Factory>()
            .map(|factory| Factory::clone(&factory))
            .ok_or_else(|| UNAVAILABLE.to_string())
    }

    /// See [`QuicTls::client`].
    pub fn client(
        &self,
        options: &OutboundTLSOptions,
        server_name: &str,
        alpn: &[&str],
    ) -> Result<ClientTls, String> {
        Arc::clone(&self.0).client(options, server_name, alpn)
    }

    /// See [`QuicTls::client_early`].
    pub fn client_early(
        &self,
        options: &OutboundTLSOptions,
        server_name: &str,
        alpn: &[&str],
    ) -> Result<ClientTls, String> {
        Arc::clone(&self.0).client_early(options, server_name, alpn)
    }

    /// See [`QuicTls::client_chrome`].
    pub fn client_chrome(
        &self,
        options: &OutboundTLSOptions,
        server_name: &str,
        alpn: &[&str],
    ) -> Result<ClientTls, String> {
        Arc::clone(&self.0).client_chrome(options, server_name, alpn)
    }

    /// See [`QuicTls::server`].
    pub fn server(&self, options: &InboundTLSOptions, alpn: &[&str]) -> Result<ServerTls, String> {
        self.0.server(options, alpn)
    }
}

/// The TLS of a QUIC client and the name quinn connects by.
#[derive(Clone)]
pub struct ClientTls {
    hello: Hello,
    server_name: String,
}

#[derive(Clone)]
enum Hello {
    Rustls(Arc<rustls::ClientConfig>),
    Chrome {
        config: Arc<ours_tls13::Config>,
        sni: bool,
    },
    Go {
        config: Arc<ours_tls13::Config>,
        sni: bool,
    },
}

impl ClientTls {
    /// A client whose hello is rustls'.
    pub fn rustls(config: rustls::ClientConfig, server_name: &ServerName<'_>) -> ClientTls {
        ClientTls {
            hello: Hello::Rustls(Arc::new(config)),
            server_name: crate::server_name(server_name),
        }
    }

    /// A client whose hello is Chrome's, carrying the server's name if `sni`.
    pub fn chrome(
        config: Arc<ours_tls13::Config>,
        sni: bool,
        server_name: &ServerName<'_>,
    ) -> ClientTls {
        ClientTls {
            hello: Hello::Chrome { config, sni },
            server_name: crate::server_name(server_name),
        }
    }

    /// A client whose hello is Go's, carrying the server's name if `sni`.
    pub fn go(
        config: Arc<ours_tls13::Config>,
        sni: bool,
        server_name: &ServerName<'_>,
    ) -> ClientTls {
        ClientTls {
            hello: Hello::Go { config, sni },
            server_name: crate::server_name(server_name),
        }
    }

    /// The name quinn is to connect by; an address stands for itself.
    pub fn server_name(&self) -> &str {
        &self.server_name
    }

    /// A client's configuration with this TLS and `transport`.
    pub fn config(&self, transport: Arc<TransportConfig>) -> Result<quinn::ClientConfig, String> {
        match &self.hello {
            Hello::Rustls(config) => {
                crate::endpoint::shared_client_config(Arc::clone(config), transport)
            }
            Hello::Chrome { config, sni } => Ok(crate::chrome::client_config(
                Arc::clone(config),
                *sni,
                transport,
            )),
            Hello::Go { config, sni } => Ok(crate::go::client_config(
                Arc::clone(config),
                *sni,
                transport,
            )),
        }
    }
}

/// The TLS of a QUIC server.
pub struct ServerTls(rustls::ServerConfig);

impl ServerTls {
    pub fn new(config: rustls::ServerConfig) -> ServerTls {
        ServerTls(config)
    }

    /// Refuses 0-RTT data.
    pub fn without_early_data(mut self) -> ServerTls {
        self.0.max_early_data_size = 0;
        self
    }

    /// A server's configuration with this TLS and `transport`.
    pub fn config(self, transport: Arc<TransportConfig>) -> Result<quinn::ServerConfig, String> {
        crate::server_config(self.0, transport)
    }
}
