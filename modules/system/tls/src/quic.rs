//! The TLS of QUIC connections, for the protocols and transports that take it from this module.

use std::sync::Arc;

use ours_quic::tls::{ClientTls, QuicTls, ServerTls};
use ours_tls_options::{InboundTLSOptions, OutboundTLSOptions};

use crate::{Certificates, Client, Server};

impl QuicTls for Certificates {
    fn client(
        self: Arc<Self>,
        options: &OutboundTLSOptions,
        server_name: &str,
        alpn: &[&str],
    ) -> Result<ClientTls, String> {
        let client = Client::new(options, server_name, &self)?;
        match client.quic_go(alpn)? {
            Some((config, sni, server_name)) => Ok(ClientTls::go(config, sni, &server_name)),
            None => {
                let (config, server_name) = client.quic(alpn)?;
                Ok(ClientTls::rustls(config, &server_name))
            }
        }
    }

    fn client_early(
        self: Arc<Self>,
        options: &OutboundTLSOptions,
        server_name: &str,
        alpn: &[&str],
    ) -> Result<ClientTls, String> {
        let (config, server_name) = Client::new(options, server_name, &self)?.quic(alpn)?;
        Ok(ClientTls::rustls(config, &server_name))
    }

    fn client_chrome(
        self: Arc<Self>,
        options: &OutboundTLSOptions,
        server_name: &str,
        alpn: &[&str],
    ) -> Result<ClientTls, String> {
        let (config, sni, server_name) =
            Client::new(options, server_name, &self)?.quic_chrome(alpn)?;
        Ok(ClientTls::chrome(config, sni, &server_name))
    }

    fn server(&self, options: &InboundTLSOptions, alpn: &[&str]) -> Result<ServerTls, String> {
        Ok(ServerTls::new(
            Server::timed(options, self.clock().clone(), None)?.quic(alpn)?,
        ))
    }
}
