//! TLS clients built from these options for modules and shared crates that do not name the `tls`
//! module: it publishes its factory, and they take it from the services of the build.

use std::sync::Arc;

use ours_api::dial::Dialer;
use ours_api::tls::{TlsClient, TlsServer};
use ours_api::{Dialing, Services};
use ours_config::dial::DialerContext;

use crate::{InboundTLSOptions, OutboundTLSOptions};

const UNAVAILABLE: &str = "TLS is not built in (feature `tls`)";

/// Fills the session ID of each ClientHello (the hello so far, the 32 bytes to fill), as
/// ShadowTLS v3 signs it.
pub type SessionIdSeal = Arc<dyn Fn(&[u8], &mut [u8; 32]) + Send + Sync>;

/// Builds TLS clients from options, verifying servers against one certificate store, and TLS
/// servers.
pub trait TlsFactory: Send + Sync {
    /// A client for the server `options` name, else `server_name`.
    fn client(
        self: Arc<Self>,
        options: &OutboundTLSOptions,
        server_name: &str,
    ) -> Result<Arc<dyn TlsClient>, String>;

    /// [`Self::client`] whose ClientHellos carry a session ID `seal` fills; only uTLS builds
    /// such a hello, so the options must ask for a fingerprint.
    fn client_sealed(
        self: Arc<Self>,
        options: &OutboundTLSOptions,
        server_name: &str,
        seal: SessionIdSeal,
    ) -> Result<Arc<dyn TlsClient>, String>;

    /// A server with the certificate and keys of `options`; a REALITY server reaches its
    /// handshake server through `site`, else over plain TCP.
    fn server(
        &self,
        options: &InboundTLSOptions,
        site: Option<Arc<dyn Dialer>>,
    ) -> Result<Arc<dyn TlsServer>, String>;

    /// The `User-Agent` of the browser whose hello a client with `options` sends, under uTLS.
    fn browser(&self, options: &OutboundTLSOptions) -> Option<&'static str>;

    /// A client for HTTP/1.1 downloads: the host of each request names the server unless
    /// `options` do, and the only protocol offered is HTTP/1.1.
    fn http(self: Arc<Self>, options: &OutboundTLSOptions) -> Result<Box<dyn TlsClient>, String>;

    /// Whether TLS handshakes are compiled into this build.
    fn available(&self) -> bool;
}

/// The TLS factory of the configuration being built.
#[derive(Clone)]
pub struct Tls(Arc<dyn TlsFactory>);

impl Tls {
    pub fn new(factory: Arc<dyn TlsFactory>) -> Tls {
        Tls(factory)
    }

    /// Publishes the factory for the components of the configuration being built.
    pub fn publish(self, services: &mut Services) {
        services.insert(Arc::new(self));
    }

    /// The factory the `tls` module published, or the error for a build without it.
    pub fn of(services: &Services) -> Result<Tls, String> {
        services
            .get::<Tls>()
            .map(|tls| Tls::clone(&tls))
            .ok_or_else(|| UNAVAILABLE.to_string())
    }

    pub fn available(&self) -> bool {
        self.0.available()
    }

    /// See [`TlsFactory::client`].
    pub fn client(
        &self,
        options: &OutboundTLSOptions,
        server_name: &str,
    ) -> Result<Arc<dyn TlsClient>, String> {
        Arc::clone(&self.0).client(options, server_name)
    }

    /// See [`TlsFactory::client_sealed`].
    pub fn client_sealed(
        &self,
        options: &OutboundTLSOptions,
        server_name: &str,
        seal: SessionIdSeal,
    ) -> Result<Arc<dyn TlsClient>, String> {
        Arc::clone(&self.0).client_sealed(options, server_name, seal)
    }

    /// See [`TlsFactory::server`]: a REALITY server dials its handshake server as the
    /// instance in `services` dials, with its `handshake` dial options.
    pub fn server(
        &self,
        services: &Services,
        options: &InboundTLSOptions,
    ) -> Result<Arc<dyn TlsServer>, String> {
        let site = match (&options.reality, services.get::<Dialing>()) {
            (Some(reality), Some(dialing)) => Some(
                dialing
                    .context(services)
                    .dialer_of("reality", &reality.handshake.dialer)?,
            ),
            _ => None,
        };
        self.0.server(options, site)
    }

    /// See [`TlsFactory::browser`].
    pub fn browser(&self, options: &OutboundTLSOptions) -> Option<&'static str> {
        self.0.browser(options)
    }

    /// See [`TlsFactory::http`].
    pub fn http(&self, options: &OutboundTLSOptions) -> Result<Box<dyn TlsClient>, String> {
        Arc::clone(&self.0).http(options)
    }

    /// The error a download over HTTPS fails with when the build has no TLS.
    pub fn require_available(&self) -> Result<(), String> {
        if self.available() {
            Ok(())
        } else {
            Err(UNAVAILABLE.to_string())
        }
    }
}
