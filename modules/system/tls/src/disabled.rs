//! Typed boundaries retained without TLS. Handshake construction fails before opening sockets.
//! Stream handles are uninhabited, preserving the splice interface without an implementation.
#![expect(
    clippy::unused_async,
    reason = "keeps the signatures of the enabled build"
)]
use ours_tls_options::{InboundTLSOptions, OutboundTLSOptions};
use std::{io, sync::Arc};

use crate::CertificateOptions;
use tokio::{
    io::{AsyncRead, AsyncWrite},
    net::TcpStream,
};

const UNAVAILABLE: &str = "TLS is not built in (feature `tls`); available: (none)";

pub mod roots {
    use super::*;
    #[derive(Debug)]
    pub struct Certificates;
    pub enum Loaded {}
    fn validate(options: Option<&CertificateOptions>) -> Result<(), String> {
        if options.is_some_and(|o| {
            let inert = CertificateOptions {
                store: o.store.clone(),
                ..Default::default()
            };
            (o.store != "none" && !o.store.is_empty()) || o != &inert
        }) {
            Err(UNAVAILABLE.into())
        } else {
            Ok(())
        }
    }
    impl Certificates {
        pub fn new(options: Option<&CertificateOptions>) -> Result<Arc<Self>, String> {
            validate(options)?;
            Ok(Arc::new(Self))
        }
        pub fn with_clock(
            options: Option<&CertificateOptions>,
            _clock: ours_clock::Clock,
        ) -> Result<Arc<Self>, String> {
            Self::new(options)
        }
        pub fn clock(&self) -> ours_clock::Clock {
            ours_clock::Clock::default()
        }
        pub fn prepare(
            &self,
            options: Option<&CertificateOptions>,
        ) -> Result<Option<Loaded>, String> {
            validate(options)?;
            Ok(None)
        }
        pub fn set(&self, loaded: Loaded) {
            match loaded {}
        }
        pub fn watch(self: &Arc<Self>) {}
        pub fn stop(&self) {}
    }
}
pub use roots::Certificates;
pub trait Site: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> Site for T {}
pub type Dial =
    Arc<dyn Fn(String, u16) -> crate::BoxFuture<io::Result<Box<dyn Site>>> + Send + Sync>;

pub struct Client;
pub enum Server {}
pub use ours_tls13::NoTlsStream;

// QUIC can enable the low-level TLS implementation independently of this module.
pub type KernelStream = NoTlsStream<TcpStream>;
pub type ClientStream<S> = NoTlsStream<S>;
pub type ServerStream<S> = NoTlsStream<S>;

impl Client {
    pub fn new(
        _options: &OutboundTLSOptions,
        _server_address: &str,
        _certificates: &Arc<Certificates>,
    ) -> Result<Self, String> {
        Err(UNAVAILABLE.into())
    }
    pub fn http(
        options: &OutboundTLSOptions,
        _certificates: &Arc<Certificates>,
    ) -> Result<Self, String> {
        let defaults = OutboundTLSOptions {
            enabled: options.enabled,
            ..Default::default()
        };
        if options == &defaults {
            Ok(Self)
        } else {
            Err(UNAVAILABLE.into())
        }
    }
    pub fn with_session_id(self, _seal: ours_tls_options::SessionIdSeal) -> Result<Self, String> {
        Err(UNAVAILABLE.into())
    }
    pub fn kernel(&self) -> (bool, bool) {
        (false, false)
    }
    pub async fn connect<S: AsyncRead + AsyncWrite + Unpin + Send + 'static>(
        &self,
        _stream: S,
    ) -> io::Result<ClientStream<S>> {
        Err(io::Error::new(io::ErrorKind::Unsupported, UNAVAILABLE))
    }
    pub async fn connect_to<S: AsyncRead + AsyncWrite + Unpin + Send + 'static>(
        &self,
        _stream: S,
        _host: &str,
    ) -> io::Result<ClientStream<S>> {
        Err(io::Error::new(io::ErrorKind::Unsupported, UNAVAILABLE))
    }
    pub async fn connect_inner<S: AsyncRead + AsyncWrite + Unpin + Send + 'static>(
        &self,
        _stream: S,
    ) -> io::Result<S> {
        Err(io::Error::new(io::ErrorKind::Unsupported, UNAVAILABLE))
    }
    pub async fn connect_tcp(&self, _tcp: TcpStream, _kernel: bool) -> io::Result<crate::TcpTls> {
        Err(io::Error::new(io::ErrorKind::Unsupported, UNAVAILABLE))
    }
}
impl Server {
    pub fn new(_options: &InboundTLSOptions) -> Result<Arc<Self>, String> {
        Err(UNAVAILABLE.into())
    }
    pub fn timed(
        _options: &InboundTLSOptions,
        _clock: ours_clock::Clock,
    ) -> Result<Arc<Self>, String> {
        Err(UNAVAILABLE.into())
    }
    pub fn with_compatibility(
        _options: &InboundTLSOptions,
        _compatible: bool,
    ) -> Result<Arc<Self>, String> {
        Err(UNAVAILABLE.into())
    }
    pub fn kernel(&self) -> (bool, bool) {
        match *self {}
    }
    pub fn watch(self: &Arc<Self>) {
        match **self {}
    }
    pub fn stop(&self) {
        match *self {}
    }
    pub async fn accept<S: AsyncRead + AsyncWrite + Unpin + Send + 'static>(
        &self,
        _stream: S,
    ) -> io::Result<ServerStream<S>> {
        match *self {}
    }
    pub async fn accept_stream<S: AsyncRead + AsyncWrite + Unpin + Send + 'static>(
        &self,
        _stream: S,
    ) -> io::Result<crate::AcceptedStream> {
        match *self {}
    }
    pub async fn accept_tcp(
        &self,
        _tcp: TcpStream,
        _kernel: bool,
    ) -> io::Result<(crate::TcpTls, String)> {
        match *self {}
    }
}
pub fn browser(_options: &OutboundTLSOptions) -> Option<&'static str> {
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn omitted_handshakes_fail_before_io() {
        let certificates = Certificates::new(None).unwrap();
        let client = Client::new(
            &OutboundTLSOptions {
                enabled: true,
                ..Default::default()
            },
            "example.com",
            &certificates,
        )
        .err()
        .unwrap();
        let server = Server::new(&InboundTLSOptions {
            enabled: true,
            ..Default::default()
        })
        .err()
        .unwrap();
        assert!(
            client.contains("not built in") && client.contains("tls"),
            "{client}"
        );
        assert!(
            server.contains("not built in") && server.contains("tls"),
            "{server}"
        );
    }

    #[test]
    fn plain_http_defaults_need_no_tls_but_explicit_tls_settings_fail() {
        let certificates = Certificates::new(None).unwrap();
        assert!(Client::http(&OutboundTLSOptions::default(), &certificates).is_ok());
        let options = OutboundTLSOptions {
            server_name: "example.com".into(),
            ..Default::default()
        };
        assert!(Client::http(&options, &certificates).is_err());
    }

    #[test]
    fn omitted_certificate_loading_fails_instead_of_ignoring_files() {
        let error = Certificates::new(Some(&CertificateOptions {
            certificate_path: vec!["missing.pem".into()].into(),
            ..Default::default()
        }))
        .err()
        .unwrap();
        assert!(error.contains("not built in"), "{error}");
    }
}
