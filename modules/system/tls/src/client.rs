//! The TLS client of an outbound or a download (`std_client.go` in sing-box 1.14.4).

use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use ours_tls_options::{OutboundRealityOptions, OutboundTLSOptions};
use rustls::ClientConfig;
use rustls::client::WebPkiServerVerifier;
use rustls::pki_types::ServerName;
use rustls::sign::CertifiedKey;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;

use crate::TcpTls;
use crate::roots::Certificates;
use crate::tls13;
use crate::verify::{Roots, ServerVerifier};

enum Engine {
    /// The connector whose key log keeps traffic secrets, for connections this crate's own
    /// stream carries on, and one that keeps none, for connections that stay with rustls.
    Rustls {
        own: TlsConnector,
        plain: TlsConnector,
    },
    /// The TLS 1.3 client of this crate, for uTLS fingerprints.
    Own(Arc<tls13::Config>),
}

/// A connection after a handshake by either engine.
pub enum ClientStream<S> {
    Rustls(Box<tokio_rustls::client::TlsStream<S>>),
    Own(Box<tls13::TlsStream<S>>),
    #[doc(hidden)]
    Fragmented(Box<tokio_rustls::client::TlsStream<crate::ktls::Boundary<S>>>),
}

impl<S> ClientStream<S> {
    /// The stream under the TLS, for a protocol that only needed the handshake seen.
    pub fn into_inner(self) -> S {
        match self {
            ClientStream::Rustls(stream) => stream.into_inner().0,
            ClientStream::Own(stream) => stream.into_inner(),
            ClientStream::Fragmented(stream) => stream.into_inner().0.io,
        }
    }
}

impl ClientStream<TcpStream> {
    /// The connection as one splice can relay, if the kernel handles its TLS both ways.
    pub fn into_kernel(self) -> Result<Box<crate::KernelStream>, Self> {
        match self {
            ClientStream::Own(stream) if stream.kernel() == (true, true) => Ok(stream),
            other => Err(other),
        }
    }
}

impl<S> ClientStream<S> {
    /// Whether the kernel encrypts what is sent and decrypts what is received.
    pub fn kernel(&self) -> (bool, bool) {
        match self {
            ClientStream::Rustls(_) | ClientStream::Fragmented(_) => (false, false),
            ClientStream::Own(stream) => stream.kernel(),
        }
    }

    /// The protocol ALPN agreed on.
    pub fn alpn_protocol(&self) -> Option<&[u8]> {
        match self {
            ClientStream::Rustls(stream) => stream.get_ref().1.alpn_protocol(),
            ClientStream::Own(stream) => stream.alpn_protocol(),
            ClientStream::Fragmented(stream) => stream.get_ref().1.alpn_protocol(),
        }
    }

    /// The TLS 1.3 cipher suite agreed on.
    pub fn cipher_suite(&self) -> Option<u16> {
        match self {
            ClientStream::Rustls(stream) => stream
                .get_ref()
                .1
                .negotiated_cipher_suite()
                .map(|suite| u16::from(suite.suite())),
            ClientStream::Own(stream) => stream.cipher_suite(),
            ClientStream::Fragmented(stream) => stream
                .get_ref()
                .1
                .negotiated_cipher_suite()
                .map(|suite| u16::from(suite.suite())),
        }
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncRead for ClientStream<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        match self.get_mut() {
            ClientStream::Rustls(stream) => Pin::new(stream).poll_read(cx, buf),
            ClientStream::Own(stream) => Pin::new(stream).poll_read(cx, buf),
            ClientStream::Fragmented(stream) => Pin::new(stream).poll_read(cx, buf),
        }
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncWrite for ClientStream<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        match self.get_mut() {
            ClientStream::Rustls(stream) => Pin::new(stream).poll_write(cx, buf),
            ClientStream::Own(stream) => Pin::new(stream).poll_write(cx, buf),
            ClientStream::Fragmented(stream) => Pin::new(stream).poll_write(cx, buf),
        }
    }

    fn poll_write_vectored(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        match self.get_mut() {
            ClientStream::Rustls(stream) => Pin::new(stream).poll_write_vectored(cx, bufs),
            ClientStream::Own(stream) => Pin::new(stream).poll_write_vectored(cx, bufs),
            ClientStream::Fragmented(stream) => Pin::new(stream).poll_write_vectored(cx, bufs),
        }
    }

    fn is_write_vectored(&self) -> bool {
        match self {
            ClientStream::Rustls(stream) => stream.is_write_vectored(),
            ClientStream::Own(stream) => stream.is_write_vectored(),
            ClientStream::Fragmented(stream) => stream.is_write_vectored(),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            ClientStream::Rustls(stream) => Pin::new(stream).poll_flush(cx),
            ClientStream::Own(stream) => Pin::new(stream).poll_flush(cx),
            ClientStream::Fragmented(stream) => Pin::new(stream).poll_flush(cx),
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            ClientStream::Rustls(stream) => Pin::new(stream).poll_shutdown(cx),
            ClientStream::Own(stream) => Pin::new(stream).poll_shutdown(cx),
            ClientStream::Fragmented(stream) => Pin::new(stream).poll_shutdown(cx),
        }
    }
}

const MISSING_SERVER_NAME: &str = "missing server_name or insecure=true";

pub struct Client {
    engine: Engine,
    disable_sni: bool,
    /// `kernel_tx` and `kernel_rx`.
    kernel: (bool, bool),
    /// What rustls's key log collects for a connection handed to the kernel.
    secrets: Arc<crate::ktls::Secrets>,
    /// `server_name`, else the server's address; none when each connection names its own.
    server_name: Option<ServerName<'static>>,
    handshake_timeout: Duration,
    fragment: crate::fragment::Options,
    /// What a QUIC connection with Chrome's hello verifies the server by and offers.
    chrome_quic: Option<ChromeQuic>,
}

struct ChromeQuic {
    verifier: Arc<ServerVerifier>,
    identity: Option<Arc<CertifiedKey>>,
    alpn: Vec<Vec<u8>>,
    /// Whether the options leave the hello alone: Go's has curves and suites of its own.
    plain: bool,
}

impl Client {
    /// A client for the server at `server_address`, which names the server unless
    /// `server_name` does.
    pub fn new(
        options: &OutboundTLSOptions,
        server_address: &str,
        certificates: &Arc<Certificates>,
    ) -> Result<Client, String> {
        Client::build(options, server_address, certificates, false, &[], true)
    }

    /// A client for HTTP/1.1 downloads: the host of each request names the server unless
    /// `server_name` does, and the only protocol offered is HTTP/1.1.
    pub fn http(
        options: &OutboundTLSOptions,
        certificates: &Arc<Certificates>,
    ) -> Result<Client, String> {
        Client::build(
            options,
            "",
            certificates,
            true,
            &[b"http/1.1".to_vec()],
            false,
        )
    }

    fn build(
        options: &OutboundTLSOptions,
        server_address: &str,
        certificates: &Arc<Certificates>,
        allow_empty_server_name: bool,
        alpn: &[Vec<u8>],
        ktls_compatible: bool,
    ) -> Result<Client, String> {
        reject_unimplemented(options)?;
        if options.fragment.fallback_delay.as_nanos() < 0 {
            return Err("tls.fragment.fallback_delay must not be negative".to_string());
        }
        let fragment = crate::fragment::Options {
            packet: options.fragment.packet,
            record: options.fragment.record,
            delay: if options.fragment.fallback_delay.as_nanos() == 0 {
                Duration::from_millis(500)
            } else {
                Duration::from_nanos(options.fragment.fallback_delay.as_nanos() as u64)
            },
        };
        #[cfg(not(feature = "unstable-ktls"))]
        if options.ktls.tx || options.ktls.rx {
            return Err(
                "kTLS is not built in: it is unstable; build with `--features unstable-ktls`"
                    .into(),
            );
        }
        crate::ktls_warnings(options.ktls.tx, options.ktls.rx, ktls_compatible);
        let name = if options.server_name.is_empty() {
            server_address
        } else {
            options.server_name.as_str()
        };
        if name.is_empty() && !options.insecure && !allow_empty_server_name {
            return Err(MISSING_SERVER_NAME.to_string());
        }
        let server_name = match name {
            "" => None,
            name => Some(
                ServerName::try_from(name.to_string())
                    .map_err(|error| format!("server_name {name}: {error}"))?,
            ),
        };

        let provider = crate::provider(&options.cipher_suites, &options.curve_preferences)?;
        let pins: Vec<Vec<u8>> = options
            .certificate_public_key_sha256
            .iter()
            .filter_map(|pin| pin.0.clone())
            .collect();
        if !pins.is_empty()
            && (!options.certificate.is_empty() || !options.certificate_path.is_empty())
        {
            return Err(
                "certificate_public_key_sha256 is conflict with certificate or certificate_path"
                    .to_string(),
            );
        }
        let own = crate::pem_option(
            &options.certificate,
            &options.certificate_path,
            "certificate",
        )?;
        let roots = match own {
            Some(pem) => {
                let mut roots = rustls::RootCertStore::empty();
                let (added, _) = roots.add_parsable_certificates(crate::certificates(&pem));
                if added == 0 {
                    return Err(format!(
                        "failed to parse certificate:\n\n{}",
                        String::from_utf8_lossy(&pem)
                    ));
                }
                let verifier = WebPkiServerVerifier::builder_with_provider(
                    Arc::new(roots),
                    Arc::clone(&provider),
                )
                .build()
                .map_err(|error| format!("parse certificate: {error}"))?;
                Roots::Own(Some(verifier))
            }
            None => Roots::Store(Arc::clone(certificates) as _),
        };
        // As Go: `insecure` skips the chain, pinned keys replace it, and without SNI the chain is
        // still checked against the name unless `insecure`.
        let check_chain = !options.insecure && (pins.is_empty() || options.disable_sni);
        if let (true, Roots::Store(store)) = (check_chain, &roots) {
            // Warm only a trust store this client uses, during construction rather
            // than blocking its first handshake with system certificate I/O.
            let _ = store.verifier();
        }
        let names = options
            .verify_names
            .iter()
            .map(|name| {
                ServerName::try_from(name.clone())
                    .map_err(|error| format!("verify_names {name}: {error}"))
            })
            .collect::<Result<Vec<_>, _>>()?;
        let pinned = options
            .certificate_sha256
            .iter()
            .map(|hash| {
                crate::hex_decode(&hash.replace(':', ""))
                    .filter(|hash| hash.len() == 32)
                    .ok_or_else(|| {
                        format!(
                            "certificate_sha256 {hash}: expected the 32 bytes of a SHA-256 in hex"
                        )
                    })
            })
            .collect::<Result<Vec<_>, _>>()?;
        let verifier = Arc::new(ServerVerifier {
            pins,
            roots: check_chain.then_some(roots),
            names,
            certificates: pinned,
            provider: Arc::clone(&provider),
            algorithms: provider.signature_verification_algorithms,
            clock: certificates.clock().clone(),
        });
        let certificate = crate::pem_option(
            &options.client.certificate,
            &options.client.certificate_path,
            "client certificate",
        )?;
        let key = crate::pem_option(&options.client.key, &options.client.key_path, "client key")?;
        let identity = match (certificate, key) {
            (Some(certificate), Some(key)) => Some(
                crate::key_pair(&certificate, &key)
                    .map_err(|error| format!("parse client x509 key pair: {error}"))?,
            ),
            (None, None) => None,
            _ => {
                return Err(
                    "client certificate and client key must be provided together".to_string(),
                );
            }
        };
        let alpn: Vec<Vec<u8>> = if alpn.is_empty() {
            options
                .alpn
                .iter()
                .map(|protocol| protocol.as_bytes().to_vec())
                .collect()
        } else {
            alpn.to_vec()
        };
        let handshake_timeout = crate::handshake_timeout(options.handshake_timeout);

        let reality = match options.reality.as_ref() {
            Some(reality) => Some(reality_options(options, reality, certificates.clock())?),
            None => None,
        };
        // REALITY checks a real certificate against the store alone, the TLS options' own
        // verification left aside.
        let verifier = match reality {
            Some(_) => Arc::new(ServerVerifier {
                pins: Vec::new(),
                roots: Some(Roots::Store(Arc::clone(certificates) as _)),
                names: Vec::new(),
                certificates: Vec::new(),
                provider: Arc::clone(&verifier.provider),
                algorithms: verifier.algorithms,
                clock: certificates.clock().clone(),
            }),
            None => verifier,
        };

        let certified = match &identity {
            Some((chain, key)) => {
                let key = provider
                    .key_provider
                    .load_private_key(key.clone_key())
                    .map_err(|error| format!("parse client x509 key pair: {error}"))?;
                Some(Arc::new(CertifiedKey::new(chain.clone(), key)))
            }
            None => None,
        };
        if let Some(utls) = options.utls.as_ref() {
            let preset = tls13::preset(&utls.fingerprint)?;
            if !options.max_version.is_empty()
                && crate::parse_version(&options.max_version)? < 0x0304
            {
                return Err("uTLS speaks TLS 1.3 only, but max_version is older".to_string());
            }
            let sessions = reality.is_none().then(Arc::default);
            let config = tls13::Config {
                preset,
                alpn,
                verifier,
                identity: certified,
                reality,
                session_id: None,
                fragment,
                sessions,
            };
            let kernel = (options.ktls.tx, options.ktls.rx);
            return Ok(Client {
                engine: Engine::Own(Arc::new(config)),
                disable_sni: options.disable_sni,
                kernel,
                secrets: Arc::default(),
                server_name,
                handshake_timeout,
                fragment,
                chrome_quic: None,
            });
        }

        let chrome_quic = ChromeQuic {
            verifier: Arc::clone(&verifier),
            identity: certified,
            alpn: alpn.clone(),
            plain: options.cipher_suites.is_empty() && options.curve_preferences.is_empty(),
        };
        let versions = crate::versions(&options.min_version, &options.max_version)?;
        let builder = ClientConfig::builder_with_details(
            provider,
            Arc::new(crate::verify::Time(certificates.clock().clone())),
        )
        .with_protocol_versions(&versions)
        .map_err(|error| error.to_string())?
        .dangerous()
        .with_custom_certificate_verifier(verifier);
        let mut config = match identity {
            Some((chain, key)) => builder
                .with_client_auth_cert(chain, key)
                .map_err(|error| format!("parse client x509 key pair: {error}"))?,
            None => builder.with_no_client_auth(),
        };
        config.alpn_protocols = alpn;
        config.enable_sni = !options.disable_sni;
        // Kept for every connection: one that a protocol needs to reach under, or hands to the
        // kernel, is carried on by this crate's own stream from its keys.
        config.enable_secret_extraction = true;
        let plain = TlsConnector::from(Arc::new(config.clone()));
        let secrets = Arc::new(crate::ktls::Secrets::default());
        config.key_log = Arc::clone(&secrets) as _;
        Ok(Client {
            engine: Engine::Rustls {
                own: TlsConnector::from(Arc::new(config)),
                plain,
            },
            disable_sni: options.disable_sni,
            kernel: (options.ktls.tx, options.ktls.rx),
            secrets,
            server_name,
            handshake_timeout,
            fragment,
            chrome_quic: Some(chrome_quic),
        })
    }

    /// The rustls configuration and server name for a QUIC connection, which carries TLS
    /// itself: offered `alpn` unless the options name protocols, early data allowed. uTLS,
    /// REALITY, fragmentation and kTLS shape TLS over TCP and are refused.
    pub fn quic(&self, alpn: &[&str]) -> Result<(ClientConfig, ServerName<'static>), String> {
        let Engine::Rustls {
            plain: connector, ..
        } = &self.engine
        else {
            return Err("uTLS and REALITY are not supported over QUIC".to_string());
        };
        if self.fragment.enabled() {
            return Err("TLS fragment is not supported over QUIC".to_string());
        }
        if self.kernel != (false, false) {
            return Err("kTLS is not supported over QUIC".to_string());
        }
        let mut config = ClientConfig::clone(connector.config());
        if config.alpn_protocols.is_empty() {
            config.alpn_protocols = alpn
                .iter()
                .map(|protocol| protocol.as_bytes().to_vec())
                .collect();
        }
        config.enable_early_data = true;
        config.enable_secret_extraction = false;
        config.key_log = Arc::new(rustls::NoKeyLog);
        let server_name = self.server_name.clone().unwrap_or(ServerName::IpAddress(
            std::net::Ipv4Addr::UNSPECIFIED.into(),
        ));
        Ok((config, server_name))
    }

    /// As `quic`, for a QUIC connection whose hello is Chrome's: its TLS configuration, whether
    /// the hello carries the server's name, and the name the certificate must be valid for.
    /// Versions, cipher suites and curves of the options give way to Chrome's.
    pub fn quic_chrome(
        &self,
        alpn: &[&str],
    ) -> Result<(Arc<tls13::Config>, bool, ServerName<'static>), String> {
        self.quic_own(alpn, false)
    }

    /// As `quic_chrome`, with the hello quic-go sends; `None` where the options name cipher
    /// suites or curves, which Go's hello would not show.
    pub fn quic_go(
        &self,
        alpn: &[&str],
    ) -> Result<Option<(Arc<tls13::Config>, bool, ServerName<'static>)>, String> {
        match self.chrome_quic.as_ref().is_some_and(|own| own.plain) {
            true => self.quic_own(alpn, true).map(Some),
            false => self.quic(alpn).map(|_| None),
        }
    }

    fn quic_own(
        &self,
        alpn: &[&str],
        go: bool,
    ) -> Result<(Arc<tls13::Config>, bool, ServerName<'static>), String> {
        let (_, server_name) = self.quic(alpn)?;
        let chrome = self
            .chrome_quic
            .as_ref()
            .ok_or("uTLS and REALITY are not supported over QUIC")?;
        let alpn = match chrome.alpn.is_empty() {
            true => alpn
                .iter()
                .map(|protocol| protocol.as_bytes().to_vec())
                .collect(),
            false => chrome.alpn.clone(),
        };
        let config = tls13::Config {
            preset: match go {
                true => &tls13::quic::GO,
                false => &tls13::quic::CHROME,
            },
            alpn,
            verifier: Arc::clone(&chrome.verifier),
            identity: chrome.identity.clone(),
            reality: None,
            session_id: None,
            fragment: self.fragment,
            sessions: None,
        };
        Ok((Arc::new(config), !self.disable_sni, server_name))
    }

    /// Runs the handshake over `stream`.
    pub async fn connect<S: AsyncRead + AsyncWrite + Unpin + Send + 'static>(
        &self,
        stream: S,
    ) -> io::Result<ClientStream<S>> {
        self.handshake(stream, None).await
    }

    /// Runs the handshake over `stream` to `host`, unless the options name the server.
    pub async fn connect_to<S: AsyncRead + AsyncWrite + Unpin + Send + 'static>(
        &self,
        stream: S,
        host: &str,
    ) -> io::Result<ClientStream<S>> {
        self.handshake(stream, Some(host)).await
    }

    /// Runs the handshake over `stream` and hands it back, for a protocol that only needed
    /// the handshake seen.
    pub async fn connect_inner<S: AsyncRead + AsyncWrite + Unpin + Send + 'static>(
        &self,
        stream: S,
    ) -> io::Result<S> {
        Ok(self.handshake(stream, None).await?.into_inner())
    }

    #[cfg(test)]
    pub(crate) fn logged_secrets(&self) -> usize {
        self.secrets.waiting()
    }

    async fn handshake<S: AsyncRead + AsyncWrite + Unpin + Send + 'static>(
        &self,
        stream: S,
        host: Option<&str>,
    ) -> io::Result<ClientStream<S>> {
        let server_name = match (&self.server_name, host) {
            (Some(name), _) => name.clone(),
            (None, Some(host)) => ServerName::try_from(host.to_string())
                .map_err(|error| io::Error::new(io::ErrorKind::InvalidInput, error))?,
            // `insecure` without a name: an address sends no SNI.
            (None, None) => ServerName::IpAddress(std::net::Ipv4Addr::UNSPECIFIED.into()),
        };
        if self.kernel != (false, false) {
            let tcp = crate::ktls::as_tcp(stream)?;
            let stream = match tokio::time::timeout(
                self.handshake_timeout,
                self.own_handshake(tcp, server_name, self.kernel),
            )
            .await
            {
                Ok(result) => result?,
                Err(_) => {
                    return Err(io::Error::new(
                        io::ErrorKind::TimedOut,
                        "TLS handshake: timed out",
                    ));
                }
            };
            let TcpTls::Own(stream) = stream else {
                unreachable!("kernel TLS is TLS 1.3")
            };
            return Ok(crate::ktls::same(ClientStream::Own(stream)));
        }
        let nodelay = if self.fragment.packet {
            crate::fragment::nodelay(&stream, true)?
        } else {
            None
        };
        let handshake = async {
            match &self.engine {
                Engine::Rustls { plain, .. } if self.fragment.enabled() => plain
                    .connect(
                        server_name,
                        crate::ktls::Boundary::fragmented(stream, self.fragment),
                    )
                    .await
                    .map(|stream| ClientStream::Fragmented(Box::new(stream)))
                    .map_err(crate::handshake_error),
                Engine::Rustls { plain, .. } => plain
                    .connect(server_name, stream)
                    .await
                    .map(|stream| ClientStream::Rustls(Box::new(stream)))
                    .map_err(crate::handshake_error),
                Engine::Own(config) => {
                    let sni = match (&server_name, self.disable_sni) {
                        (ServerName::DnsName(name), false) => Some(name.as_ref().to_string()),
                        _ => None,
                    };
                    let stream =
                        tls13::connect(config, stream, sni.as_deref(), &server_name).await?;
                    if !stream.verified() {
                        let host = server_name.to_str().into_owned();
                        ours_api::task::spawn(tls13::browse(
                            stream,
                            host.clone(),
                            config.preset.client,
                        ));
                        return Err(io::Error::new(
                            io::ErrorKind::PermissionDenied,
                            format!(
                                "{}; it answered as the site {host}",
                                tls13::REALITY_UNAUTHENTICATED
                            ),
                        ));
                    }
                    Ok(ClientStream::Own(Box::new(stream)))
                }
            }
        };
        let stream = match tokio::time::timeout(self.handshake_timeout, handshake).await {
            Ok(result) => result?,
            Err(_) => {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "TLS handshake: timed out",
                ));
            }
        };
        if let Some(old) = nodelay {
            match &stream {
                ClientStream::Fragmented(stream) => {
                    crate::fragment::nodelay(&stream.get_ref().0.io, old)?;
                }
                ClientStream::Own(stream) => {
                    crate::fragment::nodelay(stream.get_ref(), old)?;
                }
                ClientStream::Rustls(stream) => {
                    crate::fragment::nodelay(stream.get_ref().0, old)?;
                }
            }
        }
        Ok(stream)
    }
}

impl Client {
    /// This client with every ClientHello's session ID filled by `seal`. Only the uTLS engine
    /// builds its own hello, so the options must have asked for a fingerprint.
    pub fn with_session_id(mut self, seal: crate::SessionId) -> Result<Client, String> {
        let Engine::Own(config) = &self.engine else {
            return Err("a session ID of the protocol's own needs utls".to_string());
        };
        self.engine = Engine::Own(Arc::new(tls13::Config {
            preset: config.preset,
            alpn: config.alpn.clone(),
            verifier: Arc::clone(&config.verifier),
            identity: config.identity.clone(),
            reality: config.reality.clone(),
            session_id: Some(seal),
            fragment: config.fragment,
            sessions: None,
        }));
        Ok(self)
    }

    /// The directions `kernel_tx` and `kernel_rx` hand to the kernel.
    pub fn kernel(&self) -> (bool, bool) {
        self.kernel
    }

    /// Runs the handshake over a TCP connection. TLS 1.3 is carried on by this crate's own
    /// stream, which a protocol can reach under; if `kernel`, the kernel takes over the
    /// directions the options ask for.
    pub async fn connect_tcp(&self, tcp: TcpStream, kernel: bool) -> io::Result<TcpTls> {
        let server_name = match &self.server_name {
            Some(name) => name.clone(),
            None => ServerName::IpAddress(std::net::Ipv4Addr::UNSPECIFIED.into()),
        };
        let directions = if kernel { self.kernel } else { (false, false) };
        match tokio::time::timeout(
            self.handshake_timeout,
            Box::pin(self.own_handshake(tcp, server_name, directions)),
        )
        .await
        {
            Ok(result) => result,
            Err(_) => Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "TLS handshake: timed out",
            )),
        }
    }

    /// The handshake, then the keys handed to the kernel for the directions asked.
    async fn own_handshake(
        &self,
        tcp: TcpStream,
        server_name: ServerName<'static>,
        (tx, rx): (bool, bool),
    ) -> io::Result<TcpTls> {
        let nodelay = if self.fragment.packet {
            crate::fragment::nodelay(&tcp, true)?
        } else {
            None
        };
        let stream = match &self.engine {
            Engine::Rustls { own, .. } => {
                let mut stream = own
                    .connect(
                        server_name,
                        crate::ktls::Boundary::fragmented(tcp, self.fragment).keeping(),
                    )
                    .await
                    .map_err(crate::handshake_error)?;
                if stream.get_ref().1.protocol_version() != Some(rustls::ProtocolVersion::TLSv1_3) {
                    if tx || rx {
                        return Err(io::Error::other(
                            "initialize kernel TLS: kernel TLS needs TLS 1.3",
                        ));
                    }
                    if let Some(old) = nodelay {
                        stream.get_ref().0.io.set_nodelay(old)?;
                    }
                    stream.get_mut().0.stop_keeping();
                    let alpn = stream.get_ref().1.alpn_protocol().map(<[u8]>::to_vec);
                    return Ok(TcpTls::Other(Box::new(stream), alpn));
                }
                crate::ktls::client_own(stream, &self.secrets).await?
            }
            Engine::Own(config) => {
                let sni = match (&server_name, self.disable_sni) {
                    (ServerName::DnsName(name), false) => Some(name.as_ref().to_string()),
                    _ => None,
                };
                let stream = tls13::connect(config, tcp, sni.as_deref(), &server_name).await?;
                if !stream.verified() {
                    let host = server_name.to_str().into_owned();
                    ours_api::task::spawn(tls13::browse(
                        stream,
                        host.clone(),
                        config.preset.client,
                    ));
                    return Err(io::Error::new(
                        io::ErrorKind::PermissionDenied,
                        format!(
                            "{}; it answered as the site {host}",
                            tls13::REALITY_UNAUTHENTICATED
                        ),
                    ));
                }
                stream
            }
        };
        if let Some(old) = nodelay {
            stream.get_ref().set_nodelay(old)?;
        }
        let stream = if tx || rx {
            crate::ktls::into_kernel(stream, tx, rx).await?
        } else if ours_net_sys::zerocopy::all() {
            stream.with_zerocopy()
        } else {
            stream
        };
        Ok(TcpTls::Own(Box::new(stream)))
    }
}

/// sing-box's checks of the REALITY options, and the key and short ID they give.
fn reality_options(
    options: &OutboundTLSOptions,
    reality: &OutboundRealityOptions,
    clock: &ours_clock::Clock,
) -> Result<tls13::RealityClient, String> {
    if options.utls.is_none() {
        return Err("reality needs `utls`, as `utls: {fingerprint: chrome}`".to_string());
    }
    if !options.spoof.sni.is_empty() || !options.spoof.method.is_empty() {
        return Err("spoof is unsupported in reality".to_string());
    }
    if !options.verify_names.is_empty() || !options.certificate_sha256.is_empty() {
        return Err("verify_names and certificate_sha256 are unsupported in reality".to_string());
    }
    if options.disable_sni && !options.insecure {
        return Err("disable_sni is unsupported in reality".to_string());
    }
    let public_key = crate::base64_url_decode(&reality.public_key)
        .ok_or("decode public_key: illegal base64 data")?;
    let public_key: [u8; 32] = public_key
        .try_into()
        .map_err(|_| "invalid public_key".to_string())?;
    let decoded = crate::hex_decode(&reality.short_id).ok_or("decode short_id: invalid hex")?;
    if decoded.len() > 8 {
        return Err("invalid short_id".to_string());
    }
    let mut short_id = [0u8; 8];
    short_id[..decoded.len()].copy_from_slice(&decoded);
    let mldsa65_verify = match reality.mldsa65_verify.as_str() {
        "" => None,
        text => {
            let decoded = crate::base64_url_decode(text)
                .ok_or("decode mldsa65_verify: illegal base64 data")?;
            Some(Arc::new(tls13::mldsa65_verify(&decoded).ok_or(
                "invalid mldsa65_verify: expected the 1952 bytes of an ML-DSA-65 public key",
            )?))
        }
    };
    Ok(tls13::RealityClient {
        public_key,
        short_id,
        mldsa65_verify,
        clock: clock.clone(),
    })
}

/// Options of the client this step does not build yet.
fn reject_unimplemented(options: &OutboundTLSOptions) -> Result<(), String> {
    match options.engine.as_str() {
        "" | "go" => {}
        "apple" | "windows" => {
            return Err(format!(
                "{} TLS engine is not supported on this platform",
                options.engine
            ));
        }
        engine => return Err(format!("unknown tls engine: {engine}")),
    }
    let unimplemented = [
        (options.ech.is_some(), "ech"),
        (
            !options.spoof.sni.is_empty() || !options.spoof.method.is_empty(),
            "spoof",
        ),
    ];
    match unimplemented.iter().find(|(set, _)| *set) {
        Some((_, name)) => Err(format!("tls.{name}: not implemented yet")),
        None => Ok(()),
    }
}
