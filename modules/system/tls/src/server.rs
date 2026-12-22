//! The TLS server of an inbound (`std_server.go` in sing-box 1.14.4). The certificate, key and
//! client CA files it names are read again when they change.

use ours_api::dial::Dialer;
use ours_api::lock;
use std::collections::{HashMap, HashSet};
use std::io;
use std::pin::Pin;
use std::sync::{Arc, Mutex, Weak};
use std::task::{Context, Poll};
use std::time::{Duration, SystemTime};

use arc_swap::ArcSwap;
use ours_net_sys::watch::Watcher;
use ours_tls_options::{ClientAuthType, InboundRealityOptions, InboundTLSOptions};
use rustls::ServerConfig;
use rustls::crypto::CryptoProvider;
use rustls::server::danger::ClientCertVerifier;
use rustls::server::{ClientHello, ResolvesServerCert, WebPkiClientVerifier};
use rustls::sign::CertifiedKey;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::TcpStream;
use tokio::task::AbortHandle;
use tokio_rustls::LazyConfigAcceptor;
use tracing::{error, info, warn};

use crate::TcpTls;
use crate::keypair;
use crate::tls13::{self, Accepted, Dial, RealityServer};
use crate::verify::AnyClient;
use ours_clock::Clock;

pub struct Server {
    options: InboundTLSOptions,
    mode: Mode,
    /// What rustls's key log collects for a connection handed to the kernel.
    secrets: Arc<crate::ktls::Secrets>,
    handshake_timeout: Duration,
    watching: Mutex<Vec<AbortHandle>>,
    /// The time certificates are checked and made at.
    clock: Clock,
}

enum Mode {
    Rustls(ArcSwap<ServerConfig>),
    Reality(Box<RealityServer>),
}

impl Server {
    /// A server whose REALITY handshake server, if any, is reached over plain TCP.
    pub fn new(options: &InboundTLSOptions) -> Result<Arc<Server>, String> {
        Server::timed(options, Clock::default(), None)
    }

    /// As `new`, reading the time from `clock`, and reaching a REALITY handshake server
    /// through `site` if given.
    pub fn timed(
        options: &InboundTLSOptions,
        clock: Clock,
        site: Option<Arc<dyn Dialer>>,
    ) -> Result<Arc<Server>, String> {
        let dial = site.map_or_else(direct_dial, dial_through);
        Server::build(options, dial, true, clock)
    }

    /// As `new`, for a protocol that says whether its connections are ones kTLS helps.
    pub fn with_compatibility(
        options: &InboundTLSOptions,
        ktls_compatible: bool,
    ) -> Result<Arc<Server>, String> {
        Server::build(options, direct_dial(), ktls_compatible, Clock::default())
    }

    fn build(
        options: &InboundTLSOptions,
        dial: Dial,
        ktls_compatible: bool,
        clock: Clock,
    ) -> Result<Arc<Server>, String> {
        #[cfg(not(feature = "unstable-ktls"))]
        if options.ktls.tx || options.ktls.rx {
            return Err(
                "kTLS is not built in: it is unstable; build with `--features unstable-ktls`"
                    .into(),
            );
        }
        crate::ktls_warnings(options.ktls.tx, options.ktls.rx, ktls_compatible);
        let secrets = Arc::new(crate::ktls::Secrets::default());
        let mode = match options.reality.as_ref() {
            Some(reality) => {
                Mode::Reality(Box::new(reality_server(options, reality, dial, &clock)?))
            }
            None => Mode::Rustls(ArcSwap::from_pointee(build(
                options,
                Arc::clone(&secrets),
                &clock,
            )?)),
        };
        Ok(Arc::new(Server {
            options: options.clone(),
            mode,
            secrets,
            handshake_timeout: crate::handshake_timeout(options.handshake_timeout),
            watching: Mutex::new(Vec::new()),
            clock,
        }))
    }

    /// Runs the handshake over `stream`. A REALITY server passes a connection that is not from
    /// its clients through to the handshake server, and fails once that is over.
    pub async fn accept<S: AsyncRead + AsyncWrite + Unpin + Send + 'static>(
        &self,
        stream: S,
    ) -> io::Result<ServerStream<S>> {
        let (tx, rx) = (self.options.ktls.tx, self.options.ktls.rx);
        if tx || rx {
            let tcp = crate::ktls::as_tcp(stream)?;
            return Ok(crate::ktls::same(self.kernel_accept(tcp, tx, rx).await?));
        }
        match &self.mode {
            Mode::Rustls(config) => {
                // The connection stays with rustls: its secrets are not wanted.
                let mut config = ServerConfig::clone(&config.load());
                config.key_log = Arc::new(rustls::NoKeyLog);
                let accepting = rustls_accept(Arc::new(config), stream);
                match tokio::time::timeout(self.handshake_timeout, accepting).await {
                    Ok(result) => result
                        .map(|stream| ServerStream::Rustls(Box::new(stream)))
                        .map_err(crate::handshake_error),
                    Err(_) => Err(io::Error::new(
                        io::ErrorKind::TimedOut,
                        "TLS handshake: timed out",
                    )),
                }
            }
            Mode::Reality(reality) => match reality.accept(stream, self.handshake_timeout).await? {
                Accepted::Authenticated(stream, server_name) => {
                    Ok(ServerStream::Own(stream, server_name))
                }
                Accepted::Forwarded(why) => Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    format!("REALITY: passed to the site: {why}"),
                )),
            },
        }
    }

    /// Runs the handshake as `accept` over a stream that need not be a socket, such as one
    /// another inbound hands over.
    pub async fn accept_stream<S: AsyncRead + AsyncWrite + Unpin + Send + 'static>(
        &self,
        stream: S,
    ) -> io::Result<crate::AcceptedStream> {
        let stream = Box::pin(self.accept(stream)).await?;
        let server_name = stream.server_name().unwrap_or_default().to_string();
        let alpn = stream
            .alpn_protocol()
            .map(|alpn| String::from_utf8_lossy(alpn).into_owned())
            .unwrap_or_default();
        Ok(crate::AcceptedStream {
            stream: Box::new(stream),
            server_name,
            alpn,
        })
    }

    /// The handshake, then the keys handed to the kernel.
    async fn kernel_accept(
        &self,
        tcp: TcpStream,
        tx: bool,
        rx: bool,
    ) -> io::Result<ServerStream<TcpStream>> {
        match self.own_accept(tcp, (tx, rx)).await? {
            (TcpTls::Own(stream), server_name) => Ok(ServerStream::Own(stream, server_name)),
            (TcpTls::Other(..), _) => unreachable!("kernel TLS is TLS 1.3"),
        }
    }

    /// The rustls configuration for a QUIC endpoint, which carries TLS itself: `alpn` unless
    /// the options name protocols, early data allowed. REALITY and kTLS shape TLS over TCP and
    /// are refused. A certificate read from files follows them as [`Server::watch`] rebuilds it;
    /// the rest of the configuration, the client certificates' CA among it, stays as built.
    pub fn quic(self: &Arc<Self>, alpn: &[&str]) -> Result<ServerConfig, String> {
        let Mode::Rustls(config) = &self.mode else {
            return Err("REALITY is not supported over QUIC".to_string());
        };
        if self.options.ktls.tx || self.options.ktls.rx {
            return Err("kTLS is not supported over QUIC".to_string());
        }
        let mut config = ServerConfig::clone(&config.load());
        if config.alpn_protocols.is_empty() {
            config.alpn_protocols = alpn
                .iter()
                .map(|protocol| protocol.as_bytes().to_vec())
                .collect();
        }
        config.max_early_data_size = u32::MAX;
        config.key_log = Arc::new(rustls::NoKeyLog);
        if !self.options.certificate_path.is_empty() || !self.options.key_path.is_empty() {
            let live = Live {
                server: Arc::clone(self),
                watching: std::sync::atomic::AtomicBool::new(false),
            };
            live.watch();
            config.cert_resolver = Arc::new(live);
        }
        Ok(config)
    }

    /// The directions `kernel_tx` and `kernel_rx` hand to the kernel.
    pub fn kernel(&self) -> (bool, bool) {
        (self.options.ktls.tx, self.options.ktls.rx)
    }

    /// Runs the handshake over a TCP connection, as `accept`; gives the name the client asked
    /// for too. TLS 1.3 is carried on by this crate's own stream, which a protocol can reach
    /// under; if `kernel`, the kernel takes over the directions the options ask for.
    pub async fn accept_tcp(&self, tcp: TcpStream, kernel: bool) -> io::Result<(TcpTls, String)> {
        // The handshake state is much larger than the established connection. Callers
        // often keep their future alive through a relay, so do not embed it in that future.
        Box::pin(self.own_accept(
            tcp,
            if kernel {
                self.kernel()
            } else {
                (false, false)
            },
        ))
        .await
    }

    async fn own_accept(
        &self,
        tcp: TcpStream,
        (tx, rx): (bool, bool),
    ) -> io::Result<(TcpTls, String)> {
        let (stream, server_name) = match &self.mode {
            Mode::Rustls(config) => {
                let accepting = rustls_accept(
                    config.load_full(),
                    crate::ktls::Boundary::new(tcp).keeping(),
                );
                let mut stream = match tokio::time::timeout(self.handshake_timeout, accepting).await
                {
                    Ok(result) => result.map_err(crate::handshake_error)?,
                    Err(_) => {
                        return Err(io::Error::new(
                            io::ErrorKind::TimedOut,
                            "TLS handshake: timed out",
                        ));
                    }
                };
                if stream.get_ref().1.protocol_version() != Some(rustls::ProtocolVersion::TLSv1_3) {
                    if tx || rx {
                        return Err(io::Error::other(
                            "initialize kernel TLS: kernel TLS needs TLS 1.3",
                        ));
                    }
                    stream.get_mut().0.stop_keeping();
                    let server_name = stream
                        .get_ref()
                        .1
                        .server_name()
                        .unwrap_or_default()
                        .to_string();
                    let alpn = stream.get_ref().1.alpn_protocol().map(<[u8]>::to_vec);
                    return Ok((TcpTls::Other(Box::new(stream), alpn), server_name));
                }
                crate::ktls::server_own(stream, &self.secrets).await?
            }
            Mode::Reality(reality) => match reality.accept(tcp, self.handshake_timeout).await? {
                Accepted::Authenticated(stream, server_name) => (*stream, server_name),
                Accepted::Forwarded(why) => {
                    return Err(io::Error::new(
                        io::ErrorKind::PermissionDenied,
                        format!("REALITY: passed to the site: {why}"),
                    ));
                }
            },
        };
        let stream = if tx || rx {
            crate::ktls::into_kernel(stream, tx, rx).await?
        } else if ours_net_sys::zerocopy::all() {
            stream.with_zerocopy()
        } else {
            stream
        };
        Ok((TcpTls::Own(Box::new(stream)), server_name))
    }

    /// Builds the configuration again whenever one of its files changes; called inside a
    /// runtime, until [`Server::stop`].
    pub fn watch(self: &Arc<Self>) {
        self.unwatch();
        let options = &self.options;
        let mut paths: Vec<&String> = [&options.certificate_path, &options.key_path]
            .into_iter()
            .filter(|path| !path.is_empty())
            .collect();
        paths.extend(options.client_auth.certificate_path.iter());
        let mut handles = Vec::new();
        for path in paths {
            match crate::absolute(path).and_then(|path| Watcher::new(&path)) {
                Ok(watcher) => handles.push(
                    ours_api::task::spawn(rebuild(Arc::downgrade(self), watcher)).abort_handle(),
                ),
                Err(error) => warn!("create fsnotify watcher: {path}: {error}"),
            }
        }
        *lock(&self.watching) = handles;
    }

    /// Stops watching the files and ends the visitors a REALITY server passed to the site.
    pub fn stop(&self) {
        if let Mode::Reality(reality) = &self.mode {
            reality.stop();
        }
        self.unwatch();
    }

    fn unwatch(&self) {
        for handle in lock(&self.watching).drain(..) {
            handle.abort();
        }
    }
}

impl Drop for Server {
    fn drop(&mut self) {
        self.stop();
    }
}

/// The certificate of a [`Server`] as it is now, for a QUIC endpoint, which holds its rustls
/// configuration for good. It watches the files while the endpoint lives, from the first moment
/// a runtime is there to watch them in.
struct Live {
    server: Arc<Server>,
    watching: std::sync::atomic::AtomicBool,
}

impl Live {
    fn watch(&self) {
        if tokio::runtime::Handle::try_current().is_ok()
            && !self
                .watching
                .swap(true, std::sync::atomic::Ordering::AcqRel)
        {
            self.server.watch();
        }
    }
}

impl std::fmt::Debug for Live {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Live")
    }
}

impl ResolvesServerCert for Live {
    fn resolve(&self, hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        self.watch();
        let Mode::Rustls(config) = &self.server.mode else {
            return None;
        };
        config.load().cert_resolver.resolve(hello)
    }
}

async fn rebuild(server: Weak<Server>, mut watcher: Watcher) {
    loop {
        if let Err(error) = watcher.changed().await {
            error!("watch TLS certificate: {error}");
            return;
        }
        let Some(server) = server.upgrade() else {
            return;
        };
        let Mode::Rustls(current) = &server.mode else {
            return;
        };
        match build(&server.options, Arc::clone(&server.secrets), &server.clock) {
            Ok(config) => {
                current.store(Arc::new(config));
                info!("reloaded TLS certificate");
            }
            Err(error) => error!("reload certificate: {error}"),
        }
    }
}

/// rustls refuses a client with no protocol in common. Go lets one that offers `http/1.1` to a
/// server with `h2` in without ALPN (golang/go#46310), and so does this.
async fn rustls_accept<S: AsyncRead + AsyncWrite + Unpin>(
    config: Arc<ServerConfig>,
    stream: S,
) -> io::Result<tokio_rustls::server::TlsStream<S>> {
    let start = LazyConfigAcceptor::new(rustls::server::Acceptor::default(), stream).await?;
    let fallback = start.client_hello().alpn().is_some_and(|offered| {
        http11_fallback(&config.alpn_protocols, &offered.collect::<Vec<_>>())
    });
    let config = if fallback {
        let mut config = ServerConfig::clone(&config);
        config.alpn_protocols.clear();
        Arc::new(config)
    } else {
        config
    };
    start.into_stream(config).await
}

/// Go's `negotiateALPN`: no protocol in common, `h2` ours and `http/1.1` theirs.
fn http11_fallback(ours: &[Vec<u8>], offered: &[&[u8]]) -> bool {
    !ours
        .iter()
        .any(|protocol| offered.contains(&protocol.as_slice()))
        && ours.iter().any(|protocol| protocol == b"h2")
        && offered.contains(&&b"http/1.1"[..])
}

fn build(
    options: &InboundTLSOptions,
    secrets: Arc<crate::ktls::Secrets>,
    clock: &Clock,
) -> Result<ServerConfig, String> {
    reject_unimplemented(options)?;
    let provider = crate::provider(&options.cipher_suites, &options.curve_preferences)?;
    let versions = crate::versions(&options.min_version, &options.max_version)?;
    let verifier = client_verifier(options, &provider)?;
    let builder = ServerConfig::builder_with_details(
        Arc::clone(&provider),
        Arc::new(crate::verify::Time(clock.clone())),
    )
    .with_protocol_versions(&versions)
    .map_err(|error| error.to_string())?
    .with_client_cert_verifier(verifier);
    let certificate = crate::pem_option(
        &options.certificate,
        &options.certificate_path,
        "certificate",
    )?;
    let key = crate::pem_option(&options.key, &options.key_path, "key")?;
    let mut config = match (certificate, key) {
        (None, None) if options.insecure => builder.with_cert_resolver(Arc::new(SelfSigned {
            provider,
            issued: Mutex::default(),
            clock: clock.clone(),
        })),
        (None, _) => return Err("missing certificate".to_string()),
        (_, None) => return Err("missing key".to_string()),
        (Some(certificate), Some(key)) => {
            let (chain, key) = crate::key_pair(&certificate, &key)
                .map_err(|error| format!("parse x509 key pair: {error}"))?;
            builder
                .with_single_cert(chain, key)
                .map_err(|error| format!("parse x509 key pair: {error}"))?
        }
    };
    config.alpn_protocols = options
        .alpn
        .iter()
        .map(|protocol| protocol.as_bytes().to_vec())
        .collect();
    // Kept for every connection: one that a protocol needs to reach under, or hands to the
    // kernel, is carried on by this crate's own stream from its keys.
    config.enable_secret_extraction = true;
    config.key_log = secrets;
    // rustls takes the client's order, as Go does when the client puts ChaCha20 first; only the
    // suites this server offers limit the choice.
    config.ignore_client_order = false;
    Ok(config)
}

/// Go's `ClientAuth` as sing-box sets it: client certificates or their pinned keys turn on
/// verification, and pinned keys stand in for the chain.
fn client_verifier(
    options: &InboundTLSOptions,
    provider: &Arc<CryptoProvider>,
) -> Result<Arc<dyn ClientCertVerifier>, String> {
    let any = |mandatory, pins| -> Arc<dyn ClientCertVerifier> {
        Arc::new(AnyClient {
            mandatory,
            pins,
            algorithms: provider.signature_verification_algorithms,
        })
    };
    let mut auth = options.client_auth.mode;
    if auth == ClientAuthType::NoClientCert
        && (!options.client_auth.certificate.is_empty()
            || !options.client_auth.certificate_path.is_empty())
    {
        auth = ClientAuthType::RequireAndVerifyClientCert;
    }
    let mandatory = match auth {
        ClientAuthType::NoClientCert => return Ok(WebPkiClientVerifier::no_client_auth()),
        ClientAuthType::RequestClientCert => return Ok(any(false, Vec::new())),
        ClientAuthType::RequireAnyClientCert => return Ok(any(true, Vec::new())),
        ClientAuthType::VerifyClientCertIfGiven => false,
        ClientAuthType::RequireAndVerifyClientCert => true,
    };
    let mut roots = rustls::RootCertStore::empty();
    if !options.client_auth.certificate.is_empty() {
        let (added, _) = roots.add_parsable_certificates(crate::certificates(
            options.client_auth.certificate.join("\n").as_bytes(),
        ));
        if added == 0 {
            return Err("invalid client certificate strings".to_string());
        }
    } else if !options.client_auth.certificate_path.is_empty() {
        for path in options.client_auth.certificate_path.iter() {
            let pem = crate::read(path)
                .map_err(|error| format!("read client certificate from {path}: {error}"))?;
            let (added, _) = roots.add_parsable_certificates(crate::certificates(&pem));
            if added == 0 {
                return Err(format!("invalid client certificate file: {path}"));
            }
        }
    } else if !options.client_auth.public_key_sha256.is_empty() {
        let pins = options
            .client_auth
            .public_key_sha256
            .iter()
            .filter_map(|pin| pin.0.clone())
            .collect();
        return Ok(any(mandatory, pins));
    } else {
        return Err(
            "missing client_certificate, client_certificate_path or client_certificate_public_key_sha256 for client authentication"
                .to_string(),
        );
    }
    let builder =
        WebPkiClientVerifier::builder_with_provider(Arc::new(roots), Arc::clone(provider));
    let builder = if mandatory {
        builder
    } else {
        builder.allow_unauthenticated()
    };
    builder
        .build()
        .map_err(|error| format!("client certificates: {error}"))
}

/// sing-box's `NewRealityServer`: what REALITY leaves no room for, and its key, short IDs and
/// handshake server.
fn reality_server(
    options: &InboundTLSOptions,
    reality: &InboundRealityOptions,
    dial: Dial,
    clock: &Clock,
) -> Result<RealityServer, String> {
    crate::versions(&options.min_version, &options.max_version)?;
    crate::provider(&options.cipher_suites, &[])?;
    if !options.curve_preferences.is_empty() {
        return Err("curve preferences is unavailable in reality".to_string());
    }
    if !options.certificate.is_empty()
        || !options.certificate_path.is_empty()
        || !options.client_auth.public_key_sha256.is_empty()
    {
        return Err("certificate is unavailable in reality".to_string());
    }
    if !options.key.is_empty() || !options.key_path.is_empty() {
        return Err("key is unavailable in reality".to_string());
    }
    if options.ech.is_some() {
        return Err("Reality is conflict with ECH".to_string());
    }
    let private_key = crate::base64_url_decode(&reality.private_key)
        .ok_or("decode private key: illegal base64 data")?;
    let private_key: [u8; 32] = private_key
        .try_into()
        .map_err(|_| "invalid private key".to_string())?;
    let mut short_ids = HashSet::new();
    if reality.short_id.is_empty() {
        short_ids.insert([0u8; 8]);
    }
    for (index, text) in reality.short_id.iter().enumerate() {
        let decoded =
            crate::hex_decode(text).ok_or_else(|| format!("decode short_id[{index}]: {text}"))?;
        if decoded.len() > 8 {
            return Err(format!("invalid short_id[{index}]: {text}"));
        }
        let mut short_id = [0u8; 8];
        short_id[..decoded.len()].copy_from_slice(&decoded);
        short_ids.insert(short_id);
    }
    let mldsa65 = match reality.mldsa65_seed.as_str() {
        "" => None,
        seed if seed == reality.private_key => {
            return Err("mldsa65_seed and private_key can not be the same value".to_string());
        }
        seed => {
            let seed =
                crate::base64_url_decode(seed).ok_or("decode mldsa65_seed: illegal base64 data")?;
            let seed: [u8; 32] = seed
                .try_into()
                .map_err(|_| "invalid mldsa65_seed: expected 32 bytes".to_string())?;
            Some(Arc::new(tls13::mldsa65_key(&seed)))
        }
    };
    let max_time_difference = u64::try_from(reality.max_time_difference.as_nanos())
        .map_or(Duration::ZERO, Duration::from_nanos);
    let server = &reality.handshake.server;
    Ok(RealityServer {
        private_key: x25519_dalek::StaticSecret::from(private_key),
        short_ids,
        max_time_difference,
        clock: clock.clone(),
        server_names: HashSet::from([options.server_name.clone()]),
        dest: (server.server.clone(), server.server_port),
        dial,
        mldsa65,
        forwards: Default::default(),
    })
}

/// The REALITY handshake server over plain TCP, as sing-box's dialer without options.
fn direct_dial() -> Dial {
    Arc::new(
        |host: String, port: u16| -> crate::BoxFuture<io::Result<Box<dyn tls13::Site>>> {
            Box::pin(async move {
                let stream = tokio::net::TcpStream::connect((host.as_str(), port)).await?;
                Ok(Box::new(stream) as Box<dyn tls13::Site>)
            })
        },
    )
}

/// The REALITY handshake server through the instance's dialer: its DNS, `detour` and socket
/// options.
fn dial_through(dialer: Arc<dyn Dialer>) -> Dial {
    Arc::new(move |host: String, port: u16| {
        let dialer = Arc::clone(&dialer);
        Box::pin(async move {
            let metadata = ours_api::Metadata::new(
                Arc::from("reality"),
                "tls",
                ours_api::Network::Tcp,
                std::net::SocketAddr::from(([0, 0, 0, 0], 0)),
                ours_api::Destination::from_host(&host, port),
            );
            let stream = dialer.stream(&metadata).await?;
            Ok(Box::new(stream) as Box<dyn tls13::Site>)
        }) as crate::BoxFuture<io::Result<Box<dyn tls13::Site>>>
    })
}

/// A connection after a handshake by either engine.
pub enum ServerStream<S> {
    Rustls(Box<tokio_rustls::server::TlsStream<S>>),
    /// A REALITY connection, with the name the client asked for.
    Own(Box<tls13::TlsStream<S>>, String),
}

impl ServerStream<TcpStream> {
    /// The connection as one splice can relay, if the kernel handles its TLS both ways.
    pub fn into_kernel(self) -> Result<Box<crate::KernelStream>, Self> {
        match self {
            ServerStream::Own(stream, _) if stream.kernel() == (true, true) => Ok(stream),
            other => Err(other),
        }
    }
}

impl<S> ServerStream<S> {
    /// Whether the kernel encrypts what is sent and decrypts what is received.
    pub fn kernel(&self) -> (bool, bool) {
        match self {
            ServerStream::Rustls(_) => (false, false),
            ServerStream::Own(stream, _) => stream.kernel(),
        }
    }

    /// The name the client asked for in SNI.
    pub fn server_name(&self) -> Option<&str> {
        match self {
            ServerStream::Rustls(stream) => stream.get_ref().1.server_name(),
            ServerStream::Own(_, name) => Some(name)
                .filter(|name| !name.is_empty())
                .map(String::as_str),
        }
    }

    pub fn alpn_protocol(&self) -> Option<&[u8]> {
        match self {
            ServerStream::Rustls(stream) => stream.get_ref().1.alpn_protocol(),
            ServerStream::Own(stream, _) => stream.alpn_protocol(),
        }
    }

    /// The TLS 1.3 cipher suite agreed on.
    pub fn cipher_suite(&self) -> Option<u16> {
        match self {
            ServerStream::Rustls(stream) => stream
                .get_ref()
                .1
                .negotiated_cipher_suite()
                .map(|suite| u16::from(suite.suite())),
            ServerStream::Own(stream, _) => stream.cipher_suite(),
        }
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncRead for ServerStream<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        match self.get_mut() {
            ServerStream::Rustls(stream) => Pin::new(stream).poll_read(cx, buf),
            ServerStream::Own(stream, _) => Pin::new(stream).poll_read(cx, buf),
        }
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncWrite for ServerStream<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        match self.get_mut() {
            ServerStream::Rustls(stream) => Pin::new(stream).poll_write(cx, buf),
            ServerStream::Own(stream, _) => Pin::new(stream).poll_write(cx, buf),
        }
    }

    fn poll_write_vectored(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        match self.get_mut() {
            ServerStream::Rustls(stream) => Pin::new(stream).poll_write_vectored(cx, bufs),
            ServerStream::Own(stream, _) => Pin::new(stream).poll_write_vectored(cx, bufs),
        }
    }

    fn is_write_vectored(&self) -> bool {
        match self {
            ServerStream::Rustls(stream) => stream.is_write_vectored(),
            ServerStream::Own(stream, _) => stream.is_write_vectored(),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            ServerStream::Rustls(stream) => Pin::new(stream).poll_flush(cx),
            ServerStream::Own(stream, _) => Pin::new(stream).poll_flush(cx),
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            ServerStream::Rustls(stream) => Pin::new(stream).poll_shutdown(cx),
            ServerStream::Own(stream, _) => Pin::new(stream).poll_shutdown(cx),
        }
    }
}

fn reject_unimplemented(options: &InboundTLSOptions) -> Result<(), String> {
    let unimplemented = [(options.ech.is_some(), "ech")];
    match unimplemented.iter().find(|(set, _)| *set) {
        Some((_, name)) => Err(format!("tls.{name}: not implemented yet")),
        None => Ok(()),
    }
}

/// Names a certificate is kept for at most; past that the oldest are made again.
const SELF_SIGNED_NAMES: usize = 64;

/// A certificate made for the name each client asks for, kept until it is about to expire.
#[derive(Debug)]
struct SelfSigned {
    provider: Arc<CryptoProvider>,
    issued: Mutex<HashMap<String, (Arc<CertifiedKey>, SystemTime)>>,
    clock: Clock,
}

impl ResolvesServerCert for SelfSigned {
    fn resolve(&self, hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        let name = hello.server_name().unwrap_or_default().to_string();
        let now = self.clock.now();
        if let Some((key, expires)) = lock(&self.issued).get(&name)
            && *expires > now + Duration::from_secs(60)
        {
            return Some(Arc::clone(key));
        }
        // Made outside the lock: a client changing its name each hello must not queue every
        // handshake behind a key generation.
        let generated = match keypair::generate(&name, now) {
            Ok(generated) => generated,
            Err(error) => {
                error!("generate certificate for {name}: {error}");
                return None;
            }
        };
        let key =
            CertifiedKey::from_der(vec![generated.certificate], generated.key, &self.provider)
                .ok()?;
        let key = Arc::new(key);
        let mut issued = lock(&self.issued);
        if issued.len() >= SELF_SIGNED_NAMES {
            issued.retain(|_, (_, expires)| *expires > now);
            if issued.len() >= SELF_SIGNED_NAMES {
                issued.clear();
            }
        }
        issued.insert(name, (Arc::clone(&key), generated.expires));
        Some(key)
    }
}

#[cfg(test)]
mod tests {
    use ours_tls_options::{InboundTLSOptions, OutboundTLSOptions};

    use super::*;
    use crate::{Certificates, Client};

    /// A handshake whose connection stays with rustls leaves no traffic secret behind.
    #[tokio::test]
    async fn a_connection_left_to_rustls_logs_no_secrets() {
        let server = Server::new(&InboundTLSOptions {
            insecure: true,
            ..Default::default()
        })
        .unwrap();
        let options = OutboundTLSOptions {
            insecure: true,
            server_name: "example.com".to_string(),
            ..Default::default()
        };
        let client = Client::new(&options, "", &Certificates::new(None).unwrap()).unwrap();
        let (near, far) = tokio::io::duplex(64 * 1024);
        let (served, connected) = tokio::join!(server.accept(far), client.connect(near));
        served.unwrap();
        connected.unwrap();
        assert_eq!(server.secrets.waiting(), 0, "server");
        assert_eq!(client.logged_secrets(), 0, "client");
    }
}
