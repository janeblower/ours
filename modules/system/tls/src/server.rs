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
        // rustls takes early data only on a session it keeps itself.
        config.session_storage = rustls::server::ServerSessionMemoryCache::new(256);
        config.ticketer = Arc::new(NoTickets);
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
            Ok(mut config) => {
                // As with Go, the tickets given out stay good; our rustls fork checks the client
                // certificate of a session again before resuming it.
                config.ticketer = Arc::clone(&current.load().ticketer);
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
    let mut provider = Arc::unwrap_or_clone(crate::provider(
        &options.cipher_suites,
        &options.curve_preferences,
    )?);
    provider.cipher_suites.sort_by_key(|suite| {
        GO_ORDER
            .iter()
            .position(|go| *go == suite.suite())
            .unwrap_or(GO_ORDER.len())
    });
    let provider = Arc::new(provider);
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
    // Our rustls fork then chooses as Go does: from `GO_ORDER`, ChaCha20 first for a client
    // that prefers it or a CPU without AES-GCM.
    config.ignore_client_order = false;
    // Go's tickets: one per connection, self-contained, and no TLS 1.2 session IDs.
    config.session_storage = Arc::new(rustls::server::NoServerSessionStorage {});
    config.ticketer = Arc::new(GoTickets::new(clock.clone()));
    config.send_tls13_tickets = 1;
    Ok(config)
}

/// Go crypto/tls's preference among the suites rustls has (`cipherSuitesPreferenceOrder`).
const GO_ORDER: [rustls::CipherSuite; 9] = [
    rustls::CipherSuite::TLS13_AES_128_GCM_SHA256,
    rustls::CipherSuite::TLS13_AES_256_GCM_SHA384,
    rustls::CipherSuite::TLS13_CHACHA20_POLY1305_SHA256,
    rustls::CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
    rustls::CipherSuite::TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
    rustls::CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
    rustls::CipherSuite::TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
    rustls::CipherSuite::TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256,
    rustls::CipherSuite::TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256,
];

/// Tickets as long as Go's for the same session, under Go's keys: a new one daily, each kept for
/// the 7 days a ticket lives (`ticketKeyRotation`, `ticketKeyLifetime`).
#[derive(Debug)]
struct GoTickets {
    clock: Clock,
    /// Newest first, each with the time it was made.
    keys: Mutex<Vec<(SystemTime, Sealer)>>,
}

const TICKET_LIFETIME: Duration = Duration::from_secs(7 * 24 * 60 * 60);
const TICKET_KEY_ROTATION: Duration = Duration::from_secs(24 * 60 * 60);

/// Bytes a [`Sealer`] adds: the nonce and the tag.
const SEALED: usize = 12 + 16;

impl GoTickets {
    fn new(clock: Clock) -> GoTickets {
        GoTickets {
            clock,
            keys: Mutex::default(),
        }
    }

    /// How long ago `made` was; no time if the clock went back.
    fn age(&self, made: SystemTime) -> Duration {
        self.clock.now().duration_since(made).unwrap_or_default()
    }

    /// The length of Go's ticket (`SessionState.Bytes` between a 16-byte IV and a 32-byte MAC)
    /// for the session rustls encoded as `plain` (`ServerSessionValue`: SNI and ALPN hashes,
    /// version, suite, secret, extended master secret, client certificates...); none with client
    /// certificates.
    fn go_len(plain: &[u8]) -> Option<usize> {
        let tls12 = plain.get(8..10)? == [3, 3];
        let secret = usize::from(*plain.get(12)?);
        let certificates = *plain.get(13 + secret + 1)?;
        (certificates == 0).then_some(16 + 25 + secret + if tls12 { 2 } else { 0 } + 32)
    }
}

impl rustls::server::ProducesTickets for GoTickets {
    fn enabled(&self) -> bool {
        true
    }

    fn lifetime(&self) -> u32 {
        TICKET_LIFETIME.as_secs() as u32
    }

    /// Pads `plain` with 0x80 and zeros.
    fn encrypt(&self, plain: &[u8]) -> Option<Vec<u8>> {
        let go = GoTickets::go_len(plain).unwrap_or(0);
        let len = (plain.len() + 1).max(go.saturating_sub(SEALED));
        let mut padded = zeroize::Zeroizing::new(vec![0; len]);
        padded[..plain.len()].copy_from_slice(plain);
        padded[plain.len()] = 0x80;
        let mut keys = lock(&self.keys);
        if keys
            .first()
            .is_none_or(|(made, _)| self.age(*made) >= TICKET_KEY_ROTATION)
        {
            keys.insert(0, (self.clock.now(), Sealer::generate()?));
            keys.retain(|(made, _)| self.age(*made) < TICKET_LIFETIME);
        }
        keys[0].1.seal(&padded)
    }

    fn decrypt(&self, ticket: &[u8]) -> Option<Vec<u8>> {
        let mut padded = zeroize::Zeroizing::new(
            lock(&self.keys)
                .iter()
                .filter(|(made, _)| self.age(*made) < TICKET_LIFETIME)
                .find_map(|(_, sealer)| sealer.open(ticket))?,
        );
        let end = padded.iter().rposition(|byte| *byte != 0)?;
        (padded[end] == 0x80).then(|| {
            padded.truncate(end);
            std::mem::take(&mut *padded)
        })
    }
}

/// ChaCha20-Poly1305 under a random key, the nonce in front: shorter than rustls' own tickets,
/// so that ours fit in the length of Go's.
#[derive(Debug)]
struct Sealer(ring::aead::LessSafeKey);

impl Sealer {
    fn generate() -> Option<Sealer> {
        use ring::rand::SecureRandom;
        let mut key = zeroize::Zeroizing::new([0; 32]);
        ring::rand::SystemRandom::new().fill(&mut *key).ok()?;
        let key = ring::aead::UnboundKey::new(&ring::aead::CHACHA20_POLY1305, &*key).ok()?;
        Some(Sealer(ring::aead::LessSafeKey::new(key)))
    }

    fn seal(&self, plain: &[u8]) -> Option<Vec<u8>> {
        use ring::rand::SecureRandom;
        let mut nonce = [0; 12];
        ring::rand::SystemRandom::new().fill(&mut nonce).ok()?;
        let mut ticket = nonce.to_vec();
        ticket.extend_from_slice(plain);
        let tag = self
            .0
            .seal_in_place_separate_tag(
                ring::aead::Nonce::assume_unique_for_key(nonce),
                ring::aead::Aad::empty(),
                &mut ticket[12..],
            )
            .ok()?;
        ticket.extend_from_slice(tag.as_ref());
        Some(ticket)
    }

    fn open(&self, ticket: &[u8]) -> Option<Vec<u8>> {
        let nonce = ring::aead::Nonce::try_assume_unique_for_key(ticket.get(..12)?).ok()?;
        let mut plain = zeroize::Zeroizing::new(ticket.get(12..)?.to_vec());
        let len = self
            .0
            .open_in_place(nonce, ring::aead::Aad::empty(), &mut plain)
            .ok()?
            .len();
        plain.truncate(len);
        Some(std::mem::take(&mut *plain))
    }
}

/// Turns tickets off, leaving resumption to the session cache.
#[derive(Debug)]
struct NoTickets;

impl rustls::server::ProducesTickets for NoTickets {
    fn enabled(&self) -> bool {
        false
    }

    fn lifetime(&self) -> u32 {
        0
    }

    fn encrypt(&self, _: &[u8]) -> Option<Vec<u8>> {
        None
    }

    fn decrypt(&self, _: &[u8]) -> Option<Vec<u8>> {
        None
    }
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
    use ours_codec::types::Listable;
    use rustls::CipherSuite::*;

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

    // The flight of a Go 1.26 crypto/tls server (`tests/data/go/capture.go`) and ours, message by
    // message: the random, the key share, signatures, Finished and ticket contents differ by nature.
    const GO: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/data/go/");

    fn read(name: &str) -> Vec<u8> {
        std::fs::read(format!("{GO}{name}")).unwrap()
    }

    /// The server's secrets of TLS 1.3 by key log label.
    #[derive(Debug, Default)]
    struct Secrets(Mutex<HashMap<String, Vec<u8>>>);

    impl rustls::KeyLog for Secrets {
        fn log(&self, label: &str, _: &[u8], secret: &[u8]) {
            lock(&self.0).insert(label.to_string(), secret.to_vec());
        }
    }

    fn go_secret(label: &str) -> Vec<u8> {
        let keys = String::from_utf8(read("keys13.txt")).unwrap();
        keys.lines()
            .find_map(|line| line.strip_prefix(label)?.strip_prefix(' '))
            .and_then(|line| line.split(' ').nth(1))
            .map(|hex| crate::hex_decode(hex).unwrap())
            .unwrap()
    }

    /// Ours with Go's certificate and ALPN.
    fn options() -> InboundTLSOptions {
        let pem = |name| std::fs::read_to_string(format!("{GO}../{name}")).unwrap();
        InboundTLSOptions {
            certificate: Listable(vec![pem("server.pem")]),
            key: Listable(vec![pem("server.key")]),
            alpn: Listable(vec!["h2".into(), "http/1.1".into()]),
            ..Default::default()
        }
    }

    /// The server of [`options`], its secrets going to `secrets`.
    fn config(secrets: &Arc<Secrets>) -> Arc<ServerConfig> {
        let mut config = build(&options(), Arc::default(), &Clock::default()).unwrap();
        config.key_log = Arc::clone(secrets) as _;
        Arc::new(config)
    }

    /// HKDF-Expand-Label of TLS 1.3 with SHA-256, for at most one block.
    fn expand(secret: &[u8], label: &str, len: usize) -> Vec<u8> {
        let key = ring::hmac::Key::new(ring::hmac::HMAC_SHA256, secret);
        let mut info = vec![0, len as u8, 6 + label.len() as u8];
        info.extend_from_slice(b"tls13 ");
        info.extend_from_slice(label.as_bytes());
        info.extend_from_slice(&[0, 1]);
        ring::hmac::sign(&key, &info).as_ref()[..len].to_vec()
    }

    fn records(mut flight: &[u8]) -> Vec<&[u8]> {
        let mut out = Vec::new();
        while !flight.is_empty() {
            let (record, rest) =
                flight.split_at(5 + usize::from(u16::from_be_bytes([flight[3], flight[4]])));
            out.push(record);
            flight = rest;
        }
        out
    }

    /// The handshake message in a TLS 1.3 `record`, the `sequence`th sealed with `secret`
    /// (AES-128-GCM-SHA256).
    fn open(secret: &[u8], sequence: u64, record: &[u8]) -> Vec<u8> {
        let key = ring::aead::UnboundKey::new(&ring::aead::AES_128_GCM, &expand(secret, "key", 16));
        let mut nonce = [0; 12];
        nonce.copy_from_slice(&expand(secret, "iv", 12));
        for (byte, seq) in nonce[4..].iter_mut().zip(sequence.to_be_bytes()) {
            *byte ^= seq;
        }
        let mut body = record[5..].to_vec();
        let len = ring::aead::LessSafeKey::new(key.unwrap())
            .open_in_place(
                ring::aead::Nonce::assume_unique_for_key(nonce),
                ring::aead::Aad::from(&record[..5]),
                &mut body,
            )
            .unwrap()
            .len();
        body.truncate(len);
        assert_eq!(body.pop(), Some(22), "a handshake record");
        body
    }

    /// The messages of `flight` up to `last` (a handshake type) if given, each with its record's
    /// type; TLS 1.3 records are opened with the first of `secrets`, those after Finished with
    /// the second. Every record must carry exactly one message.
    fn messages(flight: &[u8], secrets: &[Vec<u8>], last: Option<u8>) -> Vec<(u8, Vec<u8>)> {
        let mut out: Vec<(u8, Vec<u8>)> = Vec::new();
        let (mut epoch, mut sequence) = (0, 0);
        for record in records(flight) {
            let body = match record[0] {
                23 => {
                    let body = open(&secrets[epoch], sequence, record);
                    sequence += 1;
                    if body[0] == 20 {
                        (epoch, sequence) = (epoch + 1, 0);
                    }
                    body
                }
                _ => record[5..].to_vec(),
            };
            if record[0] != 20 {
                let len = 4 + u32::from_be_bytes([0, body[1], body[2], body[3]]) as usize;
                assert_eq!(body.len(), len, "one message in record {}", out.len());
            }
            out.push((record[0], body));
            if last == Some(out.last().unwrap().1[0]) {
                break;
            }
        }
        out
    }

    fn mask(messages: &mut [(u8, Vec<u8>)]) {
        for (record, message) in messages {
            match (*record, message[0]) {
                (20, _) => {}
                (_, 2) => {
                    message[6..38].fill(0);
                    let mut at = 39 + usize::from(message[38]) + 3 + 2;
                    while at < message.len() {
                        let kind = u16::from_be_bytes([message[at], message[at + 1]]);
                        let len =
                            usize::from(u16::from_be_bytes([message[at + 2], message[at + 3]]));
                        if kind == 51 {
                            message[at + 8..at + 4 + len].fill(0);
                        }
                        at += 4 + len;
                    }
                }
                // TLS 1.3 NewSessionTicket: age_add, the ticket.
                (23, 4) => {
                    message[8..12].fill(0);
                    let at = 13 + usize::from(message[12]);
                    let len = usize::from(u16::from_be_bytes([message[at], message[at + 1]]));
                    message[at + 2..at + 2 + len].fill(0);
                }
                // TLS 1.2 NewSessionTicket: the ticket.
                (22, 4) => message[10..].fill(0),
                // TLS 1.2 ServerKeyExchange: the curve and the scheme.
                (_, 12) => {
                    let key = usize::from(message[7]);
                    message[8..8 + key].fill(0);
                    message.truncate(8 + key + 2);
                    message[1..4].fill(0);
                }
                // CertificateVerify: the scheme.
                (_, 15) => {
                    message.truncate(6);
                    message[1..4].fill(0);
                }
                (_, 20) => message.truncate(4),
                _ => {}
            }
        }
    }

    fn assert_same(case: &str, mut ours: Vec<(u8, Vec<u8>)>, mut go: Vec<(u8, Vec<u8>)>) {
        mask(&mut ours);
        mask(&mut go);
        let kinds = |messages: &[(u8, Vec<u8>)]| -> Vec<_> {
            messages
                .iter()
                .map(|(record, message)| (*record, message[0]))
                .collect()
        };
        assert_eq!(
            kinds(&ours),
            kinds(&go),
            "{case}: (record type, handshake type)"
        );
        for (index, ((_, ours), (_, go))) in ours.iter().zip(&go).enumerate() {
            let at = ours.iter().zip(go).position(|(a, b)| a != b);
            assert!(
                ours == go,
                "{case}: message {index} differs at {at:?} (ours {} bytes, Go {})",
                ours.len(),
                go.len()
            );
        }
    }

    /// Ours answering the ClientHello `hello`.
    fn answer(hello: &[u8]) -> (Vec<u8>, Arc<Secrets>) {
        let secrets = Arc::default();
        let mut server = rustls::ServerConnection::new(config(&secrets)).unwrap();
        server.read_tls(&mut &hello[..]).unwrap();
        server.process_new_packets().unwrap();
        let mut flight = Vec::new();
        server.write_tls(&mut flight).unwrap();
        (flight, secrets)
    }

    #[test]
    #[cfg_attr(
        not(target_arch = "x86_64"),
        ignore = "captured where Go prefers AES-GCM"
    )]
    fn the_tls13_flight_is_gos() {
        const LABELS: [&str; 2] = ["SERVER_HANDSHAKE_TRAFFIC_SECRET", "SERVER_TRAFFIC_SECRET_0"];
        let ours = |hello: &[u8]| {
            let (flight, secrets) = answer(hello);
            let secrets = LABELS.map(|label| lock(&secrets.0)[label].clone());
            messages(&flight, &secrets, None)
        };
        let mut go = messages(&read("flight13.bin"), &LABELS.map(go_secret), None);
        assert_eq!(go.last().unwrap().1[0], 4, "Go's ticket is in the flight");
        let mut hello = read("hello13.bin");
        assert_same("TLS 1.3", ours(&hello), go.clone());

        // psk_key_exchange_modes: psk_dhe_ke turned to psk_ke, for which Go has no tickets.
        let modes = [0, 45, 0, 2, 1, 1];
        let at = hello.windows(6).position(|bytes| bytes == modes).unwrap();
        hello[at + 5] = 0;
        go.pop();
        assert_same("TLS 1.3 without psk_dhe_ke", ours(&hello), go);
    }

    /// The ticket comes before the client's second flight, or after it if the server asked for a
    /// certificate.
    #[test]
    fn records_go_in_the_flights_of_gos() {
        let build = |options| Arc::new(build(&options, Arc::default(), &Clock::default()).unwrap());
        let suite = TLS13_AES_128_GCM_SHA256;
        let mut retrying = options();
        retrying.curve_preferences = Listable(vec![ours_tls_options::CurvePreference::P256]);
        let mut asking = options();
        asking.client_auth.certificate_path = Listable(vec![format!("{GO}../ca.pem")]);
        let mut ours = String::new();
        let both = &["full", "resumed"][..];
        // The second time a rustls client knows the server's group, and is not retried.
        for (name, server, client, kinds) in [
            ("plain", build(options()), client(&[suite]), both),
            ("retried", build(retrying), client(&[suite]), &["full"]),
            ("certified", build(asking), certified(suite), both),
        ] {
            for kind in kinds {
                ours += &format!("{name} {kind}");
                for flight in drive(&client, &server).1 {
                    if !flight.is_empty() {
                        ours += &format!(" {}", records(&flight).len());
                    }
                }
                ours += "\n";
            }
        }
        assert_eq!(ours, String::from_utf8(read("flights13.txt")).unwrap());
    }

    #[test]
    #[cfg_attr(
        not(target_arch = "x86_64"),
        ignore = "captured where Go prefers AES-GCM"
    )]
    fn the_tls12_flight_is_gos() {
        let (flight, _) = answer(&read("hello12.bin"));
        let go = messages(&read("flight12.bin"), &[], Some(14));
        assert_same("TLS 1.2", messages(&flight, &[], Some(14)), go);
    }

    /// A rustls client offering `suites` in this order.
    fn client(suites: &[rustls::CipherSuite]) -> Arc<rustls::ClientConfig> {
        let mut provider = ours_tls13::ring_provider();
        provider.cipher_suites = suites
            .iter()
            .map(|id| {
                *provider
                    .cipher_suites
                    .iter()
                    .find(|suite| suite.suite() == *id)
                    .unwrap()
            })
            .collect();
        let mut roots = rustls::RootCertStore::empty();
        let ca = std::fs::read(format!("{GO}../ca.pem")).unwrap();
        roots.add(crate::certificates(&ca).remove(0)).unwrap();
        let client = rustls::ClientConfig::builder_with_provider(Arc::new(provider))
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth();
        Arc::new(client)
    }

    /// A handshake in memory; the client and the server's flights.
    fn drive(
        client: &Arc<rustls::ClientConfig>,
        server: &Arc<ServerConfig>,
    ) -> (rustls::ClientConnection, Vec<Vec<u8>>) {
        drive_to("example.com", client, server)
    }

    fn drive_to(
        name: &str,
        client: &Arc<rustls::ClientConfig>,
        server: &Arc<ServerConfig>,
    ) -> (rustls::ClientConnection, Vec<Vec<u8>>) {
        try_drive_to(name, client, server).unwrap()
    }

    /// As `drive_to`; the server's error if it refuses the client.
    fn try_drive_to(
        name: &str,
        client: &Arc<rustls::ClientConfig>,
        server: &Arc<ServerConfig>,
    ) -> Result<(rustls::ClientConnection, Vec<Vec<u8>>), rustls::Error> {
        let name = rustls::pki_types::ServerName::try_from(name.to_string()).unwrap();
        let mut client = rustls::ClientConnection::new(Arc::clone(client), name).unwrap();
        let mut server = rustls::ServerConnection::new(Arc::clone(server)).unwrap();
        let mut flights = Vec::new();
        for _ in 0..4 {
            let mut flight = Vec::new();
            client.write_tls(&mut flight).unwrap();
            server.read_tls(&mut flight.as_slice()).unwrap();
            server.process_new_packets()?;
            let mut flight = Vec::new();
            server.write_tls(&mut flight).unwrap();
            client.read_tls(&mut flight.as_slice()).unwrap();
            client.process_new_packets().unwrap();
            flights.push(flight);
        }
        Ok((client, flights))
    }

    fn handshake(
        suites: &[rustls::CipherSuite],
        secrets: &Arc<Secrets>,
    ) -> (rustls::ClientConnection, Vec<Vec<u8>>) {
        drive(&client(suites), &config(secrets))
    }

    #[test]
    fn the_suite_is_chosen_as_go_does() {
        let chosen = |suites: &[rustls::CipherSuite]| {
            let (client, _) = handshake(suites, &Arc::default());
            client.negotiated_cipher_suite().unwrap().suite()
        };
        let chacha = TLS13_CHACHA20_POLY1305_SHA256;
        assert_eq!(chosen(&[chacha, TLS13_AES_256_GCM_SHA384]), chacha);
        #[cfg(target_arch = "x86_64")]
        if std::is_x86_feature_detected!("aes") && std::is_x86_feature_detected!("pclmulqdq") {
            // OpenSSL's order; Go takes its own first suite.
            assert_eq!(
                chosen(&[TLS13_AES_256_GCM_SHA384, chacha, TLS13_AES_128_GCM_SHA256]),
                TLS13_AES_128_GCM_SHA256
            );
        }
    }

    /// `client` asking for any name with `alpn`, and taking any certificate.
    fn any_name(suites: &[rustls::CipherSuite], alpn: &str) -> Arc<rustls::ClientConfig> {
        let mut config = rustls::ClientConfig::clone(&client(suites));
        config.alpn_protocols = (!alpn.is_empty())
            .then(|| alpn.as_bytes().to_vec())
            .into_iter()
            .collect();
        let provider = Arc::clone(config.crypto_provider());
        config
            .dangerous()
            .set_certificate_verifier(Arc::new(ours_tls13::verify::ServerVerifier {
                pins: Vec::new(),
                roots: None,
                names: Vec::new(),
                certificates: Vec::new(),
                algorithms: provider.signature_verification_algorithms,
                provider,
                clock: Clock::default(),
            }));
        Arc::new(config)
    }

    /// The ticket's length shows neither the name nor the protocol, as Go's does not.
    #[test]
    fn the_tickets_are_gos() {
        let go_flight = read("flight13.bin");
        let go = *records(&go_flight).last().unwrap();
        let go = vec![(23, open(&go_secret("SERVER_TRAFFIC_SECRET_0"), 0, go))];
        let go12 = read("flight12.bin");
        let ticket12 = |flight: &[u8]| -> Vec<_> {
            // Past ChangeCipherSpec the first byte is of a random nonce, not of a message.
            records(flight)
                .iter()
                .take_while(|record| record[0] != 20)
                .filter(|record| record[0] == 22 && record[5] == 4)
                .map(|record| (22, record[5..].to_vec()))
                .collect()
        };
        let long = "a-name-much-longer-than-any-go-ticket-has-room-for.example.com";
        for (name, alpn) in [
            ("example.com", ""),
            ("example.com", "h2"),
            (long, "h2"),
            (long, "http/1.1"),
        ] {
            let case = format!("{name} {alpn}");
            let secrets = Arc::default();
            let client = any_name(&[TLS13_AES_128_GCM_SHA256], alpn);
            let (client, flights) = drive_to(name, &client, &config(&secrets));
            assert_eq!(client.tls13_tickets_received(), 1, "{case}");
            let secret = lock(&secrets.0)["SERVER_TRAFFIC_SECRET_0"].clone();
            let ours = open(&secret, 0, records(&flights[0]).last().unwrap());
            let ours = vec![(23, ours)];
            assert_same(&format!("TLS 1.3 {case}"), ours, go.clone());

            let client = any_name(&[TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256], alpn);
            let (_, flights) = drive_to(name, &client, &config(&Arc::default()));
            assert_same(
                &format!("TLS 1.2 {case}"),
                ticket12(&flights[1]),
                ticket12(&go12),
            );
        }
    }

    /// Go's ticket keys: a new one daily, each opening tickets for 7 days.
    #[test]
    fn ticket_keys_last_a_week() {
        use rustls::server::ProducesTickets;
        let clock = Clock::default();
        let tickets = GoTickets::new(clock.clone());
        let at = |days: u64, seconds: u64| {
            let nanos = (days * 24 * 60 * 60 + seconds) * 1_000_000_000;
            clock.set_offset(ours_clock::ClockOffset::from_nanos(i128::from(nanos)));
        };
        let first = tickets.encrypt(b"first").unwrap();
        at(3, 0);
        let second = tickets.encrypt(b"second").unwrap();
        assert_eq!(lock(&tickets.keys).len(), 2, "a key a day");
        assert_eq!(tickets.decrypt(&first).as_deref(), Some(&b"first"[..]));
        at(6, 0);
        assert_eq!(tickets.decrypt(&first).as_deref(), Some(&b"first"[..]));
        at(7, 1);
        assert_eq!(tickets.decrypt(&first), None, "past the key's 7 days");
        assert_eq!(tickets.decrypt(&second).as_deref(), Some(&b"second"[..]));
        tickets.encrypt(b"third").unwrap();
        assert_eq!(lock(&tickets.keys).len(), 2, "the oldest key dropped");
    }

    fn scratch(name: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!("ours-tls-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    /// The configuration `server` builds once `contents` are written to `path`, which it watches.
    async fn reloaded(
        server: &Server,
        path: &std::path::Path,
        contents: &[u8],
    ) -> Arc<ServerConfig> {
        let Mode::Rustls(config) = &server.mode else {
            unreachable!()
        };
        let before = config.load_full();
        std::fs::write(path, contents).unwrap();
        tokio::time::timeout(Duration::from_secs(10), async {
            while Arc::ptr_eq(&before, &config.load_full()) {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("the file read again");
        config.load_full()
    }

    /// Tickets given out before the certificate is read again resume after it.
    #[tokio::test]
    async fn a_reloaded_certificate_keeps_the_tickets() {
        let dir = scratch("tickets");
        let (certificate, key) = (dir.join("cert.pem"), dir.join("cert.key"));
        std::fs::copy(format!("{GO}../server.pem"), &certificate).unwrap();
        std::fs::copy(format!("{GO}../server.key"), &key).unwrap();
        let server = Server::new(&InboundTLSOptions {
            certificate_path: certificate.to_string_lossy().into_owned(),
            key_path: key.to_string_lossy().into_owned(),
            ..Default::default()
        })
        .unwrap();
        server.watch();
        let Mode::Rustls(config) = &server.mode else {
            unreachable!()
        };
        let client = client(&[TLS13_AES_128_GCM_SHA256]);
        drive(&client, &config.load_full());

        let after = reloaded(&server, &certificate, &read("../server.pem")).await;
        let (resumed, _) = drive(&client, &after);
        server.stop();
        let _ = std::fs::remove_dir_all(&dir);
        assert_eq!(
            resumed.handshake_kind(),
            Some(rustls::HandshakeKind::Resumed)
        );
    }

    /// `client` with the test client certificate.
    fn certified(suite: rustls::CipherSuite) -> Arc<rustls::ClientConfig> {
        let mut config = rustls::ClientConfig::clone(&client(&[suite]));
        let (chain, key) = crate::key_pair(&read("../client.pem"), &read("../client.key")).unwrap();
        let key = CertifiedKey::from_der(chain, key, config.crypto_provider()).unwrap();
        config.client_auth_cert_resolver = Arc::new(rustls::sign::SingleCertAndKey::from(key));
        Arc::new(config)
    }

    fn enter(
        client: &Arc<rustls::ClientConfig>,
        server: &Arc<ServerConfig>,
    ) -> Result<rustls::HandshakeKind, rustls::Error> {
        let (client, _) = try_drive_to("example.com", client, server)?;
        Ok(client.handshake_kind().unwrap())
    }

    /// A server that wants a certificate of the CA in `ca`.
    fn authenticating(ca: &std::path::Path, clock: &Clock) -> Arc<Server> {
        let text = |name| String::from_utf8(read(name)).unwrap();
        let mut options = InboundTLSOptions {
            certificate: Listable(vec![text("../server.pem")]),
            key: Listable(vec![text("../server.key")]),
            ..Default::default()
        };
        options.client_auth.certificate_path = Listable(vec![ca.to_string_lossy().into_owned()]);
        Server::timed(&options, clock.clone(), None).unwrap()
    }

    const ONE_OF_EACH_VERSION: [rustls::CipherSuite; 2] = [
        TLS13_AES_128_GCM_SHA256,
        TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
    ];

    /// A ticket lets a client in no longer than its CA is in the file.
    #[tokio::test]
    async fn a_ticket_does_not_outlive_the_clients_ca() {
        use rustls::HandshakeKind::{Full, Resumed};
        let dir = scratch("client-ca");
        let path = dir.join("ca.pem");
        let ca = read("../ca.pem");
        // Any other certificate will do for a CA the client is not of.
        let other = read("../server.pem");
        std::fs::write(&path, &ca).unwrap();
        let server = authenticating(&path, &Clock::default());
        server.watch();
        let Mode::Rustls(config) = &server.mode else {
            unreachable!()
        };
        let clients = ONE_OF_EACH_VERSION.map(certified);
        for client in &clients {
            assert_eq!(enter(client, &config.load_full()), Ok(Full));
        }
        let both = reloaded(&server, &path, &[&other[..], &ca].concat()).await;
        for client in &clients {
            assert_eq!(enter(client, &both), Ok(Resumed), "the CA is still there");
        }
        let without = reloaded(&server, &path, &other).await;
        for client in &clients {
            assert_eq!(
                enter(client, &without),
                Err(rustls::Error::InvalidCertificate(
                    rustls::CertificateError::UnknownIssuer
                ))
            );
        }
        server.stop();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_ticket_does_not_outlive_the_clients_certificate() {
        use rustls::CertificateError::ExpiredContext;
        use rustls::Error::InvalidCertificate;
        use rustls::HandshakeKind::{Full, Resumed};
        let clock = Clock::default();
        let ca = std::path::PathBuf::from(format!("{GO}../ca.pem"));
        let server = authenticating(&ca, &clock);
        let Mode::Rustls(config) = &server.mode else {
            unreachable!()
        };
        let config = config.load_full();
        let start = clock.now();
        let at = |time: SystemTime| {
            let ahead = time.duration_since(start).unwrap();
            clock.set_offset(ours_clock::ClockOffset::from_nanos(ahead.as_nanos() as i128));
        };
        let hour = Duration::from_secs(60 * 60);
        for client in ONE_OF_EACH_VERSION.map(certified) {
            at(start + 200 * 365 * 24 * hour);
            let expires = match enter(&client, &config) {
                Err(InvalidCertificate(ExpiredContext { not_after, .. })) => {
                    SystemTime::UNIX_EPOCH + Duration::from_secs(not_after.as_secs())
                }
                other => panic!("an expired certificate: {other:?}"),
            };
            at(expires - hour);
            assert_eq!(enter(&client, &config), Ok(Full));
            assert_eq!(enter(&client, &config), Ok(Resumed));
            at(expires + hour);
            let late = enter(&client, &config);
            assert!(
                matches!(late, Err(InvalidCertificate(ExpiredContext { .. }))),
                "{late:?}"
            );
        }
    }

    #[test]
    fn our_tickets_resume() {
        for suite in [
            TLS13_AES_128_GCM_SHA256,
            TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
        ] {
            let (client, server) = (client(&[suite]), config(&Arc::default()));
            drive(&client, &server);
            let (resumed, _) = drive(&client, &server);
            assert_eq!(
                resumed.handshake_kind(),
                Some(rustls::HandshakeKind::Resumed),
                "{suite:?}"
            );
        }
    }
}
