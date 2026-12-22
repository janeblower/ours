//! TLS as sing-box 1.14.4 sets it up from its options (`common/tls`): clients for outbounds and
//! downloads, servers for inbounds, and the certificate store they verify servers against. Both
//! sides run on rustls with ring.

#[cfg(feature = "implementation")]
use ours_tls13 as tls13;
#[cfg(feature = "implementation")]
use ours_tls13::{fragment, keypair, ktls, verify};

mod certificate;
mod schema;
pub use certificate::CertificateOptions;
mod contract;
mod module;
pub use module::MODULE;

#[cfg(feature = "implementation")]
mod client;
#[cfg(all(feature = "implementation", feature = "quic"))]
mod quic;
#[cfg(feature = "implementation")]
pub mod roots;
#[cfg(feature = "implementation")]
mod server;

#[cfg(feature = "implementation")]
use std::path::Path;
#[cfg(feature = "implementation")]
use std::sync::Arc;
#[cfg(feature = "implementation")]
use std::time::Duration;

#[cfg(feature = "implementation")]
use ours_tls_options::CurvePreference;
#[cfg(feature = "implementation")]
use rustls::SupportedProtocolVersion;
#[cfg(feature = "implementation")]
use rustls::crypto::CryptoProvider;
#[cfg(feature = "implementation")]
use rustls::crypto::ring::{cipher_suite, kx_group};
#[cfg(feature = "implementation")]
use rustls::pki_types::pem::PemObject;
#[cfg(feature = "implementation")]
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
#[cfg(feature = "implementation")]
use tracing::warn;

#[cfg(feature = "implementation")]
pub use client::{Client, ClientStream};
#[cfg(feature = "implementation")]
pub use ktls::KernelStream;
#[cfg(feature = "implementation")]
pub use roots::Certificates;
#[cfg(feature = "implementation")]
pub use server::{Server, ServerStream};
#[cfg(feature = "implementation")]
pub use tls13::{Dial, SessionId, Site};

/// A stream to read and write through, boxed as the contract boxes one.
pub use ours_api::stream::AsyncStream as Io;

/// A TLS connection over a stream that need not be a socket, after the handshake.
pub struct AcceptedStream {
    pub stream: Box<dyn Io>,
    /// The name the client asked for in SNI; empty without one.
    pub server_name: String,
    /// The protocol ALPN agreed on; empty without one.
    pub alpn: String,
}

/// A TLS connection over TCP after the handshake.
pub enum TcpTls {
    /// TLS 1.3, carried on by this crate's own stream, in the process or in the kernel.
    Own(Box<KernelStream>),
    /// An older version, which only rustls carries on, and the protocol ALPN agreed on.
    Other(Box<dyn Io>, Option<Vec<u8>>),
}

impl TcpTls {
    /// The protocol ALPN agreed on.
    pub fn alpn_protocol(&self) -> Option<&[u8]> {
        match self {
            TcpTls::Own(stream) => stream.alpn_protocol(),
            TcpTls::Other(_, alpn) => alpn.as_deref(),
        }
    }
}

/// sing-box's warnings when kTLS is asked for (`NewClientWithOptions`, `NewServerWithOptions`):
/// TX is a loss unless the protocol's connections are ones it helps, and RX is always a loss on
/// the side that hands it over.
/// `TLS handshake: <why>`, with what rustls reports told in words.
#[cfg(feature = "implementation")]
fn handshake_error(error: std::io::Error) -> std::io::Error {
    let why = match error
        .get_ref()
        .and_then(|inner| inner.downcast_ref::<rustls::Error>())
    {
        Some(inner) => verify::describe(inner),
        None => error.to_string(),
    };
    std::io::Error::new(error.kind(), format!("TLS handshake: {why}"))
}

#[cfg(feature = "implementation")]
fn ktls_warnings(tx: bool, rx: bool, compatible: bool) {
    if tx || rx {
        warn!("kTLS is unstable; TLS in the process is the supported path");
    }
    if tx && !compatible {
        warn!("enabling kTLS TX in current scenarios will definitely reduce performance");
    }
    if rx {
        warn!("enabling kTLS RX will definitely reduce performance");
    }
}

/// The `User-Agent` of the browser whose hello a client with `options` sends: with uTLS, that
/// of the fingerprint, as `random` and `randomized` picked it for the process.
#[cfg(feature = "implementation")]
pub fn browser(options: &ours_tls_options::OutboundTLSOptions) -> Option<&'static str> {
    let utls = options.utls.as_ref()?;
    tls13::preset(&utls.fingerprint)
        .ok()
        .map(|preset| preset.user_agent)
}

#[cfg(feature = "implementation")]
pub use ours_tls13::BoxFuture;
#[cfg(not(feature = "implementation"))]
pub type BoxFuture<T> = std::pin::Pin<Box<dyn std::future::Future<Output = T> + Send>>;

/// `C.TCPTimeout`: the handshake timeout when the options set none.
#[cfg(feature = "implementation")]
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(15);

#[cfg(feature = "implementation")]
fn handshake_timeout(option: ours_codec::types::Duration) -> Duration {
    u64::try_from(option.as_nanos())
        .ok()
        .filter(|&nanos| nanos > 0)
        .map_or(HANDSHAKE_TIMEOUT, Duration::from_nanos)
}

/// The versions between `min_version` and `max_version`; rustls has none older than 1.2.
#[cfg(feature = "implementation")]
fn versions(min: &str, max: &str) -> Result<Vec<&'static SupportedProtocolVersion>, String> {
    let min = if min.is_empty() {
        0x0303
    } else {
        parse_version(min).map_err(|error| format!("min_version: {error}"))?
    };
    let max = if max.is_empty() {
        0x0304
    } else {
        parse_version(max).map_err(|error| format!("max_version: {error}"))?
    };
    let versions: Vec<_> = [
        (0x0303, &rustls::version::TLS12),
        (0x0304, &rustls::version::TLS13),
    ]
    .into_iter()
    .filter(|(version, _)| (min..=max).contains(version))
    .map(|(_, version)| version)
    .collect();
    if min < 0x0303 || max < 0x0303 {
        let field = if min < 0x0303 {
            "min_version"
        } else {
            "max_version"
        };
        return Err(format!("{field}: TLS before 1.2 is not supported"));
    }
    if versions.is_empty() {
        return Err("min_version is above max_version".to_string());
    }
    Ok(versions)
}

/// Go's `ParseTLSVersion`.
#[cfg(feature = "implementation")]
fn parse_version(version: &str) -> Result<u16, String> {
    match version {
        "1.0" => Ok(0x0301),
        "1.1" => Ok(0x0302),
        "1.2" => Ok(0x0303),
        "1.3" => Ok(0x0304),
        _ => Err(format!("`{version}` is not a TLS version: 1.2 or 1.3")),
    }
}

/// The suites Go's `tls.CipherSuites` names; those rustls lacks are `None`.
#[cfg(feature = "implementation")]
const CIPHER_SUITES: &[(&str, Option<rustls::SupportedCipherSuite>)] = &[
    (
        "TLS_AES_128_GCM_SHA256",
        Some(cipher_suite::TLS13_AES_128_GCM_SHA256),
    ),
    (
        "TLS_AES_256_GCM_SHA384",
        Some(cipher_suite::TLS13_AES_256_GCM_SHA384),
    ),
    (
        "TLS_CHACHA20_POLY1305_SHA256",
        Some(cipher_suite::TLS13_CHACHA20_POLY1305_SHA256),
    ),
    ("TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA", None),
    ("TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA", None),
    ("TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA", None),
    ("TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA", None),
    (
        "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256",
        Some(cipher_suite::TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256),
    ),
    (
        "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384",
        Some(cipher_suite::TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384),
    ),
    (
        "TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256",
        Some(cipher_suite::TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256),
    ),
    (
        "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256",
        Some(cipher_suite::TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256),
    ),
    (
        "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384",
        Some(cipher_suite::TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384),
    ),
    (
        "TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256",
        Some(cipher_suite::TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256),
    ),
];

/// The ring provider cut down to `cipher_suites` and `curve_preferences`. As in Go,
/// `cipher_suites` only chooses among the TLS 1.2 suites; TLS 1.3 always offers its own.
/// Without `curve_preferences` the groups are Go's defaults, the post-quantum hybrid first.
#[cfg(feature = "implementation")]
fn provider(
    cipher_suites: &[String],
    curves: &[CurvePreference],
) -> Result<Arc<CryptoProvider>, String> {
    let mut provider = ours_tls13::ring_provider();
    provider.kx_groups = vec![
        tls13::RUSTLS_X25519MLKEM768,
        kx_group::X25519,
        kx_group::SECP256R1,
        kx_group::SECP384R1,
    ];
    if !cipher_suites.is_empty() {
        let mut tls12 = Vec::new();
        for name in cipher_suites {
            match CIPHER_SUITES.iter().find(|(known, _)| known == name) {
                None => return Err(format!("unknown cipher_suite: {name}")),
                Some((_, None)) => warn!("cipher_suite {name} is not supported, skipped"),
                Some((_, Some(suite))) if suite.tls13().is_none() => tls12.push(*suite),
                Some(_) => {}
            }
        }
        provider.cipher_suites.retain(|suite| {
            suite.tls13().is_some() || tls12.iter().any(|kept| kept.suite() == suite.suite())
        });
    }
    if !curves.is_empty() {
        let mut groups = Vec::new();
        for curve in curves {
            match curve {
                CurvePreference::X25519 => groups.push(kx_group::X25519),
                CurvePreference::P256 => groups.push(kx_group::SECP256R1),
                CurvePreference::P384 => groups.push(kx_group::SECP384R1),
                CurvePreference::P521 => return Err("curve P521 is not supported".to_string()),
                CurvePreference::X25519MLKEM768 => groups.push(tls13::RUSTLS_X25519MLKEM768),
            }
        }
        if groups.is_empty() {
            return Err("none of curve_preferences is supported".to_string());
        }
        provider.kx_groups = groups;
    }
    Ok(Arc::new(provider))
}

/// What sing-box reads for a PEM option: the lines written in place, joined, or else the file.
#[cfg(feature = "implementation")]
fn pem_option(inline: &[String], path: &str, what: &str) -> Result<Option<Vec<u8>>, String> {
    if !inline.is_empty() {
        return Ok(Some(inline.join("\n").into_bytes()));
    }
    if path.is_empty() {
        return Ok(None);
    }
    read(path)
        .map(Some)
        .map_err(|error| format!("read {what}: {error}"))
}

#[cfg(feature = "implementation")]
fn read(path: &str) -> Result<Vec<u8>, String> {
    std::fs::read(path).map_err(|error| format!("open {path}: {error}"))
}

/// The certificates in PEM text, skipping blocks of other types as Go does.
#[cfg(feature = "implementation")]
fn certificates(pem: &[u8]) -> Vec<CertificateDer<'static>> {
    // A broken block is skipped, as Go skips it, but not without a word: a file that loads
    // without one of its roots looks like it loaded whole.
    CertificateDer::pem_slice_iter(pem)
        .filter_map(|block| {
            block
                .inspect_err(|error| tracing::warn!("tls: skipped a broken PEM block: {error}"))
                .ok()
        })
        .collect()
}

/// Go's `tls.X509KeyPair`: the certificate chain and its private key.
#[cfg(feature = "implementation")]
fn key_pair(
    certificate: &[u8],
    key: &[u8],
) -> Result<(Vec<CertificateDer<'static>>, PrivateKeyDer<'static>), String> {
    let chain = certificates(certificate);
    if chain.is_empty() {
        return Err("tls: failed to find any PEM data in certificate input".to_string());
    }
    let key = PrivateKeyDer::from_pem_slice(key)
        .map_err(|_| "tls: failed to find any PEM data in key input".to_string())?;
    Ok((chain, key))
}

/// Absolute, as the file watcher wants it.
#[cfg(feature = "implementation")]
fn absolute(path: &str) -> std::io::Result<std::path::PathBuf> {
    std::path::absolute(Path::new(path))
}

/// Go's `base64.RawURLEncoding`: the URL alphabet, no padding.
#[cfg(feature = "implementation")]
fn base64_url_decode(text: &str) -> Option<Vec<u8>> {
    use base64::Engine as _;
    base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(text)
        .ok()
}

#[cfg(feature = "implementation")]
fn hex_decode(text: &str) -> Option<Vec<u8>> {
    if !text.len().is_multiple_of(2) {
        return None;
    }
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(text.get(i..i + 2)?, 16).ok())
        .collect()
}

#[cfg(not(feature = "implementation"))]
mod disabled;
#[cfg(not(feature = "implementation"))]
pub use disabled::*;

/// Whether TLS handshakes are compiled into this build.
pub const AVAILABLE: bool = cfg!(feature = "implementation");

#[cfg(all(test, feature = "implementation"))]
mod tests {
    use super::*;

    fn utls(fingerprint: &str) -> ours_tls_options::OutboundTLSOptions {
        let utls = ours_tls_options::OutboundUTLSOptions {
            fingerprint: fingerprint.to_string(),
        };
        ours_tls_options::OutboundTLSOptions {
            utls: Some(utls),
            ..Default::default()
        }
    }

    #[test]
    fn the_browser_is_the_fingerprints() {
        let linux = if cfg!(target_arch = "aarch64") {
            "aarch64"
        } else {
            "x86_64"
        };
        let firefox =
            format!("Mozilla/5.0 (X11; Linux {linux}; rv:148.0) Gecko/20100101 Firefox/148.0");
        for (fingerprint, agent) in [
            (
                "",
                "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/133.0.0.0 Safari/537.36",
            ),
            (
                "chrome",
                "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/133.0.0.0 Safari/537.36",
            ),
            ("firefox", firefox.as_str()),
            (
                "edge",
                "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/85.0.4183.83 Safari/537.36 Edg/85.0.564.41",
            ),
            (
                "safari",
                "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/26.3 Safari/605.1.15",
            ),
            (
                "ios",
                "Mozilla/5.0 (iPhone; CPU iPhone OS 14_8 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/14.1.2 Mobile/15E148 Safari/604.1",
            ),
            (
                "qq",
                "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/94.0.4606.71 Safari/537.36 Core/1.94.172.400 QQBrowser/11.1.5140.400",
            ),
        ] {
            assert_eq!(
                browser(&utls(fingerprint)),
                Some(agent),
                "fingerprint {fingerprint:?}"
            );
        }
        assert_eq!(
            browser(&ours_tls_options::OutboundTLSOptions::default()),
            None,
            "without TLS"
        );
    }

    /// `random` and `randomized` pick a browser once per process: the agent is the picked one's.
    #[test]
    fn a_drawn_browser_says_which_it_is() {
        for name in ["random", "randomized"] {
            let preset = ours_tls13::preset(name).unwrap();
            assert_eq!(browser(&utls(name)), Some(preset.user_agent), "{name}");
        }
    }

    #[test]
    fn versions_follow_go_names() {
        assert_eq!(versions("", "").unwrap().len(), 2);
        assert_eq!(versions("1.3", "").unwrap(), vec![&rustls::version::TLS13]);
        assert_eq!(
            versions("1.2", "1.2").unwrap(),
            vec![&rustls::version::TLS12]
        );
        assert_eq!(
            versions("1.0", "1.2").unwrap_err(),
            "min_version: TLS before 1.2 is not supported"
        );
        assert_eq!(
            versions("", "1.1").unwrap_err(),
            "max_version: TLS before 1.2 is not supported"
        );
        assert_eq!(
            versions("1.3", "1.2").unwrap_err(),
            "min_version is above max_version"
        );
        assert_eq!(
            versions("1.4", "").unwrap_err(),
            "min_version: `1.4` is not a TLS version: 1.2 or 1.3"
        );
    }

    #[test]
    fn cipher_suites_choose_among_tls12() {
        let provider =
            provider(&["TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256".to_string()], &[]).unwrap();
        let tls12 = provider
            .cipher_suites
            .iter()
            .filter(|suite| suite.tls13().is_none())
            .count();
        assert_eq!(tls12, 1);
        assert_eq!(
            provider
                .cipher_suites
                .iter()
                .filter(|suite| suite.tls13().is_some())
                .count(),
            3
        );
        assert_eq!(
            super::provider(&["TLS_RSA_WITH_RC4".to_string()], &[]).unwrap_err(),
            "unknown cipher_suite: TLS_RSA_WITH_RC4"
        );
    }

    #[test]
    fn curves_keep_their_order() {
        let names = |curves: &[CurvePreference]| -> Vec<_> {
            provider(&[], curves)
                .unwrap()
                .kx_groups
                .iter()
                .map(|group| group.name())
                .collect()
        };
        assert_eq!(
            names(&[CurvePreference::P256, CurvePreference::X25519]),
            [rustls::NamedGroup::secp256r1, rustls::NamedGroup::X25519]
        );
        assert_eq!(
            names(&[CurvePreference::X25519MLKEM768]),
            [rustls::NamedGroup::X25519MLKEM768]
        );
        assert_eq!(
            names(&[]),
            [
                rustls::NamedGroup::X25519MLKEM768,
                rustls::NamedGroup::X25519,
                rustls::NamedGroup::secp256r1,
                rustls::NamedGroup::secp384r1
            ],
            "Go's default order"
        );
        assert!(super::provider(&[], &[CurvePreference::P521]).is_err());
    }

    /// A rustls handshake in memory between configurations from `provider`; the group agreed on.
    #[expect(
        clippy::disallowed_methods,
        reason = "the test certificate is checked against the host's time"
    )]
    fn agreed_group(
        client: &[CurvePreference],
        server: &[CurvePreference],
    ) -> Result<rustls::NamedGroup, rustls::Error> {
        let generated = keypair::generate("example.com", std::time::SystemTime::now()).unwrap();
        let mut roots = rustls::RootCertStore::empty();
        roots.add(generated.certificate.clone()).unwrap();
        let client = rustls::ClientConfig::builder_with_provider(provider(&[], client).unwrap())
            .with_safe_default_protocol_versions()?
            .with_root_certificates(roots)
            .with_no_client_auth();
        let server = rustls::ServerConfig::builder_with_provider(provider(&[], server).unwrap())
            .with_safe_default_protocol_versions()?
            .with_no_client_auth()
            .with_single_cert(vec![generated.certificate], generated.key)?;
        let mut client =
            rustls::ClientConnection::new(Arc::new(client), "example.com".try_into().unwrap())?;
        let mut server = rustls::ServerConnection::new(Arc::new(server))?;
        while client.is_handshaking() || server.is_handshaking() {
            let mut flight = Vec::new();
            client.write_tls(&mut flight).unwrap();
            server.read_tls(&mut flight.as_slice()).unwrap();
            server.process_new_packets()?;
            let mut flight = Vec::new();
            server.write_tls(&mut flight).unwrap();
            client.read_tls(&mut flight.as_slice()).unwrap();
            client.process_new_packets()?;
        }
        Ok(client.negotiated_key_exchange_group().unwrap().name())
    }

    #[test]
    fn the_post_quantum_hybrid_is_agreed_by_default() {
        use CurvePreference::*;
        assert_eq!(
            agreed_group(&[], &[]).unwrap(),
            rustls::NamedGroup::X25519MLKEM768
        );
        assert_eq!(
            agreed_group(&[X25519MLKEM768], &[X25519MLKEM768]).unwrap(),
            rustls::NamedGroup::X25519MLKEM768
        );
        // The X25519 half of the hybrid share serves a server without the hybrid.
        assert_eq!(
            agreed_group(&[], &[X25519]).unwrap(),
            rustls::NamedGroup::X25519
        );
        assert_eq!(
            agreed_group(&[X25519], &[]).unwrap(),
            rustls::NamedGroup::X25519
        );
        assert_eq!(
            agreed_group(&[P256], &[]).unwrap(),
            rustls::NamedGroup::secp256r1
        );
        assert!(agreed_group(&[X25519MLKEM768], &[P384]).is_err());
    }

    #[test]
    fn decodes_keys_as_go_does() {
        assert_eq!(base64_url_decode("Zm9vYg").unwrap(), b"foob");
        assert_eq!(base64_url_decode("-_8").unwrap(), [0xfb, 0xff]);
        assert!(base64_url_decode("Zm9vYg==").is_none());
        assert!(base64_url_decode("Z").is_none());
        assert_eq!(hex_decode("0123ab").unwrap(), [1, 0x23, 0xab]);
        assert!(hex_decode("abc").is_none() && hex_decode("zz").is_none());
    }
}

#[cfg(all(test, feature = "implementation", not(feature = "unstable-ktls")))]
mod feature_tests {
    #[test]
    fn omitted_kernel_tls_is_refused_before_the_handshake() {
        let store = super::Certificates::new(None).unwrap();
        let error = super::Client::new(
            &ours_tls_options::OutboundTLSOptions {
                ktls: ours_tls_options::Ktls {
                    tx: true,
                    ..Default::default()
                },
                server_name: "example.com".into(),
                ..Default::default()
            },
            "",
            &store,
        )
        .err()
        .unwrap();
        assert!(error.contains("kTLS is not built in"), "{error}");
        let error = super::Server::new(&ours_tls_options::InboundTLSOptions {
            ktls: ours_tls_options::Ktls {
                rx: true,
                ..Default::default()
            },
            ..Default::default()
        })
        .err()
        .unwrap();
        assert!(error.contains("kTLS is not built in"), "{error}");
    }
}
