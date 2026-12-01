//! How a peer's certificate is checked: against roots, against pinned public keys, or not at all.

use std::sync::Arc;

use ring::digest;
use rustls::DigitallySignedStruct;
use rustls::DistinguishedName;
use rustls::SignatureScheme;
use rustls::client::WebPkiServerVerifier;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{WebPkiSupportedAlgorithms, verify_tls12_signature, verify_tls13_signature};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::server::danger::{ClientCertVerified, ClientCertVerifier};

pub use ours_clock::Clock;

/// The time certificates are checked at: the instance's, which its `ntp` service corrects.
pub fn now(clock: &Clock) -> UnixTime {
    UnixTime::since_unix_epoch(
        clock
            .now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default(),
    )
}

/// [`now`] for rustls.
#[derive(Debug)]
pub struct Time(pub Clock);

impl rustls::time_provider::TimeProvider for Time {
    fn current_time(&self) -> Option<UnixTime> {
        Some(now(&self.0))
    }
}

/// Where the roots of the configuration that runs come from; it may change them between
/// handshakes.
pub trait RootStore: std::fmt::Debug + Send + Sync {
    /// A verifier over the current roots; none when there are no roots at all.
    fn verifier(&self) -> Option<Arc<WebPkiServerVerifier>>;
}

/// Roots to build a chain to.
#[derive(Debug)]
pub enum Roots {
    /// The certificate store of the configuration that runs.
    Store(Arc<dyn RootStore>),
    /// The outbound's own `certificate`; none when it holds no certificate at all.
    Own(Option<Arc<WebPkiServerVerifier>>),
}

#[derive(Debug)]
pub struct ServerVerifier {
    /// `certificate_public_key_sha256`.
    pub pins: Vec<Vec<u8>>,
    /// None skips the chain, as `insecure` does.
    pub roots: Option<Roots>,
    /// The names the certificate may be for, any of them, in place of the name asked for:
    /// Xray's `verifyPeerCertByName`.
    pub names: Vec<ServerName<'static>>,
    /// `certificate_sha256`, Xray's `pinnedPeerCertSha256`: the leaf with one of these hashes is
    /// trusted as it is, and an issuer in the chain with one takes the place of the roots.
    pub certificates: Vec<Vec<u8>>,
    pub provider: Arc<rustls::crypto::CryptoProvider>,
    pub algorithms: WebPkiSupportedAlgorithms,
    /// What the chain is checked at the time of.
    pub clock: Clock,
}

impl ServerVerifier {
    /// The chain the server sent, now.
    pub fn verify(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        ocsp: &[u8],
    ) -> Result<(), rustls::Error> {
        self.verify_server_cert(
            end_entity,
            intermediates,
            server_name,
            ocsp,
            now(&self.clock),
        )
        .map(|_| ())
    }

    /// A CertificateVerify of TLS 1.3, which rules out PKCS#1 and SHA-1.
    pub fn verify_tls13(
        &self,
        end_entity: &CertificateDer<'_>,
        scheme: SignatureScheme,
        message: &[u8],
        signature: &[u8],
    ) -> Result<(), rustls::Error> {
        let unadvertised = || {
            rustls::Error::PeerMisbehaved(
                rustls::PeerMisbehaved::SignedHandshakeWithUnadvertisedSigScheme,
            )
        };
        if !supported_in_tls13(u16::from(scheme)) {
            return Err(unadvertised());
        }
        let (_, algorithms) = self
            .algorithms
            .mapping
            .iter()
            .find(|(known, _)| *known == scheme)
            .ok_or_else(unadvertised)?;
        let leaf = webpki::EndEntityCert::try_from(end_entity)
            .map_err(|error| rustls::Error::General(error.to_string()))?;
        leaf.verify_signature(algorithms[0], message, signature)
            .map_err(|_| rustls::Error::InvalidCertificate(rustls::CertificateError::BadSignature))
    }
}

impl ServerCertVerifier for ServerVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        ocsp_response: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        if !self.pins.is_empty() {
            check_pins(&self.pins, end_entity)?;
        }
        let verifier = match &self.roots {
            _ if !self.certificates.is_empty() => {
                let known = |certificate: &CertificateDer<'_>| {
                    let hash = digest::digest(&digest::SHA256, certificate.as_ref());
                    self.certificates
                        .iter()
                        .any(|pinned| pinned.as_slice() == hash.as_ref())
                };
                if known(end_entity) {
                    return Ok(ServerCertVerified::assertion());
                }
                let issuer = intermediates
                    .iter()
                    .find(|certificate| known(certificate))
                    .ok_or_else(|| {
                        rustls::Error::General("unrecognized remote certificate".to_string())
                    })?;
                let mut roots = rustls::RootCertStore::empty();
                roots.add(issuer.clone().into_owned())?;
                let verifier = WebPkiServerVerifier::builder_with_provider(
                    Arc::new(roots),
                    Arc::clone(&self.provider),
                )
                .build();
                Some(verifier.map_err(|error| rustls::Error::General(error.to_string()))?)
            }
            None => return Ok(ServerCertVerified::assertion()),
            Some(Roots::Store(certificates)) => certificates.verifier(),
            Some(Roots::Own(verifier)) => verifier.clone(),
        };
        match verifier {
            Some(verifier) if self.names.is_empty() => verifier.verify_server_cert(
                end_entity,
                intermediates,
                server_name,
                ocsp_response,
                now,
            ),
            Some(verifier) => {
                let mut checked = self.names.iter().map(|name| {
                    verifier.verify_server_cert(end_entity, intermediates, name, ocsp_response, now)
                });
                let first = checked.next().expect("not empty");
                checked.fold(first, |found, next| found.or(next))
            }
            None => Err(rustls::Error::InvalidCertificate(
                rustls::CertificateError::UnknownIssuer,
            )),
        }
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls12_signature(message, cert, dss, &self.algorithms)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls13_signature(message, cert, dss, &self.algorithms)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.algorithms.supported_schemes()
    }
}

/// Client certificates that are asked for but not verified (`request`, `require-any`), or
/// checked against pinned public keys only.
#[derive(Debug)]
pub struct AnyClient {
    pub mandatory: bool,
    pub pins: Vec<Vec<u8>>,
    pub algorithms: WebPkiSupportedAlgorithms,
}

impl ClientCertVerifier for AnyClient {
    fn client_auth_mandatory(&self) -> bool {
        self.mandatory
    }

    fn root_hint_subjects(&self) -> &[DistinguishedName] {
        &[]
    }

    fn verify_client_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _now: UnixTime,
    ) -> Result<ClientCertVerified, rustls::Error> {
        if !self.pins.is_empty() {
            check_pins(&self.pins, end_entity)?;
        }
        Ok(ClientCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls12_signature(message, cert, dss, &self.algorithms)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls13_signature(message, cert, dss, &self.algorithms)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.algorithms.supported_schemes()
    }
}

/// sing-box's `VerifyPublicKeySHA256`: the SHA-256 of the leaf's SubjectPublicKeyInfo is one of
/// `pins`.
fn check_pins(pins: &[Vec<u8>], end_entity: &CertificateDer<'_>) -> Result<(), rustls::Error> {
    let leaf = webpki::EndEntityCert::try_from(end_entity).map_err(|error| {
        rustls::Error::General(format!("failed to parse leaf certificate: {error}"))
    })?;
    let hash = digest::digest(&digest::SHA256, leaf.subject_public_key_info().as_ref());
    if pins.iter().any(|pin| pin.as_slice() == hash.as_ref()) {
        return Ok(());
    }
    Err(rustls::Error::General(format!(
        "unrecognized remote public key: {}",
        base64(hash.as_ref())
    )))
}

/// RFC 8446, section 4.2.3: no SHA-1 or older hashes, and no RSA PKCS#1, DSA or anonymous.
pub fn supported_in_tls13(scheme: u16) -> bool {
    let [hash, signature] = scheme.to_be_bytes();
    !matches!(hash, 0..=3) && !matches!(signature, 0..=2)
}

fn base64(data: &[u8]) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut text = String::with_capacity(data.len().div_ceil(3) * 4);
    for chunk in data.chunks(3) {
        let bytes = [
            chunk[0],
            chunk.get(1).copied().unwrap_or(0),
            chunk.get(2).copied().unwrap_or(0),
        ];
        let triple = u32::from_be_bytes([0, bytes[0], bytes[1], bytes[2]]);
        for (index, shift) in [18, 12, 6, 0].into_iter().enumerate() {
            if index <= chunk.len() {
                text.push(ALPHABET[((triple >> shift) & 63) as usize] as char);
            } else {
                text.push('=');
            }
        }
    }
    text
}

#[cfg(test)]
mod tests {
    use super::base64;

    #[test]
    fn base64_pads() {
        assert_eq!(base64(b""), "");
        assert_eq!(base64(b"f"), "Zg==");
        assert_eq!(base64(b"fo"), "Zm8=");
        assert_eq!(base64(b"foo"), "Zm9v");
        assert_eq!(base64(b"foob"), "Zm9vYg==");
    }
}

/// What `error` says in words, where rustls prints its enums: the certificate checks and the
/// alerts a peer sends.
pub fn describe(error: &rustls::Error) -> String {
    use rustls::CertificateError as Certificate;
    let certificate = match error {
        rustls::Error::InvalidCertificate(certificate) => certificate,
        rustls::Error::AlertReceived(alert) => {
            return format!(
                "the peer refused the handshake with TLS alert `{}`",
                words(&format!("{alert:?}"))
            );
        }
        other => return other.to_string(),
    };
    let why = match certificate {
        Certificate::UnknownIssuer => "signed by an unknown authority".to_string(),
        Certificate::BadSignature => "its signature does not verify".to_string(),
        Certificate::ExpiredContext { time, not_after } => format!("expired at {}; the clock here says {}", date(*not_after), date(*time)),
        Certificate::NotValidYetContext { time, not_before } => format!("not valid before {}; the clock here says {}", date(*not_before), date(*time)),
        Certificate::NotValidForNameContext { expected, presented } => {
            let expected = match expected {
                ServerName::DnsName(name) => name.as_ref().to_string(),
                ServerName::IpAddress(ip) => std::net::IpAddr::from(*ip).to_string(),
                _ => format!("{expected:?}"),
            };
            // rustls lists the names as `DnsName("example.com")` and `IpAddress(127.0.0.1)`.
            let presented: Vec<&str> = presented
                .iter()
                .map(|name| name.split_once('(').map_or(name.as_str(), |(_, inner)| inner.trim_end_matches(')').trim_matches('"')))
                .collect();
            format!("not valid for name {expected}: it is for {}", presented.join(", "))
        }
        Certificate::Other(other) if other.to_string().contains("CaUsedAsEndEntity") => {
            "it is a CA certificate, which a server does not present as its own (a self-signed one?)".to_string()
        }
        other => return format!("invalid peer certificate: {}", words(&format!("{other:?}"))),
    };
    format!("invalid peer certificate: {why}")
}

/// `2025-01-01T00:00:00Z`.
fn date(time: UnixTime) -> String {
    let seconds = time.as_secs();
    let (year, month, day) = ours_clock::civil_from_days((seconds / 86400) as i64);
    let clock = seconds % 86400;
    format!(
        "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}Z",
        clock / 3600,
        clock / 60 % 60,
        clock % 60
    )
}

/// `BadCertificate` as `bad certificate`, the way the RFCs name alerts.
pub(crate) fn words(name: &str) -> String {
    let name = name.split(['(', ' ', '{']).next().unwrap_or(name);
    let mut out = String::new();
    let mut previous = None;
    for letter in name.chars() {
        if letter.is_uppercase() && previous.is_some_and(char::is_lowercase) {
            out.push(' ');
        }
        out.push(letter.to_ascii_lowercase());
        previous = Some(letter);
    }
    out
}

#[cfg(test)]
mod describe_tests {
    use super::*;
    use rustls::CertificateError;

    #[test]
    fn certificate_errors_and_alerts_read_as_words() {
        let expired = rustls::Error::InvalidCertificate(CertificateError::ExpiredContext {
            time: UnixTime::since_unix_epoch(std::time::Duration::from_secs(1_794_948_948)),
            not_after: UnixTime::since_unix_epoch(std::time::Duration::from_secs(1_735_689_600)),
        });
        let cases = [
            (
                rustls::Error::InvalidCertificate(CertificateError::UnknownIssuer),
                "invalid peer certificate: signed by an unknown authority",
            ),
            (
                expired,
                "invalid peer certificate: expired at 2025-01-01T00:00:00Z; the clock here says 2026-11-17T20:55:48Z",
            ),
            (
                rustls::Error::InvalidCertificate(CertificateError::NotValidForNameContext {
                    expected: ServerName::try_from("other.example").unwrap(),
                    presented: vec![
                        "DnsName(\"example.com\")".into(),
                        "IpAddress(127.0.0.1)".into(),
                    ],
                }),
                "invalid peer certificate: not valid for name other.example: it is for example.com, 127.0.0.1",
            ),
            (
                rustls::Error::AlertReceived(rustls::AlertDescription::BadCertificate),
                "the peer refused the handshake with TLS alert `bad certificate`",
            ),
            (
                rustls::Error::AlertReceived(rustls::AlertDescription::UnknownCA),
                "the peer refused the handshake with TLS alert `unknown ca`",
            ),
        ];
        for (error, expected) in cases {
            assert_eq!(describe(&error), expected, "{error:?}");
        }
    }
}
