//! The TLS 1.3 handshake as QUIC carries it (RFC 9001): CRYPTO data in place of records,
//! secrets for QUIC's packet protection in place of record keys, transport parameters in the
//! hello, an empty session ID and no ChangeCipherSpec. [`CHROME`] is the hello Chrome sends over
//! QUIC, as sing-box 1.14.4's ChromeParrot builds it.

use std::collections::VecDeque;
use std::sync::Arc;

use rustls::SignatureScheme;
use rustls::pki_types::{CertificateDer, ServerName};

use super::{
    Alert, CERTIFICATE, CERTIFICATE_REQUEST, CERTIFICATE_VERIFY, COMPRESSED_CERTIFICATE,
    Certificate, CertificateRequest, Config, ENCRYPTED_EXTENSIONS, FINISHED, Failure, RETRY_RANDOM,
    ServerHello, decompress, fail, finished, finished_matches, signed_content, take_message,
};
use crate::codec::{Reader, handshake};
use crate::hello::Ext::*;
use crate::hello::{Hello, Preset};
use crate::kx::{SECP256R1, SECP384R1, X25519, X25519MLKEM768};
use crate::schedule::{Hash, Suite, Transcript};

const NEW_SESSION_TICKET: u8 = 4;
const NO_APPLICATION_PROTOCOL: u8 = 120;
const MISSING_EXTENSION: u8 = 109;
const INTERNAL_ERROR: u8 = 80;

/// Trust anchor IDs Chrome asks for, in binary relative OID form and sorted, as Chrome sends
/// them. They follow its root store, so they are pinned like the rest of the hello.
const CHROME_TRUST_ANCHORS: &[&[u8]] = &[
    &[0x82, 0xdf, 0x13, 0x02, 0x01],
    &[0x82, 0xdf, 0x13, 0x02, 0x06],
    &[0x82, 0xdf, 0x13, 0x02, 0x0d],
    &[0x82, 0xdf, 0x13, 0x02, 0x0e],
    &[0x82, 0xdf, 0x13, 0x02, 0x0f],
    &[0x82, 0xdf, 0x13, 0x02, 0x12],
    &[0x82, 0xdf, 0x13, 0x02, 0x13],
    &[0x82, 0xdf, 0x13, 0x02, 0x14],
    &[0x83, 0x9a, 0x64, 0x8c, 0x9b, 0x2d, 0x01, 0x07],
    &[0x83, 0x9a, 0x64, 0x8c, 0x9b, 0x2d, 0x01, 0x08],
    &[0x83, 0x9a, 0x64, 0x8c, 0x9b, 0x2d, 0x01, 0x09],
    &[0x83, 0x9a, 0x64, 0x8c, 0x9b, 0x2d, 0x01, 0x0a],
    &[0x83, 0x9a, 0x64, 0x8c, 0x9b, 0x2d, 0x01, 0x0b],
    &[0x83, 0x9a, 0x64, 0x8c, 0x9b, 0x2d, 0x01, 0x0c],
    &[0x83, 0x9a, 0x64, 0x8c, 0x9b, 0x2d, 0x01, 0x0d],
    &[0x83, 0x9a, 0x64, 0x8c, 0x9b, 0x2d, 0x01, 0x12],
    &[0x83, 0x9a, 0x64, 0x8c, 0x9b, 0x2d, 0x01, 0x13],
    &[0xd6, 0x79, 0x09, 0x01],
    &[0xd6, 0x79, 0x09, 0x04],
    &[0xd6, 0x79, 0x09, 0x05],
    &[0xd6, 0x79, 0x09, 0x06],
    &[0xd6, 0x79, 0x09, 0x07],
    &[0xd6, 0x79, 0x09, 0x08],
    &[0xd6, 0x79, 0x09, 0x0a],
    &[0xd6, 0x79, 0x09, 0x0b],
    &[0xd6, 0x79, 0x09, 0x0c],
    &[0xd6, 0x79, 0x09, 0x0d],
    &[0xd6, 0x79, 0x09, 0x0f],
];

/// Chrome's hello over QUIC (`chromeQUICClientHelloSpec`), not its hello over TCP: no GREASE,
/// TLS 1.3 alone, ALPS of the ALPN protocols at the new code point, and trust anchors.
pub static CHROME: Preset = Preset {
    ciphers: &[0x1301, 0x1302, 0x1303],
    extensions: &[
        ServerName,
        SupportedGroups(&[X25519MLKEM768, X25519, SECP256R1, SECP384R1]),
        SignatureAlgorithms(&[
            0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0501, 0x0806, 0x0601, 0x0201,
        ]),
        Alpn,
        CompressCertificate(&[2]),
        SupportedVersions(&[0x0304]),
        PskModes,
        KeyShare(&[X25519MLKEM768, X25519]),
        QuicTransportParameters,
        ApplicationSettingsOfAlpn(17613),
        GreaseEch(&[(1, 1)], &[128, 160, 192, 224]),
        TrustAnchors(CHROME_TRUST_ANCHORS),
    ],
    shuffle: true,
    alpn: &[b"h3"],
    client: "Chrome",
    reuse_x25519: false,
    user_agent: crate::presets::CHROME_133_AGENT,
};

/// Why a handshake failed: the TLS alert QUIC closes the connection with (RFC 9001, section 4.8).
#[derive(Debug, Clone)]
pub struct Error {
    pub alert: u8,
    pub message: String,
}

impl From<Failure> for Error {
    fn from(failure: Failure) -> Error {
        Error {
            alert: failure.alert.map_or(INTERNAL_ERROR, |alert| alert as u8),
            message: failure.message,
        }
    }
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "TLS handshake: {}", self.message)
    }
}

/// The traffic secrets of one encryption level.
#[derive(Clone)]
pub struct Secrets {
    pub suite: Suite,
    pub client: Vec<u8>,
    pub server: Vec<u8>,
}

/// What QUIC protects packets with in one direction (RFC 9001, section 5.1).
pub struct PacketKeys {
    pub key: Vec<u8>,
    pub iv: [u8; 12],
    pub header: Vec<u8>,
}

impl Secrets {
    /// The Initial secrets of QUIC version 1 for a client's first destination connection ID.
    pub fn initial(client_dst_cid: &[u8]) -> Secrets {
        const SALT: [u8; 20] = [
            0x38, 0x76, 0x2c, 0xf7, 0xf5, 0x59, 0x34, 0xb3, 0x4d, 0x17, 0x9a, 0xe6, 0xa4, 0xc8,
            0x0c, 0xad, 0xcc, 0xbb, 0x7f, 0x0a,
        ];
        let suite = Suite::by_id(0x1301).expect("TLS_AES_128_GCM_SHA256");
        let initial = suite.hash.extract(&SALT, client_dst_cid);
        Secrets {
            suite,
            client: suite
                .hash
                .expand_label(&initial, "client in", &[], suite.hash.len()),
            server: suite
                .hash
                .expand_label(&initial, "server in", &[], suite.hash.len()),
        }
    }

    /// The secrets after a key update (RFC 9001, section 6.1).
    pub fn updated(&self) -> Secrets {
        let hash = self.suite.hash;
        Secrets {
            suite: self.suite,
            client: hash.expand_label(&self.client, "quic ku", &[], hash.len()),
            server: hash.expand_label(&self.server, "quic ku", &[], hash.len()),
        }
    }

    pub fn keys(&self, secret: &[u8]) -> PacketKeys {
        let hash = self.suite.hash;
        let length = self.suite.aead.key_len();
        let iv = hash
            .expand_label(secret, "quic iv", &[], 12)
            .try_into()
            .expect("12 bytes");
        PacketKeys {
            key: hash.expand_label(secret, "quic key", &[], length),
            iv,
            header: hash.expand_label(secret, "quic hp", &[], length),
        }
    }
}

enum Output {
    Data(Vec<u8>),
    Keys(Secrets),
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Expect {
    ServerHello,
    EncryptedExtensions,
    Certificate,
    CertificateVerify,
    Finished,
    Done,
}

/// A client handshake fed with the server's CRYPTO data and drained of its own.
pub struct Client {
    config: Arc<Config>,
    server_name: ServerName<'static>,
    hello: Hello,
    transcript: Transcript,
    messages: Vec<u8>,
    expect: Expect,
    suite: Option<Suite>,
    retried: bool,
    handshake: Option<(Vec<u8>, Vec<u8>, Vec<u8>)>,
    requested: Option<CertificateRequest>,
    chain: Vec<CertificateDer<'static>>,
    output: VecDeque<Output>,
    alpn: Option<Vec<u8>>,
    application_settings: Option<u16>,
    transport_parameters: Option<Vec<u8>>,
    exporter: Option<Vec<u8>>,
    failed: Option<Error>,
}

impl Client {
    /// A handshake whose hello carries `transport_parameters` and `sni`, if any; the
    /// certificate must be valid for `server_name`.
    pub fn new(
        config: Arc<Config>,
        sni: Option<&str>,
        server_name: ServerName<'static>,
        transport_parameters: Vec<u8>,
    ) -> Client {
        let hello = Hello::for_quic(config.preset, sni, &config.alpn, transport_parameters);
        let mut transcript = Transcript::new();
        let first = hello.encode();
        transcript.add(&first);
        Client {
            config,
            server_name,
            hello,
            transcript,
            messages: Vec::new(),
            expect: Expect::ServerHello,
            suite: None,
            retried: false,
            handshake: None,
            requested: None,
            chain: Vec::new(),
            output: VecDeque::from([Output::Data(first)]),
            alpn: None,
            application_settings: None,
            transport_parameters: None,
            exporter: None,
            failed: None,
        }
    }

    pub fn is_handshaking(&self) -> bool {
        self.expect != Expect::Done
    }

    /// The protocol ALPN agreed on, once the server's EncryptedExtensions are in.
    pub fn alpn(&self) -> Option<&[u8]> {
        self.alpn.as_deref()
    }

    /// The server's transport parameters, once its EncryptedExtensions are in.
    pub fn transport_parameters(&self) -> Option<&[u8]> {
        self.transport_parameters.as_deref()
    }

    /// The server's certificate chain, once verified.
    pub fn peer_certificates(&self) -> &[CertificateDer<'static>] {
        &self.chain
    }

    /// Takes CRYPTO data of the level the handshake is at. True when the server's
    /// EncryptedExtensions came with it.
    pub fn read(&mut self, data: &[u8]) -> Result<bool, Error> {
        if let Some(error) = &self.failed {
            return Err(error.clone());
        }
        self.messages.extend_from_slice(data);
        let before = self.expect;
        let result = (|| -> Result<(), Error> {
            while let Some(message) = take_message(&mut self.messages)? {
                self.process(message)?;
            }
            Ok(())
        })();
        if let Err(error) = result {
            self.failed = Some(error.clone());
            return Err(error);
        }
        Ok(before == Expect::EncryptedExtensions && self.expect != before)
    }

    /// Appends what the client has to send at its current level to `out`. Secrets returned are
    /// those of the next level, which what follows is sent at.
    pub fn write(&mut self, out: &mut Vec<u8>) -> Option<Secrets> {
        while let Some(output) = self.output.pop_front() {
            match output {
                Output::Data(data) => out.extend_from_slice(&data),
                Output::Keys(secrets) => return Some(secrets),
            }
        }
        None
    }

    /// Fills `out` by RFC 8446's TLS-Exporter: false before the handshake is over or for more
    /// than HKDF can give.
    pub fn export(&self, out: &mut [u8], label: &[u8], context: &[u8]) -> bool {
        let (Some(secret), Some(suite)) = (&self.exporter, self.suite) else {
            return false;
        };
        let hash = suite.hash;
        if out.len() > 255 * hash.len() {
            return false;
        }
        let derived = expand_label(hash, secret, label, &hash.hash(&[]), hash.len());
        out.copy_from_slice(&expand_label(
            hash,
            &derived,
            b"exporter",
            &hash.hash(context),
            out.len(),
        ));
        true
    }

    fn process(&mut self, message: Vec<u8>) -> Result<(), Error> {
        match self.expect {
            Expect::ServerHello => self.server_hello(message),
            Expect::EncryptedExtensions => self.encrypted_extensions(message),
            Expect::Certificate => self.certificate(message),
            Expect::CertificateVerify => self.certificate_verify(message),
            Expect::Finished => self.finished(message),
            Expect::Done if message[0] == NEW_SESSION_TICKET => Ok(()),
            Expect::Done => Err(fail(
                Alert::UnexpectedMessage,
                "unexpected handshake message after the handshake",
            )
            .into()),
        }
    }

    fn server_hello(&mut self, message: Vec<u8>) -> Result<(), Error> {
        let server_hello = ServerHello::parse(&message)?;
        if server_hello.version != Some(0x0304) {
            return Err(fail(
                Alert::ProtocolVersion,
                "server selected TLS 1.2 or older; only TLS 1.3 is supported",
            )
            .into());
        }
        if server_hello.session_id != self.hello.sent_session_id() {
            return Err(fail(
                Alert::IllegalParameter,
                "server echoed the wrong session ID",
            )
            .into());
        }
        let suite = Suite::by_id(server_hello.cipher)
            .filter(|suite| self.hello.ciphers().any(|offered| offered == suite.id))
            .ok_or_else(|| {
                fail(
                    Alert::IllegalParameter,
                    "server chose an unoffered cipher suite",
                )
            })?;
        if self.retried && self.suite.is_some_and(|retried| retried.id != suite.id) {
            return Err(fail(
                Alert::IllegalParameter,
                "server changed cipher suite after a HelloRetryRequest",
            )
            .into());
        }
        if server_hello.random == RETRY_RANDOM {
            if self.retried {
                return Err(fail(
                    Alert::UnexpectedMessage,
                    "server sent two HelloRetryRequest messages",
                )
                .into());
            }
            if server_hello.selected_group.is_none() && server_hello.cookie.is_none() {
                return Err(fail(
                    Alert::IllegalParameter,
                    "server sent an unnecessary HelloRetryRequest message",
                )
                .into());
            }
            self.retried = true;
            self.suite = Some(suite);
            self.transcript.start(suite.hash);
            self.transcript.restart_with_message_hash();
            self.transcript.add(&message);
            self.hello
                .retry(server_hello.selected_group, server_hello.cookie)
                .map_err(|error| fail(Alert::IllegalParameter, error))?;
            let second = self.hello.encode();
            self.transcript.add(&second);
            self.output.push_back(Output::Data(second));
            return Ok(());
        }
        let (group, data) = server_hello
            .share
            .ok_or_else(|| fail(Alert::HandshakeFailure, "server sent no key share"))?;
        let index = (self
            .hello
            .shares
            .iter()
            .position(|share| share.group == group))
        .ok_or_else(|| fail(Alert::IllegalParameter, "server selected unsupported group"))?;
        let share = self.hello.shares.swap_remove(index);
        let shared = share
            .agree(&data)
            .ok_or_else(|| fail(Alert::IllegalParameter, "invalid server key share"))?;
        if !self.retried {
            self.transcript.start(suite.hash);
        }
        self.transcript.add(&message);
        self.suite = Some(suite);

        let hash = suite.hash;
        let zeros = vec![0; hash.len()];
        let early = hash.extract(&[], &zeros);
        let derived = hash.derive_secret(&early, "derived", &hash.hash(&[]));
        let handshake_secret = hash.extract(&derived, &shared);
        let transcript = self.transcript.current();
        let client = hash.derive_secret(&handshake_secret, "c hs traffic", &transcript);
        let server = hash.derive_secret(&handshake_secret, "s hs traffic", &transcript);
        self.output.push_back(Output::Keys(Secrets {
            suite,
            client: client.clone(),
            server: server.clone(),
        }));
        self.handshake = Some((handshake_secret, client, server));
        self.expect = Expect::EncryptedExtensions;
        Ok(())
    }

    fn encrypted_extensions(&mut self, message: Vec<u8>) -> Result<(), Error> {
        if message[0] != ENCRYPTED_EXTENSIONS {
            return Err(fail(Alert::UnexpectedMessage, "expected encrypted extensions").into());
        }
        let mut r = Reader::new(&message[4..]);
        let mut extensions = Reader::new(r.u16_prefixed().map_err(Failure::from)?);
        while !extensions.is_empty() {
            let kind = extensions.u16().map_err(Failure::from)?;
            let body = extensions.u16_prefixed().map_err(Failure::from)?;
            match kind {
                0x0010 => {
                    let mut body = Reader::new(body);
                    let mut list = Reader::new(body.u16_prefixed().map_err(Failure::from)?);
                    let protocol = list.u8_prefixed().map_err(Failure::from)?.to_vec();
                    if !list.is_empty() || !self.hello.alpn().contains(&protocol) {
                        return Err(fail(
                            Alert::IllegalParameter,
                            "server selected unadvertised ALPN protocol",
                        )
                        .into());
                    }
                    self.alpn = Some(protocol);
                }
                0x0039 => self.transport_parameters = Some(body.to_vec()),
                17513 | 17613 => self.application_settings = Some(kind),
                _ => {}
            }
        }
        if self.alpn.is_none() && !self.hello.alpn().is_empty() {
            return Err(Error {
                alert: NO_APPLICATION_PROTOCOL,
                message: "server selected no ALPN protocol".to_string(),
            });
        }
        if self.transport_parameters.is_none() {
            return Err(Error {
                alert: MISSING_EXTENSION,
                message: "server sent no QUIC transport parameters".to_string(),
            });
        }
        self.transcript.add(&message);
        self.expect = Expect::Certificate;
        Ok(())
    }

    fn certificate(&mut self, message: Vec<u8>) -> Result<(), Error> {
        if message[0] == CERTIFICATE_REQUEST && self.requested.is_none() {
            self.requested = Some(CertificateRequest::parse(&message)?);
            self.transcript.add(&message);
            return Ok(());
        }
        let chain = match message[0] {
            CERTIFICATE => Certificate::parse(&message[4..])?,
            COMPRESSED_CERTIFICATE => Certificate::parse(&decompress(&message[4..], &self.hello)?)?,
            _ => return Err(fail(Alert::UnexpectedMessage, "expected a certificate").into()),
        };
        self.transcript.add(&message);
        let (end_entity, intermediates) = chain
            .chain
            .split_first()
            .ok_or_else(|| fail(Alert::DecodeError, "server sent no certificate"))?;
        (self
            .config
            .verifier
            .verify(end_entity, intermediates, &self.server_name, &chain.ocsp))
        .map_err(|error| fail(Alert::BadCertificate, error.to_string()))?;
        self.chain = chain.chain;
        self.expect = Expect::CertificateVerify;
        Ok(())
    }

    fn certificate_verify(&mut self, message: Vec<u8>) -> Result<(), Error> {
        if message[0] != CERTIFICATE_VERIFY {
            return Err(fail(Alert::UnexpectedMessage, "expected a certificate verify").into());
        }
        let mut body = Reader::new(&message[4..]);
        let scheme = SignatureScheme::from(body.u16().map_err(Failure::from)?);
        let signature = body.u16_prefixed().map_err(Failure::from)?;
        let signed = signed_content(
            b"TLS 1.3, server CertificateVerify",
            &self.transcript.current(),
        );
        (self
            .config
            .verifier
            .verify_tls13(&self.chain[0], scheme, &signed, signature))
        .map_err(|error| fail(Alert::DecryptError, error.to_string()))?;
        self.transcript.add(&message);
        self.expect = Expect::Finished;
        Ok(())
    }

    fn finished(&mut self, message: Vec<u8>) -> Result<(), Error> {
        if message[0] != FINISHED {
            return Err(fail(Alert::UnexpectedMessage, "expected finished").into());
        }
        let suite = self.suite.expect("suite chosen");
        let (handshake_secret, client_secret, server_secret) =
            self.handshake.take().expect("handshake secrets");
        if !finished_matches(
            suite,
            &server_secret,
            &self.transcript.current(),
            &message[4..],
        ) {
            return Err(fail(Alert::DecryptError, "invalid server finished hash").into());
        }
        self.transcript.add(&message);

        let hash = suite.hash;
        let server_finished = self.transcript.current();
        let derived = hash.derive_secret(&handshake_secret, "derived", &hash.hash(&[]));
        let master = hash.extract(&derived, &vec![0; hash.len()]);
        let client = hash.derive_secret(&master, "c ap traffic", &server_finished);
        let server = hash.derive_secret(&master, "s ap traffic", &server_finished);
        self.exporter = Some(hash.derive_secret(&master, "exp master", &server_finished));

        let mut flight = Vec::new();
        // As uTLS: ALPS is answered with empty settings.
        if let Some(code) = self.application_settings {
            let message = handshake(ENCRYPTED_EXTENSIONS, |w| {
                w.prefixed(2, |w| {
                    w.u16(code);
                    w.u16(0);
                })
            });
            self.transcript.add(&message);
            flight.extend_from_slice(&message);
        }
        if let Some(request) = self.requested.take() {
            for message in self.client_certificate(&request)? {
                self.transcript.add(&message);
                flight.extend_from_slice(&message);
            }
        }
        let verify_data = finished(suite, &client_secret, &self.transcript.current());
        flight.extend_from_slice(&handshake(FINISHED, |w| w.slice(&verify_data)));
        self.output.push_back(Output::Data(flight));
        self.output.push_back(Output::Keys(Secrets {
            suite,
            client,
            server,
        }));
        self.expect = Expect::Done;
        Ok(())
    }

    /// The client's Certificate and, with a key that can sign one of the schemes asked for,
    /// its CertificateVerify.
    fn client_certificate(&self, request: &CertificateRequest) -> Result<Vec<Vec<u8>>, Error> {
        let signer = self.config.identity.as_ref().and_then(|identity| {
            let offered: Vec<SignatureScheme> = request
                .schemes
                .iter()
                .copied()
                .filter(|&scheme| crate::verify::supported_in_tls13(scheme))
                .map(SignatureScheme::from)
                .collect();
            identity
                .key
                .choose_scheme(&offered)
                .map(|signer| (identity, signer))
        });
        let certificate = handshake(CERTIFICATE, |w| {
            w.u8_prefixed(&request.context);
            w.prefixed(3, |w| {
                for certificate in signer
                    .as_ref()
                    .map(|(identity, _)| &identity.cert[..])
                    .unwrap_or_default()
                {
                    w.prefixed(3, |w| w.slice(certificate));
                    w.u16(0);
                }
            })
        });
        let Some((_, signer)) = signer else {
            return Ok(vec![certificate]);
        };
        let mut through = self.transcript.clone();
        through.add(&certificate);
        let signed = signed_content(b"TLS 1.3, client CertificateVerify", &through.current());
        let signature = signer
            .sign(&signed)
            .map_err(|error| fail(Alert::HandshakeFailure, error.to_string()))?;
        let verify = handshake(CERTIFICATE_VERIFY, |w| {
            w.u16(u16::from(signer.scheme()));
            w.u16_prefixed(&signature);
        });
        Ok(vec![certificate, verify])
    }
}

/// HKDF-Expand-Label with a label of any bytes, as an exporter's may be.
fn expand_label(hash: Hash, secret: &[u8], label: &[u8], context: &[u8], length: usize) -> Vec<u8> {
    let mut info = Vec::with_capacity(4 + 6 + label.len() + context.len());
    info.extend_from_slice(&(length as u16).to_be_bytes());
    info.push((6 + label.len()) as u8);
    info.extend_from_slice(b"tls13 ");
    info.extend_from_slice(label);
    info.push(context.len() as u8);
    info.extend_from_slice(context);
    hash.expand(secret, &info, length)
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use rustls::client::WebPkiServerVerifier;
    use rustls::pki_types::pem::PemObject;
    use rustls::pki_types::{CertificateDer, PrivateKeyDer};
    use rustls::quic::{Connection, ServerConnection, Version};

    use super::*;
    use crate::codec::Reader;
    use crate::verify::{Roots, ServerVerifier};

    fn data(name: &str) -> Vec<u8> {
        std::fs::read(
            Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("../../modules/system/tls/tests/data")
                .join(name),
        )
        .unwrap()
    }

    fn config(alpn: &[&[u8]]) -> Arc<Config> {
        let provider = Arc::new(crate::ring_provider());
        let mut roots = rustls::RootCertStore::empty();
        roots
            .add(CertificateDer::from_pem_slice(&data("ca.pem")).unwrap())
            .unwrap();
        let webpki =
            WebPkiServerVerifier::builder_with_provider(Arc::new(roots), Arc::clone(&provider))
                .build()
                .unwrap();
        let verifier = Arc::new(ServerVerifier {
            pins: Vec::new(),
            roots: Some(Roots::Own(Some(webpki))),
            names: Vec::new(),
            certificates: Vec::new(),
            algorithms: provider.signature_verification_algorithms,
            provider,
            clock: Default::default(),
        });
        Arc::new(Config {
            preset: &CHROME,
            alpn: alpn.iter().map(|protocol| protocol.to_vec()).collect(),
            verifier,
            identity: None,
            reality: None,
            session_id: None,
            fragment: Default::default(),
        })
    }

    fn server(alpn: &[u8]) -> Connection {
        let mut config =
            rustls::ServerConfig::builder_with_provider(Arc::new(crate::ring_provider()))
                .with_protocol_versions(&[&rustls::version::TLS13])
                .unwrap()
                .with_no_client_auth()
                .with_single_cert(
                    vec![CertificateDer::from_pem_slice(&data("server.pem")).unwrap()],
                    PrivateKeyDer::from_pem_slice(&data("server.key")).unwrap(),
                )
                .unwrap();
        config.alpn_protocols = vec![alpn.to_vec()];
        config.max_early_data_size = 0;
        Connection::Server(
            ServerConnection::new(Arc::new(config), Version::V1, b"\x01\x02\x75\x30".to_vec())
                .unwrap(),
        )
    }

    /// Runs the handshake, the client's flight of each level handed to the server and back,
    /// and returns the client's 1-RTT secrets and the server's.
    fn run(client: &mut Client, server: &mut Connection) -> Result<(Secrets, Vec<u8>), Error> {
        let mut client_level = 0;
        let mut client_keys = None;
        for _ in 0..8 {
            loop {
                let mut chunk = Vec::new();
                let space = match client_level {
                    0 => rustls::quic::Space::Initial,
                    1 => rustls::quic::Space::Handshake,
                    _ => rustls::quic::Space::ApplicationData,
                };
                let keys = client.write(&mut chunk);
                if !chunk.is_empty() {
                    server
                        .read_hs_in_space(&chunk, space)
                        .map_err(|error| Error {
                            alert: 0,
                            message: error.to_string(),
                        })?;
                }
                match keys {
                    Some(keys) => {
                        client_level += 1;
                        if client_level == 2 {
                            client_keys = Some(keys);
                        }
                    }
                    None => break,
                }
            }
            loop {
                let mut out = Vec::new();
                let change = server.write_hs(&mut out);
                if !out.is_empty() {
                    client.read(&out)?;
                }
                if change.is_none() {
                    break;
                }
            }
            if let (Some(keys), false) = (
                &client_keys,
                client.is_handshaking() || server.is_handshaking(),
            ) {
                let mut exported = vec![0; 32];
                server
                    .export_keying_material(&mut exported, b"label", Some(b"context"))
                    .unwrap();
                return Ok((keys.clone(), exported));
            }
        }
        Err(Error {
            alert: 0,
            message: "handshake did not finish".to_string(),
        })
    }

    #[test]
    fn completes_with_a_rustls_server() {
        let mut client = Client::new(
            config(&[b"h3"]),
            Some("example.com"),
            ServerName::try_from("example.com").unwrap(),
            b"\x01\x02\x75\x30".to_vec(),
        );
        let mut server = server(b"h3");
        let (_, exported) = run(&mut client, &mut server).unwrap();
        assert_eq!(client.alpn(), Some(&b"h3"[..]));
        assert_eq!(
            client.transport_parameters(),
            Some(&b"\x01\x02\x75\x30"[..])
        );
        assert_eq!(
            server.quic_transport_parameters(),
            Some(&b"\x01\x02\x75\x30"[..])
        );
        let mut ours = vec![0; 32];
        assert!(client.export(&mut ours, b"label", b"context"));
        assert_eq!(ours, exported);
    }

    #[test]
    fn refuses_a_certificate_for_another_name() {
        let mut client = Client::new(
            config(&[b"h3"]),
            Some("example.org"),
            ServerName::try_from("example.org").unwrap(),
            Vec::new(),
        );
        let error = run(&mut client, &mut server(b"h3")).err().unwrap();
        assert_eq!(
            error.alert,
            Alert::BadCertificate as u8,
            "{}",
            error.message
        );
    }

    #[test]
    fn initial_secrets_match_rfc_9001() {
        // RFC 9001, appendix A.1.
        let secrets = Secrets::initial(&[0x83, 0x94, 0xc8, 0xf0, 0x3e, 0x51, 0x57, 0x08]);
        let keys = secrets.keys(&secrets.client);
        let hex = |bytes: &[u8]| {
            bytes
                .iter()
                .map(|byte| format!("{byte:02x}"))
                .collect::<String>()
        };
        assert_eq!(hex(&keys.key), "1f369613dd76d5467730efcbe3b1a22d");
        assert_eq!(hex(&keys.iv), "fa044b2f42a3fd3b46fb255c");
        assert_eq!(hex(&keys.header), "9f50449e04a0e810283a1e9933adedd2");
        let keys = secrets.keys(&secrets.server);
        assert_eq!(hex(&keys.key), "cf3a5331653c364c88f0f379b6067e37");
    }

    /// The hello sing-box's ChromeParrot sends, its random parts aside.
    #[test]
    fn hello_is_chromes_over_quic() {
        let hello = Hello::for_quic(
            &CHROME,
            Some("example.com"),
            &[b"h3".to_vec()],
            vec![0x01, 0x01, 0x00],
        )
        .encode();
        let mut r = Reader::new(&hello[4..]);
        assert_eq!(r.u16().unwrap(), 0x0303);
        r.take(32).unwrap();
        assert!(
            r.u8_prefixed().unwrap().is_empty(),
            "QUIC sends no session ID"
        );
        assert_eq!(
            r.u16_prefixed().unwrap(),
            [0x13, 0x01, 0x13, 0x02, 0x13, 0x03]
        );
        assert_eq!(r.u8_prefixed().unwrap(), [0]);
        let mut extensions = Reader::new(r.u16_prefixed().unwrap());
        let mut kinds = Vec::new();
        while !extensions.is_empty() {
            let kind = extensions.u16().unwrap();
            let body = extensions.u16_prefixed().unwrap();
            match kind {
                0x0039 => assert_eq!(body, [0x01, 0x01, 0x00]),
                0x44cd => assert_eq!(body, [0, 3, 2, b'h', b'3']),
                0x002b => assert_eq!(body, [2, 3, 4]),
                0x000a => assert_eq!(body, [0, 8, 0x11, 0xec, 0, 0x1d, 0, 0x17, 0, 0x18]),
                0x0033 => assert_eq!(body.len(), 2 + 4 + 1216 + 4 + 32),
                0xca34 => assert_eq!(body.len(), 2 + 28 + 8 * 5 + 9 * 8 + 11 * 4),
                _ => {}
            }
            kinds.push(kind);
        }
        kinds.sort();
        assert_eq!(
            kinds,
            [
                0x0000, 0x000a, 0x000d, 0x0010, 0x001b, 0x002b, 0x002d, 0x0033, 0x0039, 0x44cd,
                0xca34, 0xfe0d
            ]
        );
    }
}
