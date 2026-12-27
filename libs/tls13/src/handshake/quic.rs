//! The TLS 1.3 handshake as QUIC carries it (RFC 9001): CRYPTO data in place of records,
//! secrets for QUIC's packet protection in place of record keys, transport parameters in the
//! hello, an empty session ID and no ChangeCipherSpec. [`CHROME`] is the hello Chrome sends over
//! QUIC, as sing-box 1.14.4's ChromeParrot builds it, [`GO`] the one quic-go sends.

use std::sync::Arc;

use rustls::pki_types::{CertificateDer, ServerName};

use super::{Config, Expect, Failure, Handshake, Output};
use crate::hello::Ext::*;
use crate::hello::{Hello, Preset};
use crate::kx::{SECP256R1, SECP384R1, X25519, X25519MLKEM768};
use crate::schedule::Suite;
use zeroize::Zeroizing;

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

/// Go's hello over QUIC, as quic-go sends it from Go 1.26's `crypto/tls` in sing-box 1.14.4: a
/// fixed order, TLS 1.3 alone, the three hybrid groups but one key share of them, its X25519
/// half sent again as the X25519 share.
pub static GO: Preset = Preset {
    ciphers: &[0x1301, 0x1302, 0x1303],
    extensions: &[
        ServerName,
        PointFormats,
        RenegotiationInfo,
        ExtendedMasterSecret,
        SignedCertificateTimestamp,
        QuicTransportParameters,
        StatusRequest,
        SupportedGroups(&[
            X25519MLKEM768,
            SECP256R1MLKEM768,
            SECP384R1MLKEM1024,
            X25519,
            SECP256R1,
            SECP384R1,
            SECP521R1,
        ]),
        SignatureAlgorithms(&[0x0804, 0x0403, 0x0807, 0x0805, 0x0806, 0x0503, 0x0603]),
        SignatureAlgorithmsCert(&[
            0x0804, 0x0403, 0x0807, 0x0805, 0x0806, 0x0401, 0x0501, 0x0601, 0x0503, 0x0603, 0x0201,
            0x0203,
        ]),
        Alpn,
        SupportedVersions(&[0x0304]),
        KeyShare(&[X25519MLKEM768, X25519]),
    ],
    shuffle: false,
    // Go offers what it is given, nothing of its own.
    alpn: &[],
    client: "Go",
    reuse_x25519: true,
    user_agent: "Go-http-client/1.1",
};

/// Groups Go offers that this client has no key share of: a server that asks for one fails.
const SECP256R1MLKEM768: u16 = 0x11eb;
const SECP384R1MLKEM1024: u16 = 0x11ed;
const SECP521R1: u16 = 0x0019;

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
    pub client: Zeroizing<Vec<u8>>,
    pub server: Zeroizing<Vec<u8>>,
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
            client: Zeroizing::new(suite.hash.expand_label(
                &initial,
                "client in",
                &[],
                suite.hash.len(),
            )),
            server: Zeroizing::new(suite.hash.expand_label(
                &initial,
                "server in",
                &[],
                suite.hash.len(),
            )),
        }
    }

    /// The secrets after a key update (RFC 9001, section 6.1).
    pub fn updated(&self) -> Secrets {
        let hash = self.suite.hash;
        Secrets {
            suite: self.suite,
            client: Zeroizing::new(hash.expand_label(&self.client, "quic ku", &[], hash.len())),
            server: Zeroizing::new(hash.expand_label(&self.server, "quic ku", &[], hash.len())),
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

/// A client handshake fed with the server's CRYPTO data and drained of its own.
pub struct Client {
    config: Arc<Config>,
    handshake: Handshake,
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
        Client {
            handshake: Handshake::new(hello, server_name, None, None),
            config,
        }
    }

    pub fn is_handshaking(&self) -> bool {
        self.handshake.expect != Expect::Done
    }

    /// The protocol ALPN agreed on, once the server's EncryptedExtensions are in.
    pub fn alpn(&self) -> Option<&[u8]> {
        self.handshake.extensions.as_ref()?.alpn.as_deref()
    }

    /// The server's transport parameters, once its EncryptedExtensions are in.
    pub fn transport_parameters(&self) -> Option<&[u8]> {
        (self.handshake.extensions.as_ref()?.transport_parameters).as_deref()
    }

    /// The server's certificate chain, once verified.
    pub fn peer_certificates(&self) -> &[CertificateDer<'static>] {
        &self.handshake.chain
    }

    /// Takes CRYPTO data of the level the handshake is at. True when the server's
    /// EncryptedExtensions came with it.
    pub fn read(&mut self, data: &[u8]) -> Result<bool, Error> {
        let before = self.handshake.expect;
        self.handshake.read(&self.config, data)?;
        Ok(before == Expect::EncryptedExtensions && self.handshake.expect != before)
    }

    /// Appends what the client has to send at its current level to `out`. Secrets returned are
    /// those of the next level, which what follows is sent at.
    pub fn write(&mut self, out: &mut Vec<u8>) -> Option<Secrets> {
        while let Some(output) = self.handshake.output.pop_front() {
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
        let (Some(secret), Some(suite)) = (&self.handshake.exporter, self.handshake.suite) else {
            return false;
        };
        let hash = suite.hash;
        if out.len() > 255 * hash.len() {
            return false;
        }
        let derived = hash.expand_label(secret, label, &hash.hash(&[]), hash.len());
        out.copy_from_slice(&hash.expand_label(
            &derived,
            b"exporter",
            &hash.hash(context),
            out.len(),
        ));
        true
    }
}

#[cfg(test)]
pub(super) mod tests {
    use std::path::Path;

    use rustls::client::WebPkiServerVerifier;
    use rustls::pki_types::pem::PemObject;
    use rustls::pki_types::{CertificateDer, PrivateKeyDer};
    use rustls::quic::{Connection, ServerConnection, Version};

    use super::*;
    use crate::codec::Reader;
    use crate::handshake::{Alert, CERTIFICATE_VERIFY, FINISHED};
    use crate::verify::{Roots, ServerVerifier};

    pub(crate) fn data(name: &str) -> Vec<u8> {
        std::fs::read(
            Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("../../modules/system/tls/tests/data")
                .join(name),
        )
        .unwrap()
    }

    pub(crate) fn config(alpn: &[&[u8]]) -> Arc<Config> {
        preset_config(&CHROME, alpn)
    }

    pub(crate) fn preset_config(preset: &'static Preset, alpn: &[&[u8]]) -> Arc<Config> {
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
            preset,
            alpn: alpn.iter().map(|protocol| protocol.to_vec()).collect(),
            verifier,
            identity: None,
            reality: None,
            session_id: None,
            fragment: Default::default(),
            sessions: None,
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
        run_changing(client, server, |_| {})
    }

    /// [`run`] with what the server says passed through `change`.
    fn run_changing(
        client: &mut Client,
        server: &mut Connection,
        change: impl Fn(&mut [u8]),
    ) -> Result<(Secrets, Vec<u8>), Error> {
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
                let keys = server.write_hs(&mut out);
                if !out.is_empty() {
                    change(&mut out);
                    client.read(&out)?;
                }
                if keys.is_none() {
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
        assert!(
            error
                .message
                .starts_with("invalid peer certificate: not valid for name example.org: it is for"),
            "{}",
            error.message
        );
    }

    /// The server proves its key by the signature of CertificateVerify and that it saw the same
    /// handshake by Finished: a bit wrong in either ends the handshake.
    #[test]
    fn a_wrong_signature_or_finished_is_refused() {
        for (kind, refusal) in [
            (CERTIFICATE_VERIFY, "BadSignature"),
            (FINISHED, "invalid server finished hash"),
        ] {
            let mut client = Client::new(
                config(&[b"h3"]),
                Some("example.com"),
                ServerName::try_from("example.com").unwrap(),
                Vec::new(),
            );
            let garbled = std::cell::Cell::new(false);
            let garble = |mut flight: &mut [u8]| {
                while let [found, a, b, c, ..] = *flight {
                    let length = u32::from_be_bytes([0, a, b, c]) as usize;
                    let (message, rest) = flight.split_at_mut(4 + length);
                    if found == kind {
                        message[3 + length] ^= 1;
                        garbled.set(true);
                    }
                    flight = rest;
                }
            };
            let result = run_changing(&mut client, &mut server(b"h3"), garble);
            assert!(garbled.get(), "the server sent no message {kind}");
            let error = result.err().unwrap();
            assert_eq!(error.alert, Alert::DecryptError as u8);
            assert!(error.message.contains(refusal), "{}", error.message);
        }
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

    /// The hello of a tuic outbound of sing-box 1.14.4 to `example.com` (Go 1.26.10, quic-go
    /// v0.61.0-sing-box-mod.12), taken off its Initial packets: byte for byte with the random,
    /// the key shares and the transport parameters, which it carries, aside.
    #[test]
    fn hello_is_gos_over_quic() {
        let text = include_str!("../testdata/go-quic-hello.hex").trim();
        let go: Vec<u8> = (0..text.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap())
            .collect();
        let (parameters, shares) = {
            let mut r = Reader::new(&go[4 + 2 + 32 + 1 + 2 + 6 + 2..]);
            r.u16().unwrap();
            let (mut parameters, mut shares) = (None, None);
            while !r.is_empty() {
                let (kind, body) = (r.u16().unwrap(), r.u16_prefixed().unwrap());
                match kind {
                    0x0039 => parameters = Some(body.to_vec()),
                    0x0033 => shares = Some(body.len()),
                    _ => {}
                }
            }
            (parameters.unwrap(), shares.unwrap())
        };
        let hello = Hello::for_quic(&GO, Some("example.com"), &[b"h3".to_vec()], parameters);
        let ours = hello.encode();
        assert_eq!(ours.len(), go.len());
        let share = |hello: &[u8]| {
            hello
                .windows(4)
                .position(|window| window == [0x00, 0x33, (shares >> 8) as u8, shares as u8])
                .unwrap()
        };
        let mask = |hello: &[u8]| {
            let mut masked = hello.to_vec();
            masked[6..38].fill(0);
            let at = share(hello) + 4;
            masked[at..at + shares].fill(0);
            masked
        };
        assert_eq!(share(&ours), share(&go));
        assert_eq!(mask(&ours), mask(&go));
        let at = share(&ours) + 4 + 2;
        assert_eq!(ours[at..at + 4], [0x11, 0xec, 0x04, 0xc0]);
        assert_eq!(
            ours[at + 4 + 1184..at + 4 + 1216],
            ours[at + 4 + 1216 + 4..at + 4 + 1216 + 4 + 32],
            "the X25519 half sent again"
        );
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
