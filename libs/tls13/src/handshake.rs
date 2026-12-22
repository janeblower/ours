//! The client side of a TLS 1.3 handshake (RFC 8446), with a HelloRetryRequest when the server
//! asks for one, resuming with a ticket the server gave when there is one (PSK with (EC)DHE, as
//! browsers resume); no early data. Only TLS 1.3: a server that picks an older version is an
//! error.

use std::collections::VecDeque;
use std::io::{self, Read};
use std::sync::Arc;
use zeroize::Zeroizing;

use rustls::SignatureScheme;
use rustls::pki_types::{CertificateDer, ServerName};
use rustls::sign::CertifiedKey;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use super::codec::{Reader, Truncated, handshake};
use super::conn::{Incoming, TlsStream};
use super::hello::{Hello, Preset};
use super::kx::{self, X25519};
use super::reality;
use super::record::{self, ALERT, APPLICATION_DATA, CHANGE_CIPHER_SPEC, HANDSHAKE, Keys};
use super::schedule::{Hash, Suite, Transcript};
use super::session::{Resumption, Sessions, Ticket};
use crate::verify::ServerVerifier;

pub mod quic;

const SERVER_HELLO: u8 = 2;
const NEW_SESSION_TICKET: u8 = 4;
const ENCRYPTED_EXTENSIONS: u8 = 8;
const CERTIFICATE: u8 = 11;
const CERTIFICATE_REQUEST: u8 = 13;
const CERTIFICATE_VERIFY: u8 = 15;
const FINISHED: u8 = 20;
const COMPRESSED_CERTIFICATE: u8 = 25;

/// The random of a ServerHello that is a HelloRetryRequest.
const RETRY_RANDOM: [u8; 32] = [
    0xcf, 0x21, 0xad, 0x74, 0xe5, 0x9a, 0x61, 0x11, 0xbe, 0x1d, 0x8c, 0x02, 0x1e, 0x65, 0xb8, 0x91,
    0xc2, 0xa2, 0x11, 0x16, 0x7a, 0xbb, 0x8c, 0x5e, 0x07, 0x9e, 0x09, 0xe2, 0xc8, 0xa8, 0x33, 0x9c,
];

/// Alerts this client sends when it gives up on a handshake.
#[derive(Clone, Copy)]
pub enum Alert {
    UnexpectedMessage = 10,
    HandshakeFailure = 40,
    BadCertificate = 42,
    IllegalParameter = 47,
    DecodeError = 50,
    DecryptError = 51,
    ProtocolVersion = 70,
    MissingExtension = 109,
    UnsupportedExtension = 110,
    NoApplicationProtocol = 120,
}

#[derive(Clone)]
pub struct Failure {
    alert: Option<Alert>,
    message: String,
}

/// What a REALITY client says when the server did not prove it holds the private key: the
/// server passed the connection to its site, as it does for anyone not its client.
pub const REALITY_UNAUTHENTICATED: &str = "REALITY: the server did not authenticate: public_key or short_id (or mldsa65_verify) does not match the server's, or the clocks are apart past its max_time_difference";

fn fail(alert: Alert, message: impl Into<String>) -> Failure {
    Failure {
        alert: Some(alert),
        message: message.into(),
    }
}

impl From<Truncated> for Failure {
    fn from(_: Truncated) -> Failure {
        fail(Alert::DecodeError, "malformed handshake message")
    }
}

impl From<io::Error> for Failure {
    fn from(error: io::Error) -> Failure {
        Failure {
            alert: None,
            message: error.to_string(),
        }
    }
}

/// What a connection is set up with, apart from where it goes.
pub struct Config {
    pub preset: &'static Preset,
    pub alpn: Vec<Vec<u8>>,
    pub verifier: Arc<ServerVerifier>,
    pub identity: Option<Arc<CertifiedKey>>,
    pub reality: Option<RealityClient>,
    pub session_id: Option<SessionId>,
    pub fragment: crate::fragment::Options,
    /// The tickets to resume with and to keep; none for REALITY and a hello whose session ID
    /// the protocol fills, which a resumed handshake would not prove.
    pub sessions: Option<Arc<Sessions>>,
}

impl Config {
    /// The tickets this hello may resume with and keep.
    fn sessions(&self, hello: &Hello) -> Option<&Arc<Sessions>> {
        (self.reality.is_none() && self.session_id.is_none() && hello.resumes())
            .then_some(self.sessions.as_ref())
            .flatten()
    }
}

/// Fills the session ID of a ClientHello, given the hello as a handshake message with a
/// session ID of zeros: for a protocol that signs its hello there (ShadowTLS v3).
pub type SessionId = Arc<dyn Fn(&[u8], &mut [u8; 32]) + Send + Sync>;

/// The REALITY server's public key and the short ID to present to it.
#[derive(Clone)]
pub struct RealityClient {
    pub public_key: [u8; 32],
    pub short_id: [u8; 8],
    /// `mldsa65_verify`: the server must also sign the handshake with the ML-DSA-65 key of it.
    pub mldsa65_verify: Option<Arc<reality::Mldsa65Verify>>,
    /// The time the session ID carries.
    pub clock: crate::verify::Clock,
}

/// Runs the handshake over `io`. `sni` is the name the hello carries, if any; `server_name` is
/// the one the certificate must be valid for. The hello is the preset's as it is, with no
/// record_size_limit of its own, which would set it apart from the browser's.
pub async fn connect<S: AsyncRead + AsyncWrite + Unpin>(
    config: &Config,
    mut io: S,
    sni: Option<&str>,
    server_name: &ServerName<'static>,
) -> io::Result<TlsStream<S>> {
    let mut incoming = Incoming::default();
    let mut write_keys = None;
    match drive(
        config,
        &mut io,
        &mut incoming,
        sni,
        server_name,
        &mut write_keys,
    )
    .await
    {
        Ok(done) => Ok(TlsStream::new(io, incoming, done)),
        Err(failure) => {
            if let Some(alert) = failure.alert {
                let mut out = Vec::new();
                match &mut write_keys {
                    Some(keys) => keys.seal(ALERT, &[2, alert as u8], &mut out),
                    None => out = record::plain(ALERT, 0x0303, &[2, alert as u8]),
                }
                let _ = io.write_all(&out).await;
            }
            Err(io::Error::other(format!(
                "TLS handshake: {}",
                failure.message
            )))
        }
    }
}

/// What the stream takes over once the handshake is done.
pub struct Done {
    pub read: Keys,
    pub write: Keys,
    pub alpn: Option<Vec<u8>>,
    /// The record_size_limit the server asked for, as plaintext per record.
    pub max_plaintext: usize,
    /// Whether that limit is the server's rather than the default.
    pub peer_limit: bool,
    /// False when REALITY was asked for and the server is not one.
    pub verified: bool,
    pub(crate) resumption: Option<Resumption>,
}

/// Seals who the client is into the session ID, by the key REALITY derives from the X25519
/// share and the server's public key, and returns that key.
fn seal_reality(hello: &mut Hello, reality: &RealityClient) -> Result<[u8; 32], Failure> {
    let share = (hello.shares.iter().find(|share| share.group == X25519))
        .or_else(|| {
            hello
                .shares
                .iter()
                .find(|share| share.group == kx::X25519MLKEM768)
        })
        .and_then(|share| share.x25519());
    let secret =
        share.ok_or_else(|| fail(Alert::HandshakeFailure, "REALITY needs an X25519 key share"))?;
    let shared = kx::x25519(secret, &reality.public_key)
        .ok_or_else(|| fail(Alert::HandshakeFailure, "invalid REALITY public key"))?;
    let auth = reality::auth_key(&shared, &hello.random);
    let now = reality.clock.unix_seconds();
    hello.session_id = [0; 32];
    let unsealed = hello.encode();
    let plain = reality::session_plaintext(now, reality.short_id);
    hello.session_id = reality::seal_session_id(&auth, &hello.random, plain, &unsealed);
    Ok(auth)
}

/// The handshake in records: the first hello as the preset and `fragment` send it, then a
/// ChangeCipherSpec before the client's next flight, as browsers send in middlebox
/// compatibility mode.
async fn drive<S: AsyncRead + AsyncWrite + Unpin>(
    config: &Config,
    io: &mut S,
    incoming: &mut Incoming,
    sni: Option<&str>,
    server_name: &ServerName<'static>,
    write: &mut Option<Keys>,
) -> Result<Done, Failure> {
    // Xray refuses a REALITY hello without the hybrid group; sing-box and our server take
    // X25519 out of it when they prefer that, so keeping it costs no compatibility.
    let mut hello = Hello::new(config.preset, sni, &config.alpn);
    let reality_auth = (config.reality.as_ref())
        .map(|reality| seal_reality(&mut hello, reality))
        .transpose()?;
    if let Some(seal) = &config.session_id {
        hello.session_id = [0; 32];
        let unsealed = hello.encode();
        seal(&unsealed, &mut hello.session_id);
    }
    let ticket = config
        .sessions(&hello)
        .and_then(|sessions| sessions.take(&server_name.to_str()));
    let mut handshake = Handshake::new(hello, server_name.clone(), reality_auth, ticket);
    let mut read: Option<Keys> = None;
    let mut sent_hello = false;
    let mut sent_change_cipher_spec = false;
    loop {
        let mut out = Vec::new();
        let mut application = None;
        while let Some(output) = handshake.output.pop_front() {
            match output {
                Output::Data(message) if !sent_hello => {
                    sent_hello = true;
                    let record = record::plain(HANDSHAKE, 0x0301, &message);
                    crate::fragment::write_hello(io, &record, config.fragment).await?;
                    io.flush().await?;
                }
                Output::Data(message) => {
                    if !sent_change_cipher_spec {
                        sent_change_cipher_spec = true;
                        out.extend(record::plain(CHANGE_CIPHER_SPEC, 0x0303, &[1]));
                    }
                    match write {
                        Some(keys) => keys.seal(HANDSHAKE, &message, &mut out),
                        None if message.len() > record::MAX_PLAINTEXT => {
                            return Err(fail(
                                Alert::IllegalParameter,
                                "the HelloRetryRequest cookie does not fit a record",
                            ));
                        }
                        None => out.extend(record::plain(HANDSHAKE, 0x0303, &message)),
                    }
                }
                Output::Keys(secrets) if read.is_none() => {
                    read = Some(Keys::new(secrets.suite, secrets.server.to_vec()));
                    *write = Some(Keys::new(secrets.suite, secrets.client.to_vec()));
                }
                Output::Keys(secrets) => application = Some(secrets),
            }
        }
        if !out.is_empty() {
            io.write_all(&out).await?;
            io.flush().await?;
        }
        if let Some(secrets) = application {
            let extensions = handshake.extensions.take().expect("encrypted extensions");
            return Ok(Done {
                read: Keys::new(secrets.suite, secrets.server.to_vec()),
                write: Keys::new(secrets.suite, secrets.client.to_vec()),
                alpn: extensions.alpn,
                max_plaintext: extensions.max_plaintext,
                peer_limit: extensions.record_size_limit.is_some(),
                verified: handshake.verified,
                resumption: handshake.resumption.take(),
            });
        }
        let (header, mut payload) = read_record(io, incoming).await?;
        match (header[0], read.as_mut()) {
            // Middlebox compatibility: a server may send one after a HelloRetryRequest or its
            // ServerHello.
            (CHANGE_CIPHER_SPEC, keys)
                if payload == [1] && (keys.is_some() || sent_change_cipher_spec) => {}
            (ALERT, _) => return Err(alert_received(&payload)),
            (HANDSHAKE, None) => handshake.read(config, &payload)?,
            (APPLICATION_DATA, Some(keys)) => {
                let (kind, length) = keys
                    .open(&header, &mut payload)
                    .map_err(|_| fail(Alert::DecryptError, "bad record MAC"))?;
                match kind {
                    HANDSHAKE => handshake.read(config, &payload[..length])?,
                    ALERT => return Err(alert_received(&payload[..length])),
                    _ => {
                        return Err(fail(
                            Alert::UnexpectedMessage,
                            "unexpected record in handshake",
                        ));
                    }
                }
            }
            (_, None) => {
                return Err(fail(
                    Alert::UnexpectedMessage,
                    "unexpected record before server hello",
                ));
            }
            (_, Some(_)) => {
                return Err(fail(
                    Alert::UnexpectedMessage,
                    "unexpected record in handshake",
                ));
            }
        }
    }
}

/// What the handshake has for the transport to send: its messages, and the secrets of the
/// next level, which what follows is sent at.
enum Output {
    Data(Vec<u8>),
    Keys(quic::Secrets),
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

/// The client's handshake without I/O, for TCP and QUIC alike: fed the server's handshake
/// messages, it queues its own and the secrets of each level.
struct Handshake {
    hello: Hello,
    server_name: ServerName<'static>,
    transcript: Transcript,
    /// Handshake bytes read but not yet split into messages.
    messages: Vec<u8>,
    expect: Expect,
    suite: Option<Suite>,
    retried: bool,
    handshake: Option<Stage>,
    extensions: Option<EncryptedExtensions>,
    requested: Option<CertificateRequest>,
    chain: Vec<CertificateDer<'static>>,
    output: VecDeque<Output>,
    exporter: Option<Zeroizing<Vec<u8>>>,
    failed: Option<Failure>,
    reality_auth: Option<[u8; 32]>,
    /// The last ClientHello and the ServerHello, as sent: what an ML-DSA-65 signature covers.
    sent_hello: Vec<u8>,
    server_hello: Vec<u8>,
    /// False when REALITY was asked for and the server is not one.
    verified: bool,
    /// The ticket offered, and its PSK once the server took it.
    ticket: Option<Ticket>,
    psk: Option<Zeroizing<Vec<u8>>>,
    resumption: Option<Resumption>,
}

impl Handshake {
    fn new(
        mut hello: Hello,
        server_name: ServerName<'static>,
        reality_auth: Option<[u8; 32]>,
        ticket: Option<Ticket>,
    ) -> Handshake {
        if let Some(ticket) = &ticket {
            offer(&mut hello, ticket, None);
        }
        let first = hello.encode();
        let mut transcript = Transcript::new();
        transcript.add(&first);
        Handshake {
            hello,
            server_name,
            transcript,
            messages: Vec::new(),
            expect: Expect::ServerHello,
            suite: None,
            retried: false,
            handshake: None,
            extensions: None,
            requested: None,
            chain: Vec::new(),
            exporter: None,
            failed: None,
            reality_auth,
            sent_hello: first.clone(),
            output: VecDeque::from([Output::Data(first)]),
            server_hello: Vec::new(),
            verified: true,
            ticket,
            psk: None,
            resumption: None,
        }
    }

    /// Takes handshake bytes of the level the handshake is at.
    fn read(&mut self, config: &Config, data: &[u8]) -> Result<(), Failure> {
        if let Some(failure) = &self.failed {
            return Err(failure.clone());
        }
        self.messages.extend_from_slice(data);
        let result = self.process(config);
        if let Err(failure) = &result {
            self.failed = Some(failure.clone());
        }
        result
    }

    fn process(&mut self, config: &Config) -> Result<(), Failure> {
        while let Some(message) = take_message(&mut self.messages)? {
            let before = self.expect;
            match before {
                Expect::ServerHello => self.server_hello(message)?,
                Expect::EncryptedExtensions => self.encrypted_extensions(message)?,
                Expect::Certificate => self.certificate(config, message)?,
                Expect::CertificateVerify => self.certificate_verify(config, message)?,
                Expect::Finished => self.finished(config, message)?,
                Expect::Done if message[0] == NEW_SESSION_TICKET => {}
                Expect::Done => {
                    return Err(fail(
                        Alert::UnexpectedMessage,
                        "unexpected handshake message after the handshake",
                    ));
                }
            }
            // Keys change after a ServerHello or HelloRetryRequest and after the server's
            // Finished: what carried it must end there (RFC 8446 §5.1).
            if matches!(before, Expect::ServerHello | Expect::Finished) && !self.messages.is_empty()
            {
                return Err(fail(
                    Alert::UnexpectedMessage,
                    "handshake message across a key change",
                ));
            }
        }
        Ok(())
    }

    fn server_hello(&mut self, message: Vec<u8>) -> Result<(), Failure> {
        let server_hello = ServerHello::parse(&message)?;
        let suite = chosen_suite(&server_hello, &self.hello)?;
        if server_hello.random == RETRY_RANDOM {
            if self.retried {
                return Err(fail(
                    Alert::UnexpectedMessage,
                    "server sent two HelloRetryRequest messages",
                ));
            }
            if server_hello.selected_group.is_none() && server_hello.cookie.is_none() {
                return Err(fail(
                    Alert::IllegalParameter,
                    "server sent an unnecessary HelloRetryRequest message",
                ));
            }
            self.retried = true;
            self.suite = Some(suite);
            self.transcript.start(suite.hash);
            self.transcript.restart_with_message_hash();
            self.transcript.add(&message);
            self.hello
                .retry(server_hello.selected_group, server_hello.cookie)
                .map_err(|error| fail(Alert::IllegalParameter, error))?;
            // RFC 8446, section 4.1.4: a ticket of another hash is left out.
            match self.ticket.take() {
                Some(kept) if kept.suite.hash == suite.hash => {
                    offer(&mut self.hello, &kept, Some(&self.transcript));
                    self.ticket = Some(kept);
                }
                _ => self.hello.psk = None,
            }
            let second = self.hello.encode();
            self.transcript.add(&second);
            self.sent_hello.clone_from(&second);
            self.output.push_back(Output::Data(second));
            return Ok(());
        }
        if self.suite.is_some_and(|retried| retried.id != suite.id) {
            return Err(fail(
                Alert::IllegalParameter,
                "server changed cipher suite after a HelloRetryRequest",
            ));
        }
        self.psk = match (server_hello.psk, &self.ticket) {
            (None, _) => None,
            (Some(0), Some(ticket)) if ticket.suite.hash == suite.hash => Some(ticket.psk.clone()),
            _ => {
                return Err(fail(
                    Alert::IllegalParameter,
                    "server selected a PSK it was not offered",
                ));
            }
        };
        let shared = agree(&mut self.hello, server_hello.share)?;
        if !self.retried {
            self.transcript.start(suite.hash);
        }
        self.transcript.add(&message);
        self.server_hello = message;
        self.suite = Some(suite);

        let (handshake_secret, client, server) = handshake_secrets(
            suite.hash,
            self.psk.as_deref().map(Vec::as_slice),
            &shared,
            &self.transcript.current(),
        );
        self.output.push_back(Output::Keys(quic::Secrets {
            suite,
            client: client.clone(),
            server: server.clone(),
        }));
        self.handshake = Some((handshake_secret, client, server));
        self.expect = Expect::EncryptedExtensions;
        Ok(())
    }

    fn encrypted_extensions(&mut self, message: Vec<u8>) -> Result<(), Failure> {
        self.extensions = Some(EncryptedExtensions::parse(&message, &self.hello)?);
        self.transcript.add(&message);
        // A resumed handshake proves the server by the ticket: no certificate follows.
        self.expect = match self.psk {
            Some(_) => Expect::Finished,
            None => Expect::Certificate,
        };
        Ok(())
    }

    fn certificate(&mut self, config: &Config, message: Vec<u8>) -> Result<(), Failure> {
        if message[0] == CERTIFICATE_REQUEST && self.requested.is_none() {
            self.requested = Some(CertificateRequest::parse(&message)?);
            self.transcript.add(&message);
            return Ok(());
        }
        let chain = server_certificate(&message, &self.hello)?;
        self.transcript.add(&message);
        let (end_entity, intermediates) = chain
            .chain
            .split_first()
            .ok_or_else(|| fail(Alert::DecodeError, "server sent no certificate"))?;
        // A REALITY server proves itself by the HMAC; anything else must be a real certificate
        // of the name, and then this is not the REALITY server.
        let mldsa65 = config
            .reality
            .as_ref()
            .and_then(|reality| reality.mldsa65_verify.as_deref());
        self.verified = self.reality_auth.is_none_or(|auth| {
            reality::verify_certificate(
                &auth,
                end_entity,
                mldsa65.map(|key| (key, &self.sent_hello[..], &self.server_hello[..])),
            )
        });
        if self.reality_auth.is_none() || !self.verified {
            config.verifier.verify(end_entity, intermediates, &self.server_name, &chain.ocsp).map_err(|error| {
                let why = crate::verify::describe(&error);
                match self.reality_auth {
                    Some(_) => fail(Alert::BadCertificate, format!("{REALITY_UNAUTHENTICATED}; it answered with a certificate that does not verify ({why})")),
                    None => fail(Alert::BadCertificate, why),
                }
            })?;
        }
        self.chain = chain.chain;
        self.expect = Expect::CertificateVerify;
        Ok(())
    }

    fn certificate_verify(&mut self, config: &Config, message: Vec<u8>) -> Result<(), Failure> {
        let transcript = self.transcript.current();
        check_certificate_verify(&config.verifier, &self.chain[0], &message, &transcript)?;
        self.transcript.add(&message);
        self.expect = Expect::Finished;
        Ok(())
    }

    fn finished(&mut self, config: &Config, message: Vec<u8>) -> Result<(), Failure> {
        let suite = self.suite.expect("suite chosen");
        let (handshake_secret, client_secret, server_secret) =
            self.handshake.take().expect("handshake secrets");
        check_finished(suite, &server_secret, &self.transcript.current(), &message)?;
        self.transcript.add(&message);

        let server_finished = self.transcript.current();
        let (master, client, server) =
            application_secrets(suite.hash, &handshake_secret, &server_finished);
        self.exporter = Some(Zeroizing::new(suite.hash.derive_secret(
            &master,
            "exp master",
            &server_finished,
        )));

        let settings = self
            .extensions
            .as_ref()
            .and_then(|e| e.application_settings);
        let flight = client_flight(
            config,
            &mut self.transcript,
            settings,
            self.requested.take().as_ref(),
            suite,
            &client_secret,
        )?;
        self.resumption = config.sessions(&self.hello).map(|sessions| {
            let mut through = self.transcript.clone();
            through.add(flight.last().expect("the client's Finished"));
            Resumption {
                sessions: Arc::clone(sessions),
                server: self.server_name.to_str().into_owned(),
                suite,
                secret: Zeroizing::new(suite.hash.derive_secret(
                    &master,
                    "res master",
                    &through.current(),
                )),
            }
        });
        for message in flight {
            self.output.push_back(Output::Data(message));
        }
        self.output.push_back(Output::Keys(quic::Secrets {
            suite,
            client,
            server,
        }));
        self.expect = Expect::Done;
        Ok(())
    }
}

/// Offers `ticket` in `hello`, its binder over the hello so far after `before`, the transcript
/// of a HelloRetryRequest.
fn offer(hello: &mut Hello, ticket: &Ticket, before: Option<&Transcript>) {
    let hash = ticket.suite.hash;
    hello.psk = Some((
        ticket.identity.clone(),
        ticket.obfuscated_age(),
        vec![0; hash.len()],
    ));
    let encoded = hello.encode();
    let truncated = &encoded[..encoded.len() - hello.binders_len()];
    let transcript = match before {
        Some(before) => {
            let mut through = before.clone();
            through.add(truncated);
            through.current()
        }
        None => hash.hash(truncated),
    };
    let early = Zeroizing::new(hash.extract(&[], &ticket.psk));
    let binder_key = Zeroizing::new(hash.derive_secret(&early, "res binder", &hash.hash(&[])));
    let key = Zeroizing::new(hash.expand_label(&binder_key, "finished", &[], hash.len()));
    if let Some((_, _, binder)) = &mut hello.psk {
        *binder = hash.hmac_sign(&key, &transcript);
    }
}

/// A whole handshake message off the front of `messages`, if one is there.
fn take_message(messages: &mut Vec<u8>) -> Result<Option<Vec<u8>>, Failure> {
    if messages.len() < 4 {
        return Ok(None);
    }
    let length = (usize::from(messages[1]) << 16)
        | (usize::from(messages[2]) << 8)
        | usize::from(messages[3]);
    if length > 1 << 18 {
        return Err(fail(Alert::DecodeError, "handshake message too large"));
    }
    if messages.len() < 4 + length {
        return Ok(None);
    }
    let rest = messages.split_off(4 + length);
    Ok(Some(std::mem::replace(messages, rest)))
}

async fn read_record<S: AsyncRead + Unpin>(
    io: &mut S,
    incoming: &mut Incoming,
) -> Result<([u8; 5], Vec<u8>), Failure> {
    loop {
        match incoming.take_record() {
            Ok(Some((header, payload))) => return Ok((header, incoming.payload(payload).to_vec())),
            Ok(None) => {}
            Err(()) => return Err(fail(Alert::DecodeError, "oversized record")),
        }
        let read = io.read(incoming.spare()).await?;
        if read == 0 {
            return Err(Failure {
                alert: None,
                message: "connection closed during handshake".to_string(),
            });
        }
        incoming.filled(read);
    }
}

fn alert_received(payload: &[u8]) -> Failure {
    let alert = payload.get(1).copied().unwrap_or_default();
    let what = format!("{:?}", rustls::AlertDescription::from(alert));
    Failure {
        alert: None,
        message: format!(
            "the peer refused the handshake with TLS alert `{}`",
            crate::verify::words(&what)
        ),
    }
}

fn signed_content(context: &[u8], transcript: &[u8]) -> Vec<u8> {
    let mut content = vec![0x20; 64];
    content.extend_from_slice(context);
    content.push(0);
    content.extend_from_slice(transcript);
    content
}

fn finished(suite: Suite, secret: &[u8], transcript: &[u8]) -> Vec<u8> {
    let key = suite
        .hash
        .expand_label(secret, "finished", &[], suite.hash.len());
    suite.hash.hmac_sign(&key, transcript)
}

/// Checks the server's Finished `message` against `transcript` up to it.
fn check_finished(
    suite: Suite,
    secret: &[u8],
    transcript: &[u8],
    message: &[u8],
) -> Result<(), Failure> {
    if message[0] != FINISHED {
        return Err(fail(Alert::UnexpectedMessage, "expected finished"));
    }
    let key = suite
        .hash
        .expand_label(secret, "finished", &[], suite.hash.len());
    if !suite.hash.hmac_verify(&key, transcript, &message[4..]) {
        return Err(fail(Alert::DecryptError, "invalid server finished hash"));
    }
    Ok(())
}

/// The suite a ServerHello or HelloRetryRequest chose, once it is an answer to `hello`.
fn chosen_suite(server_hello: &ServerHello, hello: &Hello) -> Result<Suite, Failure> {
    if server_hello.version != Some(0x0304) {
        return Err(fail(
            Alert::ProtocolVersion,
            "server selected TLS 1.2 or older; only TLS 1.3 is supported",
        ));
    }
    if server_hello.session_id != hello.sent_session_id() {
        return Err(fail(
            Alert::IllegalParameter,
            "server echoed the wrong session ID",
        ));
    }
    Suite::by_id(server_hello.cipher)
        .filter(|suite| hello.ciphers().any(|offered| offered == suite.id))
        .ok_or_else(|| {
            fail(
                Alert::IllegalParameter,
                "server chose an unoffered cipher suite",
            )
        })
}

/// The shared secret of the key share the server answered, which leaves `hello`.
fn agree(hello: &mut Hello, share: Option<(u16, Vec<u8>)>) -> Result<Zeroizing<Vec<u8>>, Failure> {
    let (group, data) =
        share.ok_or_else(|| fail(Alert::HandshakeFailure, "server sent no key share"))?;
    let index = (hello.shares.iter().position(|share| share.group == group))
        .ok_or_else(|| fail(Alert::IllegalParameter, "server selected unsupported group"))?;
    let share = hello.shares.swap_remove(index);
    share
        .agree(&data)
        .ok_or_else(|| fail(Alert::IllegalParameter, "invalid server key share"))
}

/// A secret of the key schedule, and the client's and server's traffic secrets made from it.
pub(crate) type Stage = (Zeroizing<Vec<u8>>, Zeroizing<Vec<u8>>, Zeroizing<Vec<u8>>);

/// The handshake secret and the client's and server's handshake traffic secrets.
pub(crate) fn handshake_secrets(
    hash: Hash,
    psk: Option<&[u8]>,
    shared: &[u8],
    transcript: &[u8],
) -> Stage {
    let zeros = vec![0; hash.len()];
    let early = Zeroizing::new(hash.extract(&[], psk.unwrap_or(&zeros)));
    let derived = Zeroizing::new(hash.derive_secret(&early, "derived", &hash.hash(&[])));
    let handshake_secret = Zeroizing::new(hash.extract(&derived, shared));
    let client = Zeroizing::new(hash.derive_secret(&handshake_secret, "c hs traffic", transcript));
    let server = Zeroizing::new(hash.derive_secret(&handshake_secret, "s hs traffic", transcript));
    (handshake_secret, client, server)
}

/// The master secret and the client's and server's application traffic secrets.
pub(crate) fn application_secrets(hash: Hash, handshake_secret: &[u8], transcript: &[u8]) -> Stage {
    let derived = Zeroizing::new(hash.derive_secret(handshake_secret, "derived", &hash.hash(&[])));
    let master = Zeroizing::new(hash.extract(&derived, &vec![0; hash.len()]));
    let client = Zeroizing::new(hash.derive_secret(&master, "c ap traffic", transcript));
    let server = Zeroizing::new(hash.derive_secret(&master, "s ap traffic", transcript));
    (master, client, server)
}

/// The server's Certificate or CompressedCertificate `message`.
fn server_certificate(message: &[u8], hello: &Hello) -> Result<Certificate, Failure> {
    match message[0] {
        CERTIFICATE => Certificate::parse(&message[4..]),
        COMPRESSED_CERTIFICATE => Certificate::parse(&decompress(&message[4..], hello)?),
        _ => Err(fail(Alert::UnexpectedMessage, "expected a certificate")),
    }
}

/// Checks the server's CertificateVerify `message`, of `transcript` up to it, by `end_entity`.
fn check_certificate_verify(
    verifier: &ServerVerifier,
    end_entity: &CertificateDer<'_>,
    message: &[u8],
    transcript: &[u8],
) -> Result<(), Failure> {
    if message[0] != CERTIFICATE_VERIFY {
        return Err(fail(
            Alert::UnexpectedMessage,
            "expected a certificate verify",
        ));
    }
    let mut body = Reader::new(&message[4..]);
    let scheme = SignatureScheme::from(body.u16()?);
    let signature = body.u16_prefixed()?;
    let signed = signed_content(b"TLS 1.3, server CertificateVerify", transcript);
    verifier
        .verify_tls13(end_entity, scheme, &signed, signature)
        .map_err(|error| fail(Alert::DecryptError, error.to_string()))
}

/// The client's last flight: the answer to ALPS, its certificate when asked for one, and its
/// Finished. All but the Finished go into `transcript`.
fn client_flight(
    config: &Config,
    transcript: &mut Transcript,
    application_settings: Option<u16>,
    request: Option<&CertificateRequest>,
    suite: Suite,
    client_secret: &[u8],
) -> Result<Vec<Vec<u8>>, Failure> {
    let mut flight = Vec::new();
    // As uTLS: ALPS is answered with empty settings, sing-box giving it none.
    if let Some(code) = application_settings {
        let message = handshake(ENCRYPTED_EXTENSIONS, |w| {
            w.prefixed(2, |w| {
                w.u16(code);
                w.u16(0);
            })
        });
        transcript.add(&message);
        flight.push(message);
    }
    if let Some(request) = request {
        for message in client_certificate(config, transcript, request)? {
            transcript.add(&message);
            flight.push(message);
        }
    }
    let verify_data = finished(suite, client_secret, &transcript.current());
    flight.push(handshake(FINISHED, |w| w.slice(&verify_data)));
    Ok(flight)
}

/// The client's Certificate and, with a key that can sign one of the schemes asked for, its
/// CertificateVerify.
fn client_certificate(
    config: &Config,
    transcript: &Transcript,
    request: &CertificateRequest,
) -> Result<Vec<Vec<u8>>, Failure> {
    let signer = config.identity.as_ref().and_then(|identity| {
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
    let mut through = transcript.clone();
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

struct ServerHello {
    random: [u8; 32],
    session_id: Vec<u8>,
    cipher: u16,
    version: Option<u16>,
    share: Option<(u16, Vec<u8>)>,
    selected_group: Option<u16>,
    cookie: Option<Vec<u8>>,
    /// The index of the PSK the server took.
    psk: Option<u16>,
}

impl ServerHello {
    fn parse(message: &[u8]) -> Result<ServerHello, Failure> {
        if message[0] != SERVER_HELLO {
            return Err(fail(Alert::UnexpectedMessage, "expected a server hello"));
        }
        let mut r = Reader::new(&message[4..]);
        let legacy = r.u16()?;
        let random: [u8; 32] = r.take(32)?.try_into().expect("32 bytes");
        let session_id = r.u8_prefixed()?.to_vec();
        let cipher = r.u16()?;
        if r.u8()? != 0 {
            return Err(fail(
                Alert::IllegalParameter,
                "server selected unsupported compression format",
            ));
        }
        let retry = random == RETRY_RANDOM;
        let mut hello = ServerHello {
            random,
            session_id,
            cipher,
            version: None,
            share: None,
            selected_group: None,
            cookie: None,
            psk: None,
        };
        if r.is_empty() {
            hello.version = Some(legacy);
            return Ok(hello);
        }
        let mut extensions = Reader::new(r.u16_prefixed()?);
        while !extensions.is_empty() {
            let kind = extensions.u16()?;
            let mut body = Reader::new(extensions.u16_prefixed()?);
            match kind {
                0x002b => hello.version = Some(body.u16()?),
                0x0033 if retry => hello.selected_group = Some(body.u16()?),
                0x0033 => {
                    let group = body.u16()?;
                    hello.share = Some((group, body.u16_prefixed()?.to_vec()));
                }
                0x002c => hello.cookie = Some(body.u16_prefixed()?.to_vec()),
                0x0029 if !retry => hello.psk = Some(body.u16()?),
                _ => {}
            }
        }
        if hello.version.is_none() {
            hello.version = Some(legacy);
        }
        Ok(hello)
    }
}

struct EncryptedExtensions {
    alpn: Option<Vec<u8>>,
    /// The record_size_limit the server set, as plaintext per record; none when it set none.
    record_size_limit: Option<u16>,
    max_plaintext: usize,
    /// The ALPS code point the server answered on.
    application_settings: Option<u16>,
    transport_parameters: Option<Vec<u8>>,
}

impl EncryptedExtensions {
    fn parse(message: &[u8], hello: &Hello) -> Result<EncryptedExtensions, Failure> {
        if message[0] != ENCRYPTED_EXTENSIONS {
            return Err(fail(
                Alert::UnexpectedMessage,
                "expected encrypted extensions",
            ));
        }
        let mut r = Reader::new(&message[4..]);
        let mut extensions = Reader::new(r.u16_prefixed()?);
        let mut parsed = EncryptedExtensions {
            alpn: None,
            record_size_limit: None,
            max_plaintext: record::MAX_PLAINTEXT,
            application_settings: None,
            transport_parameters: None,
        };
        while !extensions.is_empty() {
            let kind = extensions.u16()?;
            let data = extensions.u16_prefixed()?;
            let mut body = Reader::new(data);
            match kind {
                0x0010 => {
                    let mut list = Reader::new(body.u16_prefixed()?);
                    let protocol = list.u8_prefixed()?.to_vec();
                    if !list.is_empty() || !hello.alpn().contains(&protocol) {
                        return Err(fail(
                            Alert::IllegalParameter,
                            "server selected unadvertised ALPN protocol",
                        ));
                    }
                    parsed.alpn = Some(protocol);
                }
                0x001c => {
                    let limit = usize::from(body.u16()?);
                    if limit < 64 {
                        return Err(fail(Alert::IllegalParameter, "invalid record_size_limit"));
                    }
                    parsed.record_size_limit = Some(limit as u16);
                    parsed.max_plaintext = (limit - 1).min(record::MAX_PLAINTEXT);
                }
                0x0039 => parsed.transport_parameters = Some(data.to_vec()),
                17513 | 17613 => parsed.application_settings = Some(kind),
                _ => {}
            }
        }
        // RFC 9001, sections 8.1 and 8.2.
        if hello.is_quic() {
            if parsed.alpn.is_none() && !hello.alpn().is_empty() {
                return Err(fail(
                    Alert::NoApplicationProtocol,
                    "server selected no ALPN protocol",
                ));
            }
            if parsed.transport_parameters.is_none() {
                return Err(fail(
                    Alert::MissingExtension,
                    "server sent no QUIC transport parameters",
                ));
            }
        }
        if parsed.application_settings.is_some() && parsed.alpn.is_none() {
            return Err(fail(
                Alert::UnsupportedExtension,
                "server sent application settings without ALPN",
            ));
        }
        Ok(parsed)
    }
}

struct CertificateRequest {
    context: Vec<u8>,
    schemes: Vec<u16>,
}

impl CertificateRequest {
    fn parse(message: &[u8]) -> Result<CertificateRequest, Failure> {
        let mut r = Reader::new(&message[4..]);
        let context = r.u8_prefixed()?.to_vec();
        let mut extensions = Reader::new(r.u16_prefixed()?);
        let mut schemes = Vec::new();
        while !extensions.is_empty() {
            let kind = extensions.u16()?;
            let mut body = Reader::new(extensions.u16_prefixed()?);
            if kind == 0x000d {
                let mut list = Reader::new(body.u16_prefixed()?);
                while !list.is_empty() {
                    schemes.push(list.u16()?);
                }
            }
        }
        Ok(CertificateRequest { context, schemes })
    }
}

struct Certificate {
    chain: Vec<CertificateDer<'static>>,
    /// The OCSP response stapled to the leaf.
    ocsp: Vec<u8>,
}

impl Certificate {
    fn parse(body: &[u8]) -> Result<Certificate, Failure> {
        let mut r = Reader::new(body);
        r.u8_prefixed()?;
        let mut list = Reader::new(r.u24_prefixed()?);
        let mut parsed = Certificate {
            chain: Vec::new(),
            ocsp: Vec::new(),
        };
        while !list.is_empty() {
            let certificate = list.u24_prefixed()?;
            let mut extensions = Reader::new(list.u16_prefixed()?);
            while !extensions.is_empty() {
                let kind = extensions.u16()?;
                let mut body = Reader::new(extensions.u16_prefixed()?);
                if kind == 0x0005 && parsed.chain.is_empty() && body.u8()? == 1 {
                    parsed.ocsp = body.u24_prefixed()?.to_vec();
                }
            }
            parsed
                .chain
                .push(CertificateDer::from(certificate.to_vec()));
        }
        Ok(parsed)
    }
}

/// What a compressed certificate may claim to inflate to, before the server has proved anything:
/// as large as an uncompressed Certificate message may be.
const MAX_CERTIFICATE: usize = 1 << 18;

/// Each parser a server's handshake message reaches on the client, against hellos that offer
/// every certificate compression between them.
#[cfg(any(test, feature = "fuzzing"))]
pub(crate) fn parse_server_message(message: &[u8]) {
    for preset in [&super::presets::CHROME, &super::presets::FIREFOX] {
        let hello = Hello::new(preset, None, &[b"h2".to_vec()]);
        let _ = ServerHello::parse(message);
        let _ = EncryptedExtensions::parse(message, &hello);
        let _ = CertificateRequest::parse(message);
        let _ = Certificate::parse(&message[4..]);
        if let Ok(certificate) = decompress(&message[4..], &hello) {
            let _ = Certificate::parse(&certificate);
        }
    }
}

/// RFC 8879: the Certificate inside a CompressedCertificate, by an algorithm the hello offered.
fn decompress(body: &[u8], hello: &Hello) -> Result<Vec<u8>, Failure> {
    let mut r = Reader::new(body);
    let algorithm = r.u16()?;
    let length = r.u24()?;
    let compressed = r.u24_prefixed()?;
    if !hello.compression().contains(&algorithm) {
        return Err(fail(
            Alert::IllegalParameter,
            "server compressed the certificate by an unoffered algorithm",
        ));
    }
    if length > MAX_CERTIFICATE {
        return Err(fail(
            Alert::BadCertificate,
            "compressed certificate too large",
        ));
    }
    let mut out = Vec::with_capacity(length);
    let limit = length as u64 + 1;
    let read = match algorithm {
        1 => flate2::read::ZlibDecoder::new(compressed)
            .take(limit)
            .read_to_end(&mut out),
        2 => brotli_decompressor::Decompressor::new(compressed, 4096)
            .take(limit)
            .read_to_end(&mut out),
        // The decoder reserves the whole window the frame declares up front.
        3 => ruzstd::decoding::StreamingDecoder::new_with_max_window_size(
            compressed,
            MAX_CERTIFICATE as u64,
        )
        .map_err(io::Error::other)
        .and_then(|decoder| decoder.take(limit).read_to_end(&mut out)),
        _ => {
            return Err(fail(
                Alert::BadCertificate,
                "unsupported certificate compression",
            ));
        }
    };
    if read.is_err() || out.len() != length {
        return Err(fail(
            Alert::BadCertificate,
            "invalid compressed certificate",
        ));
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::super::presets;
    use super::*;

    fn compressed(algorithm: u16, length: usize, data: &[u8]) -> Vec<u8> {
        let mut body = algorithm.to_be_bytes().to_vec();
        body.extend_from_slice(&(length as u32).to_be_bytes()[1..]);
        body.extend_from_slice(&(data.len() as u32).to_be_bytes()[1..]);
        body.extend_from_slice(data);
        body
    }

    fn zstd(plain: &[u8]) -> Vec<u8> {
        ruzstd::encoding::compress_to_vec(plain, ruzstd::encoding::CompressionLevel::Fastest)
    }

    /// The reference encoder's frames of it are in `testdata`: `zstd --no-check -<level>`.
    fn certificate() -> Vec<u8> {
        let chunk: Vec<u8> = (0..300u32).map(|i| (i * i * 31 % 251) as u8).collect();
        (0..12u8)
            .flat_map(|i| chunk.iter().copied().chain([i, b'x']))
            .collect()
    }

    fn alert(result: Result<Vec<u8>, Failure>) -> Option<Alert> {
        match result {
            Err(failure) => failure.alert,
            Ok(_) => panic!("decompression must fail"),
        }
    }

    fn message(kind: u8, body: &[u8]) -> Vec<u8> {
        let mut message = vec![kind];
        message.extend_from_slice(&(body.len() as u32).to_be_bytes()[1..]);
        message.extend_from_slice(body);
        message
    }

    /// A server's handshake messages, truncated or garbled, are errors on the client, whichever
    /// parser and decompressor they reach.
    #[test]
    fn hostile_server_messages_are_errors() {
        let mut server_hello = vec![3, 3];
        server_hello.extend_from_slice(&[7; 32]);
        server_hello.push(32);
        server_hello.extend_from_slice(&[9; 32]);
        server_hello.extend_from_slice(&[
            0x13, 0x01, 0, 0, 0x2e, 0, 0x2b, 0, 2, 3, 4, 0, 0x33, 0, 0x24, 0, 0x1d, 0, 0x20,
        ]);
        server_hello.extend_from_slice(&[5; 32]);
        let extensions = [
            0, 15, 0, 0x10, 0, 5, 0, 3, 2, b'h', b'2', 0, 0x1c, 0, 2, 0x40, 1,
        ];
        let mut entry = vec![
            0, 0, 4, 0x30, 2, 5, 0, 0, 11, 0, 5, 0, 7, 1, 0, 0, 3, b'a', b'b', b'c',
        ];
        let mut certificate = vec![0];
        certificate.extend_from_slice(&(entry.len() as u32).to_be_bytes()[1..]);
        certificate.append(&mut entry);
        let parsed = Certificate::parse(&certificate).ok().unwrap();
        assert_eq!((parsed.chain.len(), &parsed.ocsp[..]), (1, &b"abc"[..]));
        let hello = Hello::new(&presets::FIREFOX, None, &[]);
        let mut zlib = flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::default());
        std::io::Write::write_all(&mut zlib, &certificate).unwrap();
        let zlib = compressed(1, certificate.len(), &zlib.finish().unwrap());
        let zstd = compressed(3, certificate.len(), &zstd(&certificate));
        for body in [&zlib, &zstd] {
            assert_eq!(decompress(body, &hello).ok().as_ref(), Some(&certificate));
        }
        let messages = [
            message(SERVER_HELLO, &server_hello),
            message(ENCRYPTED_EXTENSIONS, &extensions),
            message(CERTIFICATE_REQUEST, &[0, 0, 8, 0, 0x0d, 0, 4, 0, 2, 4, 3]),
            message(CERTIFICATE, &certificate),
            message(COMPRESSED_CERTIFICATE, &zlib),
            message(COMPRESSED_CERTIFICATE, &zstd),
        ];
        for message in messages {
            crate::hostile::hostile_inputs(&message, |message| {
                if message.len() >= 4 {
                    parse_server_message(message);
                }
            });
        }
    }

    #[test]
    fn zstd_inflates_what_the_reference_encoder_compressed() {
        let hello = Hello::new(&presets::FIREFOX, None, &[]);
        let plain = certificate();
        let levels: [(_, &[u8]); 3] = [
            (1, include_bytes!("testdata/certificate-1.zst")),
            (3, include_bytes!("testdata/certificate-3.zst")),
            (19, include_bytes!("testdata/certificate-19.zst")),
        ];
        for (level, data) in levels {
            assert!(data.len() < plain.len() / 2);
            assert_eq!(
                decompress(&compressed(3, plain.len(), data), &hello).ok(),
                Some(plain.clone()),
                "level {level}"
            );
        }
    }

    #[test]
    fn broken_zstd_is_a_bad_certificate() {
        let hello = Hello::new(&presets::FIREFOX, None, &[]);
        let plain = certificate();
        let data = zstd(&plain);
        let mut magic = data.clone();
        magic[0] ^= 0xff;
        for broken in [&data[..data.len() / 2], &magic[..], &[][..]] {
            assert!(matches!(
                alert(decompress(&compressed(3, plain.len(), broken), &hello)),
                Some(Alert::BadCertificate)
            ));
        }
        for length in [plain.len() - 1, plain.len() + 1, 0] {
            let result = decompress(&compressed(3, length, &data), &hello);
            assert!(
                matches!(alert(result), Some(Alert::BadCertificate)),
                "declared {length}"
            );
        }
    }

    /// A HelloRetryRequest for `hello` that picks `cipher` and asks for a share of P-256.
    fn retry_request(hello: &Hello, cipher: u16) -> Vec<u8> {
        let mut body = vec![3, 3];
        body.extend_from_slice(&RETRY_RANDOM);
        body.push(hello.sent_session_id().len() as u8);
        body.extend_from_slice(hello.sent_session_id());
        body.extend_from_slice(&cipher.to_be_bytes());
        body.extend_from_slice(&[0, 0, 12, 0, 0x2b, 0, 2, 3, 4, 0, 0x33, 0, 2, 0, 0x17]);
        message(SERVER_HELLO, &body)
    }

    /// RFC 8446, section 4.1.4: a second HelloRetryRequest is an unexpected message, whatever
    /// suite it picks; over TCP and QUIC alike.
    #[test]
    fn a_second_retry_request_is_unexpected() {
        let config = quic::tests::preset_config(&presets::CHROME, &[b"h2"]);
        let name = ServerName::try_from("example.com").unwrap();
        for quic in [false, true] {
            for cipher in [0x1301, 0x1302] {
                let hello = match quic {
                    false => Hello::new(&presets::CHROME, None, &[]),
                    true => Hello::for_quic(&quic::CHROME, None, &[], Vec::new()),
                };
                let mut handshake = Handshake::new(hello, name.clone(), None, None);
                let first = retry_request(&handshake.hello, 0x1301);
                handshake.read(&config, &first).ok().unwrap();
                let second = retry_request(&handshake.hello, cipher);
                let failure = handshake.read(&config, &second).err().unwrap();
                assert!(
                    matches!(failure.alert, Some(Alert::UnexpectedMessage)),
                    "quic {quic}, cipher {cipher:04x}: {}",
                    failure.message
                );
            }
        }
    }

    /// Tees what the client writes.
    struct Tap<S> {
        io: S,
        sent: Arc<std::sync::Mutex<Vec<u8>>>,
    }

    impl<S: AsyncRead + Unpin> AsyncRead for Tap<S> {
        fn poll_read(
            mut self: std::pin::Pin<&mut Self>,
            cx: &mut std::task::Context<'_>,
            buf: &mut tokio::io::ReadBuf<'_>,
        ) -> std::task::Poll<io::Result<()>> {
            std::pin::Pin::new(&mut self.io).poll_read(cx, buf)
        }
    }

    impl<S: AsyncWrite + Unpin> AsyncWrite for Tap<S> {
        fn poll_write(
            mut self: std::pin::Pin<&mut Self>,
            cx: &mut std::task::Context<'_>,
            buf: &[u8],
        ) -> std::task::Poll<io::Result<usize>> {
            let written = std::task::ready!(std::pin::Pin::new(&mut self.io).poll_write(cx, buf))?;
            self.sent.lock().unwrap().extend_from_slice(&buf[..written]);
            std::task::Poll::Ready(Ok(written))
        }

        fn poll_flush(
            mut self: std::pin::Pin<&mut Self>,
            cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<io::Result<()>> {
            std::pin::Pin::new(&mut self.io).poll_flush(cx)
        }

        fn poll_shutdown(
            mut self: std::pin::Pin<&mut Self>,
            cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<io::Result<()>> {
            std::pin::Pin::new(&mut self.io).poll_shutdown(cx)
        }
    }

    /// What the client sends in a handshake with a rustls server of only `group`.
    async fn sent(preset: &'static Preset, group: u16) -> Vec<u8> {
        use rustls::pki_types::PrivateKeyDer;
        use rustls::pki_types::pem::PemObject;
        let data = quic::tests::data;
        let mut provider = crate::ring_provider();
        provider
            .kx_groups
            .retain(|kx| u16::from(kx.name()) == group);
        // Our rustls fork picks the server's order for an AES-first client; Go's puts AES-128 first.
        provider
            .cipher_suites
            .sort_by_key(|suite| suite.suite() != rustls::CipherSuite::TLS13_AES_128_GCM_SHA256);
        let mut server = rustls::ServerConfig::builder_with_provider(Arc::new(provider))
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(
                vec![CertificateDer::from_pem_slice(&data("server.pem")).unwrap()],
                PrivateKeyDer::from_pem_slice(&data("server.key")).unwrap(),
            )
            .unwrap();
        server.alpn_protocols = vec![b"h2".to_vec()];
        let (client_io, server_io) = tokio::io::duplex(1 << 16);
        let accept = tokio::spawn(async move {
            let mut stream = tokio_rustls::TlsAcceptor::from(Arc::new(server))
                .accept(server_io)
                .await?;
            stream.write_all(b"ok").await?;
            stream.flush().await?;
            io::Result::Ok(stream)
        });
        let config = quic::tests::preset_config(preset, &[b"h2", b"http/1.1"]);
        let tapped = Arc::new(std::sync::Mutex::new(Vec::new()));
        let io = Tap {
            io: client_io,
            sent: Arc::clone(&tapped),
        };
        let name = ServerName::try_from("example.com").unwrap();
        let mut stream = connect(&config, io, Some("example.com"), &name)
            .await
            .unwrap_or_else(|error| panic!("{}: {error}", preset.client));
        let mut reply = [0; 2];
        stream.read_exact(&mut reply).await.unwrap();
        assert_eq!(&reply, b"ok", "{}", preset.client);
        let _server = accept.await.unwrap().unwrap();
        tapped.lock().unwrap().clone()
    }

    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|byte| format!("{byte:02x}")).collect()
    }

    /// A hello as `fixtures::normalize` masks it; extensions sorted where the preset shuffles.
    fn masked(preset: &Preset, hello: &[u8]) -> String {
        let (suites, mut extensions) = crate::fixtures::normalize(hello);
        if preset.shuffle {
            extensions.sort();
        }
        let suites = suites.iter().map(|suite| format!("{suite:04x}"));
        let extensions =
            (extensions.iter()).map(|(kind, body)| format!("{kind:04x}:{}", hex(body)));
        suites.chain(extensions).collect::<Vec<_>>().join(" ")
    }

    /// The records a client sends, the lengths of those with random content left out, and its
    /// hellos masked.
    fn wire(preset: &Preset, mut sent: &[u8]) -> String {
        let mut out = Vec::new();
        while sent.len() >= 5 {
            let length = usize::from(u16::from_be_bytes([sent[3], sent[4]]));
            let (record, rest) = sent.split_at(5 + length);
            out.push(match record[0] {
                HANDSHAKE => format!("{}[{}]", hex(&record[..3]), masked(preset, &record[5..])),
                _ => hex(&record[..5]),
            });
            sent = rest;
        }
        assert!(sent.is_empty());
        out.join(" ")
    }

    /// The ClientHello of each preset and the records around it, as they were before the TCP
    /// handshake was driven by the one QUIC uses: a fingerprint must not change with it.
    #[tokio::test]
    async fn presets_send_what_they_sent() {
        let presets: [(&str, &'static Preset); 8] = [
            ("chrome", &presets::CHROME),
            ("chrome_131", &presets::CHROME_131),
            ("firefox", &presets::FIREFOX),
            ("edge", &presets::EDGE),
            ("safari", &presets::SAFARI),
            ("ios", &presets::IOS),
            ("qq", &presets::QQ),
            ("quic_chrome", &quic::CHROME),
        ];
        let mut lines = Vec::new();
        for (name, preset) in presets {
            for (case, group) in [("", X25519), ("_retry", kx::SECP384R1)] {
                let sent = sent(preset, group).await;
                lines.push(format!("{name}{case} {}", wire(preset, &sent)));
            }
        }
        let mut client = quic::Client::new(
            quic::tests::config(&[b"h3"]),
            Some("example.com"),
            ServerName::try_from("example.com").unwrap(),
            vec![1, 1, 0],
        );
        let mut hello = Vec::new();
        client.write(&mut hello);
        // QUIC sends no session ID; normalize wants the 32 bytes of TCP.
        let mut padded = hello[..38].to_vec();
        padded.push(32);
        padded.extend_from_slice(&[0; 32]);
        padded.extend_from_slice(&hello[39..]);
        let length = (padded.len() - 4) as u32;
        padded[1..4].copy_from_slice(&length.to_be_bytes()[1..]);
        lines.push(format!("quic {}", masked(&quic::CHROME, &padded)));
        let expected: Vec<&str> = include_str!("testdata/client-hellos.txt").lines().collect();
        for (ours, theirs) in lines.iter().zip(&expected) {
            assert_eq!(ours, theirs);
        }
        assert_eq!(lines.len(), expected.len(), "{lines:#?}");
    }

    #[test]
    fn a_certificate_larger_than_a_message_is_refused_before_inflating() {
        let hello = Hello::new(&presets::FIREFOX, None, &[]);
        let large = vec![0; 1 << 20];
        assert!(matches!(
            alert(decompress(
                &compressed(3, large.len(), &zstd(&large)),
                &hello
            )),
            Some(Alert::BadCertificate)
        ));
    }

    #[test]
    fn zstd_is_refused_where_the_hello_did_not_offer_it() {
        let hello = Hello::new(&presets::CHROME, None, &[]);
        let plain = certificate();
        let data = zstd(&plain);
        assert!(matches!(
            alert(decompress(&compressed(3, plain.len(), &data), &hello)),
            Some(Alert::IllegalParameter)
        ));
    }
}
