//! The REALITY server, as `RealityServer` of metacubex/utls v1.8.7 (Xray's) does it.
//!
//! The ClientHello goes on to the real site (`dest`) as it arrives. A client that proves itself
//! by its session ID gets this server's own handshake, built on the site's ServerHello and
//! padded so that every record is as long as the site's; anyone else is passed through to the
//! site untouched, so the server looks like the site to whoever probes it.

use crate::lock;
use ours_atomic64::AtomicU64;
use std::collections::HashSet;
use std::io;
use std::pin::Pin;
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::{Duration, UNIX_EPOCH};

use getrandom::SysRng;
use ml_kem::{Encapsulate, EncapsulationKey768};
use rand_core::UnwrapErr;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::task::JoinSet;
use x25519_dalek::{PublicKey, StaticSecret};

use super::codec::{Reader, Truncated, handshake};
use super::conn::{Incoming, TlsStream};
use super::handshake::{Done, application_secrets, handshake_secrets};
use super::kx::{self, MLKEM768_CIPHERTEXT, MLKEM768_ENCAPSULATION_KEY, X25519, X25519MLKEM768};
use super::reality;
use super::record::{
    self, APPLICATION_DATA, CHANGE_CIPHER_SPEC, HANDSHAKE, HEADER, Keys, MAX_PLAINTEXT,
};
use super::schedule::{Hash, Suite, Transcript};

/// Visitors passed through to the site at once in tasks of their own; past it a visitor is
/// passed through within `accept`, under the caller's handshake deadline and limit.
const FORWARDS: usize = 256;
/// A visitor with the site that moved nothing either way for this long is let go. Xray has no
/// such limit; sites close idle connections much sooner, so this only ends what the site keeps.
const FORWARD_IDLE: Duration = Duration::from_secs(5 * 60);

/// How much of the site's answer is looked at: `realitySize`.
const SITE_BYTES: usize = 16384;
/// Above this, the site's first encrypted record holds the whole handshake.
const COALESCED: usize = 512;
const TAG: usize = 16;

/// A connection to the real site.
pub trait Site: AsyncRead + AsyncWrite + Unpin + Send {}

impl<T: AsyncRead + AsyncWrite + Unpin + Send> Site for T {}

pub type Dial =
    Arc<dyn Fn(String, u16) -> crate::BoxFuture<io::Result<Box<dyn Site>>> + Send + Sync>;

pub struct RealityServer {
    pub private_key: StaticSecret,
    pub short_ids: HashSet<[u8; 8]>,
    /// Zero for no limit.
    pub max_time_difference: Duration,
    /// What the client's time is held against.
    pub clock: crate::verify::Clock,
    pub server_names: HashSet<String>,
    pub dest: (String, u16),
    pub dial: Dial,
    /// `mldsa65_seed`: the certificate then carries an ML-DSA-65 signature of the handshake.
    pub mldsa65: Option<Arc<reality::Mldsa65Key>>,
    /// Visitors with the site; dropped or [stopped](RealityServer::stop) with the server.
    pub forwards: Mutex<JoinSet<()>>,
}

/// What an accepted connection turned out to be.
pub enum Accepted<S> {
    Authenticated(Box<TlsStream<S>>, String),
    /// Passed through to the site in a task of its own; why the client was not taken for one of
    /// this server.
    Forwarded(String),
}

impl RealityServer {
    pub async fn accept<S: AsyncRead + AsyncWrite + Unpin + Send + 'static>(
        &self,
        mut client: S,
        timeout: Duration,
    ) -> io::Result<Accepted<S>> {
        let mut site = (self.dial)(self.dest.0.clone(), self.dest.1)
            .await
            .map_err(|error| {
                io::Error::new(
                    error.kind(),
                    format!("REALITY: failed to dial dest: {error}"),
                )
            })?;
        let mut seen = Vec::new();
        let hello = tokio::time::timeout(timeout, mirror_hello(&mut client, &mut site, &mut seen))
            .await
            .unwrap_or(Ok(None))?;
        let Some((message, hello)) = hello else {
            return Ok(self
                .forward(client, site, Vec::new(), "no TLS ClientHello".into())
                .await);
        };
        let auth = match self.authenticate(&message, &hello) {
            Ok(auth) => auth,
            Err(why) => return Ok(self.forward(client, site, Vec::new(), why).await),
        };

        let mut saved = Vec::new();
        let learned = tokio::time::timeout(timeout, learn_site(&mut site, &mut saved))
            .await
            .unwrap_or(Ok(None))?;
        let Some(site_answer) = learned else {
            return Ok(self
                .forward(
                    client,
                    site,
                    saved,
                    "the site did not answer with TLS 1.3".into(),
                )
                .await);
        };
        let server_name = hello.server_name.clone();
        let stream = tokio::time::timeout(
            timeout,
            respond(
                client,
                &message,
                &hello,
                &site_answer,
                &auth,
                self.mldsa65.as_deref(),
            ),
        )
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "REALITY: handshake timed out"))??;
        drop(site);
        Ok(Accepted::Authenticated(Box::new(stream), server_name))
    }

    /// The auth key if the hello comes from a client of this server: a name it serves, TLS 1.3,
    /// and a session ID that opens to a short ID it knows, made recently enough; otherwise why not.
    pub(crate) fn authenticate(
        &self,
        message: &[u8],
        hello: &ClientHello,
    ) -> Result<[u8; 32], String> {
        if !hello.tls13 {
            return Err("the client does not offer TLS 1.3".into());
        }
        if !self.server_names.contains(&hello.server_name) {
            return Err(format!(
                "server name `{}` is not one this server takes",
                hello.server_name
            ));
        }
        let x25519 = hello
            .shares
            .iter()
            .find_map(|(group, data)| (*group == X25519 && data.len() == 32).then_some(&data[..]))
            .or_else(|| {
                hello.shares.iter().find_map(|(group, data)| {
                    (*group == X25519MLKEM768 && data.len() == MLKEM768_ENCAPSULATION_KEY + 32)
                        .then(|| &data[MLKEM768_ENCAPSULATION_KEY..])
                })
            });
        let not_reality = || {
            "the session ID does not open with private_key: another public_key, or not a REALITY client".to_string()
        };
        let shared = x25519
            .and_then(|x25519| kx::x25519(&self.private_key, x25519))
            .ok_or_else(|| "no X25519 key share".to_string())?;
        let auth = reality::auth_key(&shared, &hello.random);
        let sealed: [u8; 32] = hello
            .session_id
            .as_slice()
            .try_into()
            .map_err(|_| not_reality())?;
        let mut unsealed = message.to_vec();
        unsealed[hello.session_id_at..hello.session_id_at + 32].fill(0);
        let plain = reality::open_session_id(&auth, &hello.random, &sealed, &unsealed)
            .ok_or_else(not_reality)?;
        let client_time = UNIX_EPOCH
            + Duration::from_secs(u64::from(u32::from_be_bytes(
                plain[4..8].try_into().expect("4 bytes"),
            )));
        let now = self.clock.now();
        let drift = now
            .duration_since(client_time)
            .or_else(|_| client_time.duration_since(now))
            .unwrap_or_default();
        let short_id: [u8; 8] = plain[8..].try_into().expect("8 bytes");
        if !self.max_time_difference.is_zero() && drift > self.max_time_difference {
            return Err(format!(
                "the client's clock is {}s apart, past max_time_difference",
                drift.as_secs()
            ));
        }
        if !self.short_ids.contains(&short_id) {
            let hex: String = short_id.iter().map(|byte| format!("{byte:02x}")).collect();
            return Err(format!(
                "short_id {} is not one of short_id",
                hex.trim_end_matches("00")
            ));
        }
        Ok(auth)
    }
}

impl RealityServer {
    /// Ends the visitors passed through to the site.
    pub fn stop(&self) {
        lock(&self.forwards).abort_all();
    }

    /// Passes the connection through to the site, after what the site already sent, until
    /// either side is done or [`FORWARD_IDLE`] passes without a byte: in a task of its own, as
    /// Xray does, so that the caller's handshake deadline does not cut a visitor short.
    async fn forward<S: AsyncRead + AsyncWrite + Unpin + Send + 'static>(
        &self,
        client: S,
        site: Box<dyn Site>,
        saved: Vec<u8>,
        why: String,
    ) -> Accepted<S> {
        let relay = relay(client, site, saved);
        {
            let mut forwards = lock(&self.forwards);
            while forwards.try_join_next().is_some() {}
            if forwards.len() < FORWARDS {
                forwards.spawn(relay);
                return Accepted::Forwarded(why);
            }
        }
        relay.await;
        Accepted::Forwarded(why)
    }
}

async fn relay<S: AsyncRead + AsyncWrite + Unpin>(client: S, site: Box<dyn Site>, saved: Vec<u8>) {
    let moved = Arc::new(AtomicU64::new(0));
    let mut client = Counted(client, Arc::clone(&moved));
    let mut site = Counted(site, Arc::clone(&moved));
    if client.write_all(&saved).await.is_err() {
        return;
    }
    let copy = tokio::io::copy_bidirectional(&mut client, &mut site);
    tokio::pin!(copy);
    let mut seen = 0;
    loop {
        tokio::select! {
            _ = &mut copy => return,
            _ = tokio::time::sleep(FORWARD_IDLE) => {
                let now = moved.load(Ordering::Relaxed);
                if now == seen {
                    return;
                }
                seen = now;
            }
        }
    }
}

/// A stream that adds what it reads to a count shared with the other side of a relay.
struct Counted<S>(S, Arc<AtomicU64>);

impl<S: AsyncRead + Unpin> AsyncRead for Counted<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let before = buf.filled().len();
        let polled = Pin::new(&mut self.0).poll_read(cx, buf);
        let read = (buf.filled().len() - before) as u64;
        self.1.fetch_add(read, Ordering::Relaxed);
        polled
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for Counted<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.0).poll_write(cx, buf)
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_shutdown(cx)
    }
}

pub(crate) struct ClientHello {
    random: [u8; 32],
    session_id: Vec<u8>,
    /// Where the session ID starts in the message.
    session_id_at: usize,
    server_name: String,
    tls13: bool,
    shares: Vec<(u16, Vec<u8>)>,
}

/// Reads the ClientHello, writing each piece on to the site as it arrives; none if what the
/// client sends is not one.
async fn mirror_hello<S: AsyncRead + Unpin>(
    client: &mut S,
    site: &mut Box<dyn Site>,
    seen: &mut Vec<u8>,
) -> io::Result<Option<(Vec<u8>, ClientHello)>> {
    let mut buf = [0u8; 4096];
    let mut records = HelloRecords::default();
    loop {
        match records.feed(seen) {
            Ok(Some(message)) => {
                return Ok(parse_client_hello(&message)
                    .ok()
                    .map(|hello| (message, hello)));
            }
            Ok(None) => {}
            Err(()) => return Ok(None),
        }
        let read = client.read(&mut buf).await?;
        if read == 0 {
            return Ok(None);
        }
        site.write_all(&buf[..read]).await?;
        seen.extend_from_slice(&buf[..read]);
    }
}

/// The ClientHello message in the handshake records read so far, once whole.
#[cfg(any(test, feature = "fuzzing"))]
pub(crate) fn hello_from_records(seen: &[u8]) -> Result<Option<Vec<u8>>, ()> {
    HelloRecords::default().feed(seen)
}

/// The handshake records of a ClientHello taken so far: each read adds only what came after
/// the last whole record, so a client sending in small pieces costs no more than in one.
#[derive(Default)]
struct HelloRecords {
    /// Where in what was read the next record starts.
    at: usize,
    messages: Vec<u8>,
}

impl HelloRecords {
    /// The ClientHello message in `seen`, everything read so far, once whole.
    fn feed(&mut self, seen: &[u8]) -> Result<Option<Vec<u8>>, ()> {
        let mut rest = &seen[self.at..];
        while rest.len() >= HEADER {
            if rest[0] != HANDSHAKE {
                return Err(());
            }
            let length = usize::from(u16::from_be_bytes([rest[3], rest[4]]));
            // RFC 8446, section 5.1: handshake records are never empty.
            if length == 0 {
                return Err(());
            }
            if length > MAX_PLAINTEXT || rest.len() < HEADER + length {
                break;
            }
            self.messages
                .extend_from_slice(&rest[HEADER..HEADER + length]);
            rest = &rest[HEADER + length..];
            self.at += HEADER + length;
            let messages = &mut self.messages;
            if messages.len() >= 4 {
                if messages[0] != super::hello::CLIENT_HELLO {
                    return Err(());
                }
                let total = 4
                    + ((usize::from(messages[1]) << 16)
                        | (usize::from(messages[2]) << 8)
                        | usize::from(messages[3]));
                if total > 1 << 16 {
                    return Err(());
                }
                if messages.len() >= total {
                    let mut message = std::mem::take(messages);
                    message.truncate(total);
                    return Ok(Some(message));
                }
            }
        }
        if seen.len() > 1 << 17 {
            return Err(());
        }
        Ok(None)
    }
}

/// The ClientHello a client's first records carry, as `mirror_hello` reads it.
#[cfg(any(test, feature = "fuzzing"))]
pub(crate) fn parse_records(records: &[u8]) -> Option<ClientHello> {
    let message = hello_from_records(records).ok()??;
    parse_client_hello(&message).ok()
}

pub(crate) fn parse_client_hello(message: &[u8]) -> Result<ClientHello, Truncated> {
    let mut r = Reader::new(&message[4..]);
    r.u16()?;
    let random: [u8; 32] = r.take(32)?.try_into().expect("32 bytes");
    let session_id = r.u8_prefixed()?.to_vec();
    let session_id_at = 4 + 2 + 32 + 1;
    r.u16_prefixed()?;
    r.u8_prefixed()?;
    let mut hello = ClientHello {
        random,
        session_id,
        session_id_at,
        server_name: String::new(),
        tls13: false,
        shares: Vec::new(),
    };
    let mut extensions = Reader::new(r.u16_prefixed()?);
    while !extensions.is_empty() {
        let kind = extensions.u16()?;
        let mut body = Reader::new(extensions.u16_prefixed()?);
        match kind {
            0x0000 => {
                let mut names = Reader::new(body.u16_prefixed()?);
                while !names.is_empty() {
                    let name_type = names.u8()?;
                    let name = names.u16_prefixed()?;
                    if name_type == 0 {
                        hello.server_name = String::from_utf8_lossy(name)
                            .trim_end_matches('.')
                            .to_string();
                    }
                }
            }
            0x002b => {
                let mut versions = Reader::new(body.u8_prefixed()?);
                while !versions.is_empty() {
                    hello.tls13 |= versions.u16()? == 0x0304;
                }
            }
            0x0033 => {
                let mut shares = Reader::new(body.u16_prefixed()?);
                while !shares.is_empty() {
                    let group = shares.u16()?;
                    hello.shares.push((group, shares.u16_prefixed()?.to_vec()));
                }
            }
            _ => {}
        }
    }
    Ok(hello)
}

/// What the site answered, as far as this server copies it.
struct SiteAnswer {
    cipher: u16,
    random: [u8; 32],
    session_id: Vec<u8>,
    group: u16,
    /// Record lengths, headers included, of EncryptedExtensions, Certificate,
    /// CertificateVerify and Finished; one length when the site sent them in one record.
    records: Vec<usize>,
    /// The length of a NewSessionTicket the site sent with its handshake.
    ticket: Option<usize>,
}

/// Reads the site's answer up to its Finished (and a ticket in the same read); none if it is not
/// a TLS 1.3 handshake this server can copy. `saved` keeps what was read.
async fn learn_site(
    site: &mut Box<dyn Site>,
    saved: &mut Vec<u8>,
) -> io::Result<Option<SiteAnswer>> {
    let mut buf = [0u8; 4096];
    let mut lengths: Vec<usize> = Vec::new();
    let mut answer: Option<SiteAnswer> = None;
    let mut offset = 0;
    loop {
        let read = site.read(&mut buf).await?;
        if read == 0 {
            return Ok(None);
        }
        saved.extend_from_slice(&buf[..read]);
        if saved.len() > SITE_BYTES {
            return Ok(None);
        }
        // Records in turn: ServerHello, ChangeCipherSpec, then encrypted ones.
        loop {
            let rest = &saved[offset..];
            let index = lengths.len();
            let done = index >= 3 && (lengths[2] > COALESCED || index == 6);
            if done {
                // Xray looks for a ticket only after a split handshake; `rest` still points at
                // the coalesced record itself.
                let ticket = (index == 6 && rest.len() >= HEADER && rest[0] == APPLICATION_DATA)
                    .then(|| HEADER + usize::from(u16::from_be_bytes([rest[3], rest[4]])));
                let mut answer = answer.take().expect("server hello read");
                answer.records = lengths[2..].to_vec();
                answer.ticket = ticket;
                return Ok(Some(answer));
            }
            if rest.len() < HEADER {
                break;
            }
            let length = HEADER + usize::from(u16::from_be_bytes([rest[3], rest[4]]));
            let expected = match index {
                0 => HANDSHAKE,
                1 => CHANGE_CIPHER_SPEC,
                _ => APPLICATION_DATA,
            };
            if rest[0] != expected
                || rest[1..3] != [3, 3]
                || length > SITE_BYTES
                || (index == 1 && length != 6)
            {
                return Ok(None);
            }
            if index == 2 && length > COALESCED {
                lengths.push(length);
                continue;
            }
            if rest.len() < length {
                break;
            }
            if index == 0 {
                match parse_server_hello(&rest[HEADER..length]) {
                    Some(parsed) => answer = Some(parsed),
                    None => return Ok(None),
                }
            }
            lengths.push(length);
            offset += length;
        }
    }
}

fn parse_server_hello(message: &[u8]) -> Option<SiteAnswer> {
    if message.first() != Some(&2) {
        return None;
    }
    let mut r = Reader::new(message.get(4..)?);
    if r.u16().ok()? != 0x0303 {
        return None;
    }
    let random: [u8; 32] = r.take(32).ok()?.try_into().ok()?;
    let session_id = r.u8_prefixed().ok()?.to_vec();
    let cipher = r.u16().ok()?;
    r.u8().ok()?;
    let mut extensions = Reader::new(r.u16_prefixed().ok()?);
    let (mut version, mut share) = (0, None);
    while !extensions.is_empty() {
        let kind = extensions.u16().ok()?;
        let mut body = Reader::new(extensions.u16_prefixed().ok()?);
        match kind {
            0x002b => version = body.u16().ok()?,
            0x0033 => {
                let group = body.u16().ok()?;
                share = Some((group, body.u16_prefixed().ok()?.len()));
            }
            _ => {}
        }
    }
    let (group, length) = share?;
    let valid_share = (group == X25519 && length == 32)
        || (group == X25519MLKEM768 && length == MLKEM768_CIPHERTEXT + 32);
    (version == 0x0304 && Suite::by_id(cipher).is_some() && valid_share).then_some(SiteAnswer {
        cipher,
        random,
        session_id,
        group,
        records: Vec::new(),
        ticket: None,
    })
}

/// This server's handshake to an authenticated client, then its Finished.
async fn respond<S: AsyncRead + AsyncWrite + Unpin>(
    mut client: S,
    message: &[u8],
    hello: &ClientHello,
    site: &SiteAnswer,
    auth: &[u8; 32],
    mldsa65: Option<&reality::Mldsa65Key>,
) -> io::Result<TlsStream<S>> {
    let bad =
        |message: &str| io::Error::new(io::ErrorKind::InvalidData, format!("REALITY: {message}"));
    let suite = Suite::by_id(site.cipher).expect("checked");
    let peer = hello
        .shares
        .iter()
        .find(|(group, _)| *group == site.group)
        .map(|(_, data)| data)
        .ok_or_else(|| bad("client has no share of the site's group"))?;
    let ours = StaticSecret::random_from_rng(&mut UnwrapErr(SysRng));
    let (share, shared) = match site.group {
        X25519 => (
            PublicKey::from(&ours).as_bytes().to_vec(),
            kx::x25519(&ours, peer).ok_or_else(|| bad("invalid key share"))?,
        ),
        _ => {
            if peer.len() != MLKEM768_ENCAPSULATION_KEY + 32 {
                return Err(bad("invalid key share"));
            }
            let encapsulation = EncapsulationKey768::new(
                peer[..MLKEM768_ENCAPSULATION_KEY]
                    .try_into()
                    .expect("key size"),
            )
            .map_err(|_| bad("invalid key share"))?;
            let (ciphertext, mlkem) = encapsulation.encapsulate_with_rng(&mut UnwrapErr(SysRng));
            let classic = kx::x25519(&ours, &peer[MLKEM768_ENCAPSULATION_KEY..])
                .ok_or_else(|| bad("invalid key share"))?;
            let mut share = ciphertext.to_vec();
            share.extend_from_slice(PublicKey::from(&ours).as_bytes());
            (share, kx::hybrid_secret(mlkem, &classic))
        }
    };
    // Go marshals the site's ServerHello again, its extensions in Go's order.
    let server_hello = handshake(2, |w| {
        w.u16(0x0303);
        w.slice(&site.random);
        w.u8_prefixed(&site.session_id);
        w.u16(site.cipher);
        w.u8(0);
        w.prefixed(2, |w| {
            w.u16(0x002b);
            w.u16_prefixed(&0x0304u16.to_be_bytes());
            w.u16(0x0033);
            w.prefixed(2, |w| {
                w.u16(site.group);
                w.u16_prefixed(&share);
            });
        });
    });
    let mut transcript = Transcript::new();
    transcript.start(suite.hash);
    transcript.add(message);
    transcript.add(&server_hello);
    let hash = suite.hash;
    let (handshake_secret, client_secret, server_secret) =
        handshake_secrets(hash, None, &shared, &transcript.current());
    let mut handshake_write = Keys::new(suite, server_secret.to_vec());
    let mut read = Keys::new(suite, client_secret.to_vec());

    let encrypted_extensions = handshake(8, |w| w.u16(0));
    let key = reality::server_key();
    let certificate = handshake(11, |w| {
        w.u8(0);
        w.prefixed(3, |w| {
            let signed = mldsa65.map(|key| reality::Signed {
                key,
                client_hello: message,
                server_hello: &server_hello,
            });
            w.prefixed(3, |w| {
                w.slice(&reality::certificate(
                    auth,
                    &reality::server_public_key(),
                    signed,
                ))
            });
            w.u16(0);
        });
    });
    let mut messages = vec![encrypted_extensions, certificate];
    for message in &messages {
        transcript.add(message);
    }
    let mut signed = vec![0x20; 64];
    signed.extend_from_slice(b"TLS 1.3, server CertificateVerify\0");
    signed.extend_from_slice(&transcript.current());
    let signature = key.sign(&signed);
    let verify = handshake(15, |w| {
        w.u16(0x0807);
        w.u16_prefixed(signature.as_ref());
    });
    transcript.add(&verify);
    let finished_key = hash.expand_label(&server_secret, "finished", &[], hash.len());
    let finished = handshake(20, |w| {
        w.slice(&hash.hmac_sign(&finished_key, &transcript.current()))
    });
    transcript.add(&finished);
    messages.push(verify);
    messages.push(finished);

    let mut out = record::plain(HANDSHAKE, 0x0303, &server_hello);
    out.extend(record::plain(CHANGE_CIPHER_SPEC, 0x0303, &[1]));
    let records: Vec<Vec<u8>> = if site.records.len() == 1 {
        vec![messages.concat()]
    } else {
        messages
    };
    for (plaintext, &length) in records.iter().zip(&site.records) {
        let padding = length
            .checked_sub(HEADER + plaintext.len() + 1 + TAG)
            .ok_or_else(|| bad("handshake longer than the site's"))?;
        handshake_write.seal_padded(HANDSHAKE, plaintext, padding, &mut out);
    }
    let server_finished = transcript.current();
    let (_, client_application, server_application) =
        application_secrets(hash, &handshake_secret, &server_finished);
    let mut write = Keys::new(suite, server_application.to_vec());
    if let Some(length) = site.ticket {
        // Go's stand-in for the site's ticket, sent once its keys are the application ones: an
        // empty record of application data.
        let padding = length
            .checked_sub(HEADER + 1 + TAG)
            .ok_or_else(|| bad("ticket record too short"))?;
        write.seal_padded(APPLICATION_DATA, &[], padding, &mut out);
    }
    client.write_all(&out).await?;
    client.flush().await?;

    let mut incoming = Incoming::default();
    let client_finished_key = hash.expand_label(&client_secret, "finished", &[], hash.len());
    client_finished(
        &mut client,
        &mut incoming,
        &mut read,
        hash,
        &client_finished_key,
        &server_finished,
    )
    .await?;
    let done = Done {
        read: Keys::new(suite, client_application.to_vec()),
        write,
        alpn: None,
        max_plaintext: MAX_PLAINTEXT,
        peer_limit: false,
        verified: true,
        resumption: None,
    };
    Ok(TlsStream::new(client, incoming, done))
}

/// Reads the client's Finished and checks it against the transcript up to the server's.
async fn client_finished<S: AsyncRead + Unpin>(
    client: &mut S,
    incoming: &mut Incoming,
    read: &mut Keys,
    hash: Hash,
    finished_key: &[u8],
    server_finished: &[u8],
) -> io::Result<()> {
    let bad =
        |message: &str| io::Error::new(io::ErrorKind::InvalidData, format!("REALITY: {message}"));
    let finished = loop {
        if let Some((header, range)) = incoming
            .take_record()
            .map_err(|_| bad("oversized record"))?
        {
            match header[0] {
                CHANGE_CIPHER_SPEC => continue,
                APPLICATION_DATA => {}
                _ => return Err(bad("unexpected record before client finished")),
            }
            let start = range.start;
            let (kind, length) = read
                .open(&header, incoming.payload(range))
                .map_err(|_| bad("bad record MAC"))?;
            let message = incoming.payload(start..start + length).to_vec();
            if kind != HANDSHAKE || message.first() != Some(&20) {
                return Err(bad("expected client finished"));
            }
            break message;
        }
        let read_bytes = client.read(incoming.spare()).await?;
        if read_bytes == 0 {
            return Err(io::ErrorKind::UnexpectedEof.into());
        }
        incoming.filled(read_bytes);
    };
    let verify_data = match finished.get(1..4) {
        Some(&[a, b, c])
            if (usize::from(a) << 16) | (usize::from(b) << 8) | usize::from(c)
                == finished.len() - 4 =>
        {
            &finished[4..]
        }
        _ => return Err(bad("expected client finished")),
    };
    if !hash.hmac_verify(finished_key, server_finished, verify_data) {
        return Err(bad("invalid client finished hash"));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::super::schedule::SUITES;
    use super::*;

    /// A client's first records, truncated or garbled, are a ClientHello or none, not a panic.
    #[test]
    fn hostile_client_hellos_are_errors() {
        let hello = crate::hello::Hello::new(&crate::presets::CHROME, Some("www.example.com"), &[])
            .encode();
        let records = [
            record::plain(HANDSHAKE, 0x0301, &hello[..100]),
            record::plain(HANDSHAKE, 0x0301, &hello[100..]),
        ]
        .concat();
        assert!(
            parse_records(&records)
                .is_some_and(|hello| hello.server_name == "www.example.com" && hello.tls13)
        );
        crate::hostile::hostile_inputs(&records, |records| {
            parse_records(records);
        });
    }

    /// A ClientHello read a byte at a time is taken as read whole; an empty handshake record,
    /// which no client sends, ends it.
    #[test]
    fn a_client_hello_is_taken_piece_by_piece() {
        let hello = crate::hello::Hello::new(&crate::presets::CHROME, Some("www.example.com"), &[])
            .encode();
        let records: Vec<u8> = hello
            .chunks(64)
            .flat_map(|piece| record::plain(HANDSHAKE, 0x0301, piece))
            .collect();
        let mut taken = HelloRecords::default();
        let mut message = None;
        for end in 1..=records.len() {
            message = taken.feed(&records[..end]).unwrap();
            assert_eq!(message.is_some(), end == records.len(), "at {end}");
        }
        assert_eq!(message.as_deref(), Some(&hello[..]));
        let empty = [
            record::plain(HANDSHAKE, 0x0301, &[]),
            record::plain(HANDSHAKE, 0x0301, &hello),
        ]
        .concat();
        assert_eq!(hello_from_records(&empty), Err(()));
    }

    fn passing(dial: Dial) -> RealityServer {
        RealityServer {
            private_key: StaticSecret::from([7; 32]),
            short_ids: HashSet::new(),
            max_time_difference: Duration::ZERO,
            clock: crate::verify::Clock::default(),
            server_names: HashSet::new(),
            dest: ("example.com".into(), 443),
            dial,
            mldsa65: None,
            forwards: Default::default(),
        }
    }

    /// Each thing a client proves itself by, wrong alone, passes it on to the site: the caller
    /// learns which.
    #[test]
    fn a_client_is_taken_only_with_every_proof() {
        const NOW: u64 = 1_800_000_000;
        const SHORT_ID: [u8; 8] = [1, 2, 3, 4, 0, 0, 0, 0];
        let mut server = passing(echo_site());
        server.server_names = HashSet::from(["www.example.com".to_string()]);
        server.short_ids = HashSet::from([SHORT_ID]);
        let public = *PublicKey::from(&server.private_key).as_bytes();
        // The hello our client would send at `time`, and the key it expects the server to find.
        let client = |name: &str, time: u64, short_id: [u8; 8], public: [u8; 32]| {
            let mut hello = crate::hello::Hello::new(&crate::presets::CHROME, Some(name), &[]);
            let shares = &hello.shares;
            let share = shares.iter().find(|share| share.group == X25519).unwrap();
            let shared = kx::x25519(share.x25519().unwrap(), &public).unwrap();
            let auth = reality::auth_key(&shared, &hello.random);
            hello.session_id = [0; 32];
            let plain = reality::session_plaintext(time, short_id);
            hello.session_id =
                reality::seal_session_id(&auth, &hello.random, plain, &hello.encode());
            (hello.encode(), auth)
        };
        let authenticate = |server: &RealityServer, message: &[u8]| {
            server.authenticate(message, &parse_client_hello(message).ok().unwrap())
        };

        let (message, auth) = client("www.example.com", NOW, SHORT_ID, public);
        assert_eq!(authenticate(&server, &message), Ok(auth));
        let refused = |message: &[u8], why: &str| {
            let error = authenticate(&server, message).unwrap_err();
            assert!(error.contains(why), "{error}");
        };
        for at in [6, 39, message.len() - 1] {
            let mut changed = message.clone();
            changed[at] ^= 1;
            refused(&changed, "the session ID does not open");
        }
        let (other, _) = client("other.example.com", NOW, SHORT_ID, public);
        refused(&other, "server name `other.example.com`");
        let (other, _) = client("www.example.com", NOW, [1, 2, 3, 5, 0, 0, 0, 0], public);
        refused(&other, "short_id 01020305 ");
        let (other, _) = client("www.example.com", NOW, SHORT_ID, [9; 32]);
        refused(&other, "the session ID does not open");
        let mut hello = parse_client_hello(&message).ok().unwrap();
        hello.tls13 = false;
        assert!(server.authenticate(&message, &hello).is_err());
        hello.tls13 = true;
        hello.shares = vec![(X25519, vec![0; 32])];
        let error = server.authenticate(&message, &hello).unwrap_err();
        assert_eq!(error, "no X25519 key share", "a low-order point");

        // A recorded hello is good only while the clocks could be this far apart.
        server.max_time_difference = Duration::from_secs(120);
        let now = server.clock.unix_seconds();
        for (time, taken) in [
            (now, true),
            (now - 60, true),
            (now + 60, true),
            (now - 240, false),
            (now + 240, false),
        ] {
            let (message, _) = client("www.example.com", time, SHORT_ID, public);
            let result = authenticate(&server, &message);
            match taken {
                true => assert!(result.is_ok(), "{result:?} at {time}, now {now}"),
                false => assert!(result.unwrap_err().contains("max_time_difference")),
            }
        }
    }

    fn echo_site() -> Dial {
        Arc::new(|_, _| {
            Box::pin(async {
                let (site, mut echo) = tokio::io::duplex(1024);
                tokio::spawn(async move {
                    let (mut read, mut write) = tokio::io::split(&mut echo);
                    let _ = tokio::io::copy(&mut read, &mut write).await;
                });
                Ok(Box::new(site) as Box<dyn Site>)
            })
        })
    }

    /// A visitor of the site, once `accept` passed it through.
    async fn visit(server: &RealityServer) -> tokio::io::DuplexStream {
        let (mut visitor, theirs) = tokio::io::duplex(1024);
        visitor.write_all(b"GET / HTTP/1.1\r\n\r\n").await.unwrap();
        let accepted = tokio::time::timeout(
            Duration::from_secs(5),
            server.accept(theirs, Duration::from_millis(10)),
        )
        .await
        .expect("accept returns while the visitor is with the site");
        assert!(matches!(accepted, Ok(Accepted::Forwarded(_))));
        visitor
    }

    /// A visitor that is not a client of this server stays with the site past the handshake:
    /// `accept` hands it over and returns.
    #[tokio::test]
    async fn a_forwarded_visitor_outlives_accept() {
        let server = passing(echo_site());
        let mut visitor = visit(&server).await;
        tokio::time::sleep(Duration::from_millis(50)).await;
        visitor.write_all(b"later").await.unwrap();
        let mut echoed = vec![0; 23];
        visitor.read_exact(&mut echoed).await.unwrap();
        assert_eq!(echoed, b"GET / HTTP/1.1\r\n\r\nlater");
    }

    #[tokio::test(start_paused = true)]
    async fn a_visitor_with_the_site_is_let_go_once_idle() {
        let server = passing(echo_site());
        let mut visitor = visit(&server).await;
        let mut echoed = vec![0; 18];
        visitor.read_exact(&mut echoed).await.unwrap();
        for round in 0..4 {
            tokio::time::sleep(FORWARD_IDLE / 2).await;
            visitor.write_all(b"x").await.unwrap();
            let mut byte = [0];
            visitor
                .read_exact(&mut byte)
                .await
                .unwrap_or_else(|error| panic!("round {round}: {error}"));
        }
        let start = tokio::time::Instant::now();
        let mut rest = Vec::new();
        tokio::time::timeout(3 * FORWARD_IDLE, visitor.read_to_end(&mut rest))
            .await
            .expect("a quiet visitor is let go")
            .unwrap();
        assert!(rest.is_empty(), "{rest:?}");
        let quiet = start.elapsed();
        assert!(
            (FORWARD_IDLE..=2 * FORWARD_IDLE).contains(&quiet),
            "let go after {quiet:?}"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn visitors_past_the_limit_stay_in_accept_and_stop_ends_them() {
        let sites = Arc::new(Mutex::new(Vec::new()));
        let kept = Arc::clone(&sites);
        let server = passing(Arc::new(move |_, _| {
            let (site, silent) = tokio::io::duplex(1024);
            kept.lock().unwrap().push(silent);
            Box::pin(async { Ok(Box::new(site) as Box<dyn Site>) })
        }));
        let mut visitors = Vec::new();
        for _ in 0..FORWARDS {
            visitors.push(visit(&server).await);
        }
        let (mut visitor, theirs) = tokio::io::duplex(1024);
        visitor.write_all(b"GET / HTTP/1.1\r\n\r\n").await.unwrap();
        let held = tokio::time::timeout(
            Duration::from_secs(60),
            server.accept(theirs, Duration::from_millis(10)),
        )
        .await;
        assert!(held.is_err(), "accept returned past {FORWARDS} forwards");
        server.stop();
        let mut rest = Vec::new();
        tokio::time::timeout(Duration::from_secs(1), visitors[0].read_to_end(&mut rest))
            .await
            .expect("stop ends the visitors")
            .unwrap();
        assert!(rest.is_empty(), "{rest:?}");
        visit(&server).await;
    }

    #[tokio::test]
    async fn a_coalesced_handshake_has_no_ticket() {
        let mut hello = vec![2, 0, 0, 118, 3, 3];
        hello.extend_from_slice(&[1; 32]);
        hello.push(32);
        hello.extend_from_slice(&[2; 32]);
        hello.extend_from_slice(&[0x13, 1, 0, 0, 46, 0, 0x2b, 0, 2, 3, 4]);
        hello.extend_from_slice(&[0, 0x33, 0, 36, 0, 0x1d, 0, 32]);
        hello.extend_from_slice(&[3; 32]);
        let mut answer = record::plain(HANDSHAKE, 0x0303, &hello);
        answer.extend(record::plain(CHANGE_CIPHER_SPEC, 0x0303, &[1]));
        answer.extend(record::plain(APPLICATION_DATA, 0x0303, &[9; 2995]));
        let (ours, mut theirs) = tokio::io::duplex(1 << 16);
        theirs.write_all(&answer).await.unwrap();
        let mut site: Box<dyn Site> = Box::new(ours);
        let learned = learn_site(&mut site, &mut Vec::new())
            .await
            .unwrap()
            .expect("a TLS 1.3 answer");
        assert_eq!(learned.records, [3000]);
        assert_eq!(learned.ticket, None);
    }

    #[tokio::test]
    async fn only_the_right_client_finished_is_taken() {
        let suite = SUITES[0];
        let secret = vec![7; suite.hash.len()];
        let key = vec![1; suite.hash.len()];
        let right = [&[20, 0, 0, 32], &suite.hash.hmac_sign(&key, &[0; 32])[..]].concat();
        let mut wrong = right.clone();
        wrong[35] ^= 1;
        for (message, taken) in [
            (&right[..], true),
            (&wrong, false),
            (&[&[21], &right[1..]].concat(), false),
            (&[20], false),
            (&[20, 0, 0], false),
            (&[20, 0, 0, 32, 1, 2], false),
        ] {
            let mut record = Vec::new();
            Keys::new(suite, secret.clone()).seal(HANDSHAKE, message, &mut record);
            let mut read = Keys::new(suite, secret.clone());
            let result = client_finished(
                &mut &record[..],
                &mut Incoming::default(),
                &mut read,
                suite.hash,
                &key,
                &[0; 32],
            )
            .await;
            assert_eq!(
                result.map_err(|error| error.kind()),
                taken.then_some(()).ok_or(io::ErrorKind::InvalidData),
                "{message:02x?}"
            );
        }
    }
}
