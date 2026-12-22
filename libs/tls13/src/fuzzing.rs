//! Entry points for the fuzz targets in `fuzz/`: the parsers of what a peer sends, as the
//! handshake calls them.

use crate::handshake;
use crate::server;

/// The REALITY server's reading of a client's first records: the ClientHello they carry, once
/// whole, and its fields.
pub fn client_hello(records: &[u8]) {
    server::parse_records(records);
}

/// The client's reading of a server's handshake message, with the header the message reader
/// guarantees, against the hellos of browsers that offer each certificate compression.
pub fn server_message(message: &[u8]) {
    if message.len() >= 4 {
        handshake::parse_server_message(message);
    }
}

use std::collections::HashSet;
use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use ours_clock::ClockOffset;
use rustls::SignatureScheme;
use rustls::client::WebPkiServerVerifier;
use rustls::client::danger::ServerCertVerifier;
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf, duplex};
use x25519_dalek::{PublicKey, StaticSecret};

use crate::conn::Incoming;
use crate::handshake::{Config, Done, RealityClient, connect};
use crate::record::{self, ALERT, APPLICATION_DATA, CHANGE_CIPHER_SPEC, HANDSHAKE, Keys};
use crate::schedule::SUITES;
use crate::server::{Accepted, RealityServer, Site, hello_from_records, parse_client_hello};
use crate::verify::{Clock, Roots, ServerVerifier};
use crate::{TlsStream, presets, verify};

const NAME: &str = "example.com";
const TIMEOUT: Duration = Duration::from_secs(5);

fn secret() -> StaticSecret {
    StaticSecret::from([7; 32])
}

/// A site that answers a ClientHello with a TLS 1.3 ServerHello echoing its session ID, a
/// ChangeCipherSpec and one big record: all that `learn_site` reads of it.
fn site() -> Box<dyn Site> {
    let (ours, mut theirs) = duplex(1 << 16);
    tokio::spawn(async move {
        let mut seen = Vec::new();
        let mut buf = [0; 4096];
        while seen.len() < 76 {
            match theirs.read(&mut buf).await {
                Ok(n @ 1..) => seen.extend_from_slice(&buf[..n]),
                _ => return,
            }
        }
        let mut hello = vec![2, 0, 0, 118, 3, 3];
        hello.extend_from_slice(&[1; 32]);
        hello.push(32);
        hello.extend_from_slice(&seen[44..76]);
        hello.extend_from_slice(&[
            0x13, 1, 0, 0, 46, 0, 0x2b, 0, 2, 3, 4, 0, 0x33, 0, 36, 0, 0x1d, 0, 32,
        ]);
        hello.extend_from_slice(&[3; 32]);
        let mut answer = record::plain(HANDSHAKE, 0x0303, &hello);
        answer.extend(record::plain(CHANGE_CIPHER_SPEC, 0x0303, &[1]));
        answer.extend(record::plain(APPLICATION_DATA, 0x0303, &[9; 2995]));
        let _ = theirs.write_all(&answer).await;
        while theirs.read(&mut buf).await.is_ok_and(|n| n > 0) {}
    });
    Box::new(ours)
}

fn server(
    short_ids: HashSet<[u8; 8]>,
    names: &[&str],
    max_time_difference: Duration,
    clock: Clock,
) -> RealityServer {
    RealityServer {
        private_key: secret(),
        short_ids,
        max_time_difference,
        clock,
        server_names: names.iter().map(|name| name.to_string()).collect(),
        dest: (NAME.into(), 443),
        dial: Arc::new(|_, _| Box::pin(async { Ok(site()) })),
        mldsa65: None,
        forwards: Default::default(),
    }
}

fn client(short_id: [u8; 8]) -> Config {
    let provider = Arc::new(crate::ring_provider());
    Config {
        preset: &presets::CHROME,
        alpn: Vec::new(),
        verifier: Arc::new(ServerVerifier {
            pins: Vec::new(),
            roots: None,
            names: Vec::new(),
            certificates: Vec::new(),
            algorithms: provider.signature_verification_algorithms,
            provider,
            clock: Clock::default(),
        }),
        identity: None,
        reality: Some(RealityClient {
            public_key: *PublicKey::from(&secret()).as_bytes(),
            short_id,
            mldsa65_verify: None,
            clock: Clock::default(),
        }),
        session_id: None,
        fragment: Default::default(),
        sessions: None,
    }
}

/// A QUIC client's handshake fed the server's CRYPTO data in pieces of the sizes `data` begins
/// with: never a panic, and once it failed, the same failure for whatever comes next.
pub fn quic_client(data: &[u8]) {
    let Some((&size, data)) = data.split_first() else {
        return;
    };
    let config = Config {
        preset: &crate::quic::CHROME,
        reality: None,
        ..client([0; 8])
    };
    let mut quic =
        crate::quic::Client::new(Arc::new(config), Some(NAME), server_name(), Vec::new());
    let mut out = Vec::new();
    quic.write(&mut out);
    let mut failed: Option<(u8, String)> = None;
    for piece in data.chunks(usize::from(size).max(1)) {
        match quic.read(piece) {
            Ok(_) => assert!(failed.is_none(), "read after {failed:?}"),
            Err(error) => {
                let error = (error.alert, error.message);
                assert!(failed.as_ref().is_none_or(|first| *first == error));
                failed = Some(error);
            }
        }
        while quic.write(&mut out).is_some() {}
    }
    quic.transport_parameters();
    quic.alpn();
    quic.export(&mut [0; 32], b"EXPORTER-fuzz", b"");
}

fn server_name() -> ServerName<'static> {
    ServerName::try_from(NAME).expect("a name")
}

/// What the client sends first, as the records it sends.
async fn first_flight(config: &Config) -> Vec<u8> {
    let (ours, mut theirs) = duplex(1 << 16);
    let name = server_name();
    let mut handshake = Box::pin(connect(config, ours, Some(NAME), &name));
    let mut seen = Vec::new();
    let mut buf = [0; 4096];
    loop {
        tokio::select! {
            _ = &mut handshake => panic!("the client ended its handshake before sending a hello"),
            read = theirs.read(&mut buf) => {
                let read = read.expect("read");
                assert!(read > 0);
                seen.extend_from_slice(&buf[..read]);
                if hello_from_records(&seen).is_ok_and(|hello| hello.is_some()) {
                    return seen;
                }
            }
        }
    }
}

/// How the server of `reality_auth` is set up and what is done to the client's hello.
pub struct Auth<'a> {
    pub short_id: [u8; 8],
    /// Whether the server knows the client's short ID, besides `other_ids`.
    pub listed: bool,
    pub other_ids: &'a [[u8; 8]],
    /// Whether the server takes the name the client asks for.
    pub named: bool,
    /// How far the server's clock is from the client's.
    pub skew_secs: i32,
    pub max_difference_secs: u16,
    /// XORs into the hello message, at the index modulo its length.
    pub flips: &'a [(usize, u8)],
    /// Where the hello is cut into two records, modulo its length.
    pub split: usize,
}

/// A genuine REALITY hello, changed as `auth` says, through the server's `authenticate` and
/// its whole `accept`: a hello not as the client made it is never taken for the client's.
pub async fn reality_auth(auth: &Auth<'_>) {
    let config = client(auth.short_id);
    let records = first_flight(&config).await;
    let message = hello_from_records(&records)
        .ok()
        .flatten()
        .expect("a hello");
    let mut changed = message.clone();
    for &(at, xor) in auth.flips {
        let at = at % changed.len();
        changed[at] ^= xor;
    }
    let untouched = changed == message;

    let mut ids: HashSet<[u8; 8]> = auth.other_ids.iter().copied().collect();
    if auth.listed {
        ids.insert(auth.short_id);
    } else {
        ids.remove(&auth.short_id);
    }
    let clock = Clock::default();
    clock.set_offset(ClockOffset::from_nanos(
        i128::from(auth.skew_secs) * 1_000_000_000,
    ));
    let max = u64::from(auth.max_difference_secs);
    let skew = u64::from(auth.skew_secs.unsigned_abs());
    // The client's time is in whole seconds and the clocks run on, so the edges are not told.
    let timely = max == 0 || skew + 2 <= max;
    let untimely = max != 0 && skew > max + 2;
    let names: &[&str] = if auth.named {
        &[NAME]
    } else {
        &["other.example"]
    };
    let server = server(ids, names, Duration::from_secs(max), clock);
    let accepted_by_settings = auth.listed && auth.named;

    if let Ok(hello) = parse_client_hello(&changed) {
        let result = server.authenticate(&changed, &hello);
        if !untouched {
            assert!(result.is_err(), "a changed hello was taken for a client");
        } else if accepted_by_settings && timely {
            assert!(
                result.is_ok(),
                "the client's own hello was refused: {result:?}"
            );
        } else if !accepted_by_settings || untimely {
            assert!(
                result.is_err(),
                "the hello was taken against the server's settings"
            );
        }
    } else {
        assert!(!untouched, "the client's own hello does not parse");
    }

    let split = auth.split % (changed.len() + 1);
    let mut wire = record::plain(HANDSHAKE, 0x0301, &changed[..split]);
    wire.extend(record::plain(HANDSHAKE, 0x0301, &changed[split..]));
    let (ours, mut theirs) = duplex(1 << 16);
    let feed = async {
        let _ = theirs.write_all(&wire).await;
        let _ = theirs.shutdown().await;
        let mut sink = Vec::new();
        let _ = theirs.read_to_end(&mut sink).await;
    };
    let (accepted, ()) = tokio::join!(server.accept(ours, TIMEOUT), feed);
    match accepted {
        Ok(Accepted::Forwarded(_)) => {}
        // The client never finishes, so a server that took the hello for the client's ends here.
        Err(error) if error.kind() == io::ErrorKind::UnexpectedEof => assert!(
            untouched && accepted_by_settings && !untimely,
            "a hello that is not the client's was answered: {error}"
        ),
        Err(error) => assert!(
            !(untouched && accepted_by_settings && timely),
            "the client's own hello failed: {error}"
        ),
        Ok(Accepted::Authenticated(..)) => panic!("authenticated a client that never finished"),
    }
}

/// One change to the records on their way from one end to the other.
pub struct Edit {
    /// Flip a byte, drop, duplicate, swap with the next, cut, or inject a record before.
    pub kind: u8,
    /// The record it is done to, counting from the first of that direction.
    pub record: usize,
    pub at: usize,
    pub byte: u8,
    pub body: Vec<u8>,
}

async fn relay(mut from: impl AsyncRead + Unpin, mut to: impl AsyncWrite + Unpin, edits: &[Edit]) {
    let mut held = Vec::new();
    for index in 0.. {
        let mut record = vec![0; record::HEADER];
        if from.read_exact(&mut record).await.is_err() {
            break;
        }
        let length = usize::from(u16::from_be_bytes([record[3], record[4]]));
        record.resize(record::HEADER + length, 0);
        if from
            .read_exact(&mut record[record::HEADER..])
            .await
            .is_err()
        {
            break;
        }
        let carried = std::mem::take(&mut held);
        let mut out = vec![record];
        let mut cut = false;
        for edit in edits.iter().filter(|edit| edit.record == index) {
            match edit.kind % 6 {
                0 => {
                    if let Some(record) = out.first_mut()
                        && !record.is_empty()
                    {
                        let at = edit.at % record.len();
                        record[at] ^= edit.byte.max(1);
                    }
                }
                1 => out.clear(),
                2 => out.extend(out.first().cloned()),
                3 => held = std::mem::take(&mut out),
                4 => {
                    if let Some(record) = out.first_mut() {
                        record.truncate(edit.at % (record.len() + 1));
                    }
                    cut = true;
                }
                _ => {
                    let body = &edit.body[..edit.body.len().min(record::MAX_PLAINTEXT)];
                    out.insert(0, record::plain(edit.byte, 0x0303, body));
                }
            }
        }
        out.extend(carried);
        for record in out {
            if to.write_all(&record).await.is_err() {
                return;
            }
        }
        if cut {
            break;
        }
    }
    for record in held {
        let _ = to.write_all(&record).await;
    }
    let _ = to.shutdown().await;
}

/// A client and a REALITY server over a relay that changes their records as `to_server` and
/// `to_client` say, then data each way: with nothing changed it all arrives; with anything
/// changed it may fail or stall, but what arrives is what was sent.
pub async fn handshake_pair(
    to_server: &[Edit],
    to_client: &[Edit],
    client_data: &[u8],
    server_data: &[u8],
) {
    let short_id = [1, 2, 3, 4, 5, 6, 7, 8];
    let config = client(short_id);
    let reality = server(
        HashSet::from([short_id]),
        &[NAME],
        Duration::ZERO,
        Clock::default(),
    );
    let (client_io, relay_client) = duplex(1 << 16);
    let (relay_server, server_io) = duplex(1 << 16);
    let (client_read, client_write) = tokio::io::split(relay_client);
    let (server_read, server_write) = tokio::io::split(relay_server);
    let name = server_name();

    let client_side = async {
        let mut tls = connect(&config, client_io, Some(NAME), &name).await?;
        tls.write_all(client_data).await?;
        tls.shutdown().await?;
        let mut got = Vec::new();
        tls.read_to_end(&mut got).await?;
        Ok::<_, io::Error>(got)
    };
    let server_side = async {
        match reality.accept(server_io, TIMEOUT).await? {
            Accepted::Authenticated(mut tls, _) => {
                let mut got = Vec::new();
                tls.read_to_end(&mut got).await?;
                tls.write_all(server_data).await?;
                tls.shutdown().await?;
                Ok::<_, io::Error>(Some(got))
            }
            Accepted::Forwarded(_) => Ok(None),
        }
    };
    let run = async {
        tokio::join!(
            client_side,
            server_side,
            relay(client_read, server_write, to_server),
            relay(server_read, client_write, to_client),
        )
    };
    let untouched = to_server.is_empty() && to_client.is_empty();
    let Ok((client_got, server_got, (), ())) =
        tokio::time::timeout(Duration::from_secs(600), run).await
    else {
        // A dropped record leaves each end waiting for the other, which is the caller's to time out.
        assert!(!untouched, "an untouched handshake stalled");
        return;
    };
    if untouched {
        let (Ok(got), Ok(Some(seen))) = (&client_got, &server_got) else {
            panic!("an untouched handshake failed: {client_got:?} / {server_got:?}");
        };
        assert_eq!(got, server_data);
        assert_eq!(seen, client_data);
    }
    if let Ok(got) = &client_got {
        assert!(
            server_data.starts_with(got),
            "the client was given data the server did not send"
        );
    }
    if let Ok(Some(seen)) = &server_got {
        assert!(
            client_data.starts_with(seen),
            "the server was given data the client did not send"
        );
    }
}

/// Splits `data` into `count` parts, each with its `u16` length before it, and the rest.
fn parts(data: &[u8], count: usize) -> Option<(Vec<&[u8]>, &[u8])> {
    let mut rest = data;
    let mut found = Vec::new();
    for _ in 0..count {
        let length = usize::from(u16::from_be_bytes(rest.get(..2)?.try_into().ok()?));
        found.push(rest.get(2..2 + length)?);
        rest = &rest[2 + length..];
    }
    Some((found, rest))
}

/// A server's certificate chain against a root, and its signature, as the client's verifier
/// takes them. `data`: flags, a signature scheme, a time and the number of intermediates, then
/// the root, the leaf and the intermediates, each with a `u16` length, and the rest: a pin,
/// then a signed message and its signature.
pub fn x509(data: &[u8]) {
    let Some((&[flags, s0, s1, t0, t1, t2, t3, count], rest)) = data.split_first_chunk::<8>()
    else {
        return;
    };
    let Some((certificates, rest)) = parts(rest, 2 + usize::from(count % 4)) else {
        return;
    };
    let provider = Arc::new(crate::ring_provider());
    let mut store = rustls::RootCertStore::empty();
    store.add_parsable_certificates([CertificateDer::from(certificates[0].to_vec())]);
    let roots = (flags & 8 == 0).then(|| {
        Roots::Own(
            WebPkiServerVerifier::builder_with_provider(Arc::new(store), Arc::clone(&provider))
                .build()
                .ok(),
        )
    });
    let (pin, rest) = rest.split_at(rest.len().min(32));
    let leaf = CertificateDer::from(certificates[1].to_vec());
    let intermediates: Vec<_> = certificates[2..]
        .iter()
        .map(|der| CertificateDer::from(der.to_vec()))
        .collect();
    let pinned = intermediates.first().unwrap_or(&leaf);
    let verifier = ServerVerifier {
        pins: if flags & 1 != 0 {
            vec![pin.to_vec()]
        } else {
            Vec::new()
        },
        roots,
        names: if flags & 2 != 0 {
            vec![ServerName::try_from("other.example").expect("a name")]
        } else {
            Vec::new()
        },
        certificates: if flags & 4 != 0 {
            vec![
                ring::digest::digest(&ring::digest::SHA256, pinned.as_ref())
                    .as_ref()
                    .to_vec(),
            ]
        } else {
            Vec::new()
        },
        algorithms: provider.signature_verification_algorithms,
        provider,
        clock: Clock::default(),
    };
    let now = UnixTime::since_unix_epoch(Duration::from_secs(u64::from(u32::from_be_bytes([
        t0, t1, t2, t3,
    ]))));
    if let Err(error) = verifier.verify_server_cert(&leaf, &intermediates, &server_name(), &[], now)
    {
        verify::describe(&error);
    }
    let (message, signature) = rest.split_at(rest.len() / 2);
    let scheme = SignatureScheme::from(u16::from_be_bytes([s0, s1]));
    if let Err(error) = verifier.verify_tls13(&leaf, scheme, message, signature) {
        verify::describe(&error);
    }
}

struct Chunked {
    data: Vec<u8>,
    at: usize,
    chunks: Vec<usize>,
    next: usize,
}

impl AsyncRead for Chunked {
    fn poll_read(
        mut self: Pin<&mut Self>,
        _: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let size = self
            .chunks
            .get(self.next)
            .copied()
            .unwrap_or(usize::MAX)
            .max(1);
        self.next += 1;
        let n = size.min(self.data.len() - self.at).min(buf.remaining());
        buf.put_slice(&self.data[self.at..self.at + n]);
        self.at += n;
        Poll::Ready(Ok(()))
    }
}

impl AsyncWrite for Chunked {
    fn poll_write(
        self: Pin<&mut Self>,
        _: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Poll::Ready(Ok(buf.len()))
    }

    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

/// A stream that reads `wire` in the sizes of `chunks`.
fn chunked_stream(suite: usize, wire: &[u8], chunks: &[usize]) -> TlsStream<Chunked> {
    let suite = SUITES[suite % SUITES.len()];
    let done = Done {
        read: Keys::new(suite, vec![1; suite.hash.len()]),
        write: Keys::new(suite, vec![2; suite.hash.len()]),
        alpn: None,
        max_plaintext: record::MAX_PLAINTEXT,
        peer_limit: false,
        verified: true,
        resumption: None,
    };
    let io = Chunked {
        data: wire.to_vec(),
        at: 0,
        chunks: chunks.to_vec(),
        next: 0,
    };
    TlsStream::new(io, Incoming::default(), done)
}

/// What a stream makes of `wire`, read from in the sizes of `chunks` and read in those of
/// `reads`: the plaintext and how it ended.
async fn read_stream(
    suite: usize,
    wire: &[u8],
    chunks: &[usize],
    reads: &[usize],
) -> (Vec<u8>, String) {
    let mut stream = chunked_stream(suite, wire, chunks);
    let mut out = Vec::new();
    let mut buf = vec![0; record::MAX_PLAINTEXT * 2];
    for step in 0.. {
        let size = reads
            .get(step)
            .copied()
            .unwrap_or(buf.len())
            .clamp(1, buf.len());
        match stream.read(&mut buf[..size]).await {
            Ok(0) => return (out, "eof".into()),
            Ok(n) => out.extend_from_slice(&buf[..n]),
            Err(error) => return (out, format!("{:?}", error.kind())),
        }
    }
    unreachable!()
}

/// The same through `poll_read_ranges`: an even size in `reads` gives a buffer of that many bytes
/// over what the direct path needs, or under it, an odd one a plain read in between.
async fn read_ranges(
    suite: usize,
    wire: &[u8],
    chunks: &[usize],
    reads: &[usize],
) -> (Vec<u8>, String) {
    let mut stream = chunked_stream(suite, wire, chunks);
    let floor = 2 * (record::HEADER + record::MAX_CIPHERTEXT);
    let mut out = Vec::new();
    let mut buf = vec![0; floor + 4096];
    let mut ranges = Vec::new();
    for step in 0.. {
        let size = reads.get(step).copied().unwrap_or(0);
        let read = if size % 2 == 1 {
            let n = size.clamp(1, buf.len());
            match stream.read(&mut buf[..n]).await {
                Ok(n) => {
                    out.extend_from_slice(&buf[..n]);
                    Ok(n)
                }
                Err(error) => Err(error),
            }
        } else {
            let length = if size % 4 == 0 {
                floor + size % 4096
            } else {
                (size % floor).max(1)
            };
            ranges.clear();
            let read = std::future::poll_fn(|cx| {
                stream.poll_read_ranges(cx, &mut buf[..length], &mut ranges)
            })
            .await;
            for range in &ranges {
                out.extend_from_slice(&buf[range.clone()]);
            }
            read
        };
        match read {
            Ok(0) => return (out, "eof".into()),
            Ok(_) => {}
            Err(error) => return (out, format!("{:?}", error.kind())),
        }
    }
    unreachable!()
}

/// Records of the given plaintexts, sealed and maybe damaged, read in other chunks than whole:
/// what comes out is the same, and for undamaged data it is what went in.
pub async fn records(
    suite: usize,
    messages: &[(Vec<u8>, u8, u8)],
    flips: &[(usize, u8)],
    chunks: &[usize],
    reads: &[usize],
) {
    let chosen = SUITES[suite % SUITES.len()];
    let mut keys = Keys::new(chosen, vec![1; chosen.hash.len()]);
    let (mut wire, mut plain) = (Vec::new(), Vec::new());
    for (payload, kind, padding) in messages {
        let payload = &payload[..payload.len().min(record::MAX_PLAINTEXT)];
        let kind = match kind % 8 {
            0 => HANDSHAKE,
            1 => ALERT,
            _ => APPLICATION_DATA,
        };
        if kind == APPLICATION_DATA {
            plain.extend_from_slice(payload);
        }
        keys.seal_padded(kind, payload, usize::from(*padding), &mut wire);
    }
    let untouched = flips.is_empty() || wire.is_empty();
    if !wire.is_empty() {
        for &(at, xor) in flips {
            let at = at % wire.len();
            wire[at] ^= xor;
        }
    }
    let whole = read_stream(suite, &wire, &[], &[]).await;
    let split = read_stream(suite, &wire, chunks, reads).await;
    assert_eq!(whole, split, "chunking changed what was read");
    let ranged = read_ranges(suite, &wire, chunks, reads).await;
    assert_eq!(whole, ranged, "reading into ranges changed what was read");
    if untouched && messages.iter().all(|(_, kind, _)| kind % 8 > 1) {
        assert_eq!(whole.0, plain);
    }
}
