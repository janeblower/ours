//! Xray VLESS encryption, ML-KEM-768 + X25519 forward secrecy.
#![forbid(unsafe_code)]
mod config;
mod crypto;
/// Locks `mutex`, taking the data of a holder that panicked: nothing here leaves it torn.
fn lock<T>(mutex: &std::sync::Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    mutex
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

#[cfg(test)]
mod hostile;
mod kdf;
mod stream;
use config::{Config, Mode};
use crypto::{Aead, Ctr, ctr};
use ctr::cipher::StreamCipher;
use getrandom::SysRng;
use ml_kem::{
    Decapsulate, DecapsulationKey768, Encapsulate, EncapsulationKey768, Kem, KeyExport, MlKem768,
};
use rand_core::{Rng, UnwrapErr};

use std::{
    collections::{HashMap, HashSet},
    io,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};
pub use stream::{COPY_SIZE, Encrypted};

/// The byte stream a handshake runs over and the encrypted stream wraps.
pub trait Io: AsyncRead + AsyncWrite + Send + Unpin {}

impl<T: AsyncRead + AsyncWrite + Send + Unpin> Io for T {}
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use x25519_dalek::{PublicKey, StaticSecret};
fn bad(s: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, s.to_owned())
}
fn random<const N: usize>() -> [u8; N] {
    let mut b = [0; N];
    UnwrapErr(SysRng).fill_bytes(&mut b);
    b
}
fn dh(secret: &StaticSecret, p: &[u8]) -> io::Result<Vec<u8>> {
    let bytes: [u8; 32] = p.try_into().map_err(|_| bad("invalid X25519 key"))?;
    if bytes[31] & 128 != 0 {
        return Err(bad("noncanonical X25519 key"));
    }
    let s = secret.diffie_hellman(&PublicKey::from(bytes));
    if !s.was_contributory() {
        return Err(bad("noncontributory X25519 key"));
    }
    Ok(s.as_bytes().to_vec())
}
fn encapsulate(key: &[u8]) -> io::Result<(Vec<u8>, Vec<u8>)> {
    if key.len() == 32 {
        let s = StaticSecret::random_from_rng(&mut UnwrapErr(SysRng));
        Ok((dh(&s, key)?, PublicKey::from(&s).as_bytes().to_vec()))
    } else {
        // `new` makes the FIPS 203 encapsulation-key modulus check: decoding must be canonical.
        let p = EncapsulationKey768::new(key.try_into().map_err(|_| bad("ML-KEM key length"))?)
            .map_err(|_| bad("noncanonical ML-KEM key"))?;
        let (c, k) = p.encapsulate_with_rng(&mut UnwrapErr(SysRng));
        Ok((k.to_vec(), c.to_vec()))
    }
}
fn decapsulate(key: &[u8], ct: &[u8]) -> io::Result<Vec<u8>> {
    if key.len() == 32 {
        dh(&StaticSecret::from(<[u8; 32]>::try_from(key).unwrap()), ct)
    } else {
        let s = DecapsulationKey768::from_seed(key.try_into().unwrap());
        let ct = ct.try_into().map_err(|_| bad("ML-KEM ciphertext length"))?;
        Ok(s.decapsulate(ct).to_vec())
    }
}
async fn read<S: Io>(io: &mut S, n: usize) -> io::Result<Vec<u8>> {
    let mut b = vec![0; n];
    io.read_exact(&mut b).await?;
    Ok(b)
}
async fn open<S: Io>(io: &mut S, a: &mut Aead, n: usize) -> io::Result<Vec<u8>> {
    let mut b = read(io, n).await?;
    a.open(&mut b, &[])?;
    Ok(b)
}
fn seal(a: &mut Aead, b: &[u8]) -> io::Result<Vec<u8>> {
    let mut b = b.to_vec();
    a.seal(&mut b, &[])?;
    Ok(b)
}
async fn length<S: Io>(io: &mut S, a: &mut Aead) -> io::Result<usize> {
    let b = open(io, a, 18).await?;
    Ok(u16::from_be_bytes(b.try_into().unwrap()) as usize)
}
async fn padding<S: Io>(io: &mut S, a: &mut Aead) -> io::Result<()> {
    let n = length(io, a).await?;
    if n < 16 {
        return Err(bad("padding too short"));
    }
    open(io, a, n).await?;
    Ok(())
}
async fn padded_write<S: Io>(
    io: &mut S,
    mut hello: Vec<u8>,
    a: &mut Aead,
    p: &config::Padding,
) -> io::Result<()> {
    let (mut lens, gaps) = p.create();
    let n: usize = lens.iter().sum();
    if !(35..=65553).contains(&n) {
        return Err(bad("invalid generated padding"));
    }
    lens[0] += hello.len();
    hello.extend(seal(a, &((n - 18) as u16).to_be_bytes())?);
    hello.extend(seal(a, &vec![0; n - 34])?);
    let mut at = 0;
    for (i, n) in lens.into_iter().enumerate() {
        io.write_all(&hello[at..at + n]).await?;
        io.flush().await?;
        at += n;
        if let Some(g) = gaps.get(i) {
            tokio::time::sleep(*g).await;
        }
    }
    Ok(())
}
struct Ticket {
    expires: Instant,
    pfs: Vec<u8>,
    ticket: [u8; 16],
}
pub struct Client {
    config: Config,
    ticket: Arc<Mutex<Option<Ticket>>>,
    aes: bool,
}
impl Client {
    pub fn new(text: &str) -> Result<Option<Self>, String> {
        Self::with_cipher(text, true)
    }
    pub fn with_cipher(text: &str, aes: bool) -> Result<Option<Self>, String> {
        Ok(Config::parse(text, false)?.map(|config| Self {
            config,
            ticket: Arc::new(Mutex::new(None)),
            aes,
        }))
    }
    pub async fn connect<S: Io>(&self, io: S) -> io::Result<Encrypted<S>> {
        tokio::time::timeout(Duration::from_secs(15), self.handshake(io))
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "vlessenc handshake"))?
    }
    async fn handshake<S: Io>(&self, mut io: S) -> io::Result<Encrypted<S>> {
        let cfg = &self.config;
        let iv = random::<16>();
        let mut hello = iv.to_vec();
        let mut last: Option<Ctr> = None;
        let mut nfs = Vec::new();
        for (i, key) in cfg.keys.iter().enumerate() {
            let (k, mut c) = encapsulate(key)?;
            if cfg.mode != Mode::Native {
                ctr(key, &iv).apply_keystream(&mut c);
            }
            if let Some(prev) = &mut last {
                prev.apply_keystream(&mut c[..32]);
            }
            hello.extend(c);
            nfs = k;
            if let Some(next) = cfg.keys.get(i + 1) {
                let mut hash = blake3::hash(next).as_bytes().to_vec();
                let mut c = ctr(&nfs, &iv);
                c.apply_keystream(&mut hash);
                hello.extend(hash);
                last = Some(c);
            }
        }
        let mut a = Aead::new(&iv, &nfs, self.aes);
        let resume = if cfg.resume {
            self.ticket
                .lock()
                .unwrap()
                .as_ref()
                .filter(|t| Instant::now() < t.expires)
                .map(|t| (t.pfs.clone(), t.ticket))
        } else {
            None
        };
        if let Some((mut united, ticket)) = resume {
            united.extend(&nfs);
            hello.extend(seal(&mut a, &32u16.to_be_bytes())?);
            let encrypted = seal(&mut a, &ticket)?;
            hello.extend(&encrypted);
            io.write_all(&hello).await?;
            io.flush().await?;
            let tx = Aead::new(&encrypted, &united, self.aes);
            let tc = (cfg.mode == Mode::Random).then(|| ctr(&united, &iv));
            return Ok(
                Encrypted::new(io, united, tx, None, tc, None, Some(self.aes))
                    .with_resume(Arc::clone(&self.ticket), cfg.mode == Mode::Random),
            );
        }
        let (kem, ek) = MlKem768::generate_keypair_from_rng(&mut UnwrapErr(SysRng));
        let x = StaticSecret::random_from_rng(&mut UnwrapErr(SysRng));
        let mut public = ek.to_bytes().to_vec();
        public.extend(PublicKey::from(&x).as_bytes());
        hello.extend(seal(&mut a, &((public.len() + 16) as u16).to_be_bytes())?);
        hello.extend(seal(&mut a, &public)?);
        padded_write(&mut io, hello, &mut a, &cfg.padding).await?;
        let mut peer = read(&mut io, 1136).await?;
        a.open_at(&mut peer, &[], [255; 12])?;
        let mut pfs = kem.decapsulate(peer[..1088].try_into().unwrap()).to_vec();
        pfs.extend(dh(&x, &peer[1088..])?);
        let mut united = pfs.clone();
        united.extend(nfs);
        let tx = Aead::new(&public, &united, self.aes);
        let mut rx = Aead::new(&peer, &united, self.aes);
        let ticket = open(&mut io, &mut rx, 32).await?;
        let seconds = u16::from_be_bytes(ticket[..2].try_into().unwrap());
        if cfg.resume && seconds > 0 {
            *lock(&self.ticket) = Some(Ticket {
                expires: Instant::now() + Duration::from_secs(seconds as u64),
                pfs,
                ticket: ticket.as_slice().try_into().unwrap(),
            });
        }
        padding(&mut io, &mut rx).await?;
        let (tc, rc) = if cfg.mode == Mode::Random {
            (Some(ctr(&united, &iv)), Some(ctr(&united, &ticket)))
        } else {
            (None, None)
        };
        Ok(Encrypted::new(io, united, tx, Some(rx), tc, rc, None))
    }
}
/// Resumptions one ticket takes, each remembered against replay until the ticket expires.
const MAX_SEEN: usize = 1 << 16;
/// Resumptions all tickets remember: without it, 4096 tickets could hold 8 GiB of history.
const MAX_SEEN_ALL: usize = 1 << 20;
struct Session {
    expires: Instant,
    pfs: Vec<u8>,
    seen: HashSet<[u8; 32]>,
}
struct ServerState {
    fingerprint: blake3::Hash,
    config: Config,
    sessions: Mutex<HashMap<[u8; 16], Session>>,
}
pub struct Server {
    state: arc_swap::ArcSwap<ServerState>,
}
impl Server {
    pub fn new(text: &str) -> Result<Option<Self>, String> {
        Ok(Config::parse(text, true)?.map(|config| Self {
            state: arc_swap::ArcSwap::from_pointee(ServerState {
                fingerprint: blake3::hash(text.as_bytes()),
                config,
                sessions: Mutex::new(HashMap::new()),
            }),
        }))
    }
    pub fn validate(text: &str) -> Result<(), String> {
        Config::parse(text, true).map(|_| ())
    }
    pub fn reload(&self, text: &str) -> Result<(), String> {
        if self.state.load().fingerprint == blake3::hash(text.as_bytes()) {
            return Ok(());
        }
        let config = Config::parse(text, true)?.ok_or("cannot disable encryption on hot reload")?;
        self.state.store(Arc::new(ServerState {
            fingerprint: blake3::hash(text.as_bytes()),
            config,
            sessions: Mutex::new(HashMap::new()),
        }));
        Ok(())
    }
    pub async fn accept<S: Io>(&self, io: S) -> io::Result<Encrypted<S>> {
        let state = self.state.load_full();
        tokio::time::timeout(Duration::from_secs(15), state.handshake(io))
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "vlessenc handshake"))?
    }
}
impl ServerState {
    async fn handshake<S: Io>(&self, mut io: S) -> io::Result<Encrypted<S>> {
        let cfg = &self.config;
        let iv = read(&mut io, 16).await?;
        let mut last: Option<Ctr> = None;
        let mut nfs = Vec::new();
        for (i, secret) in cfg.keys.iter().enumerate() {
            let mut c = read(&mut io, if secret.len() == 32 { 32 } else { 1088 }).await?;
            if let Some(prev) = &mut last {
                prev.apply_keystream(&mut c[..32]);
            }
            let public = config::public(secret);
            if cfg.mode != Mode::Native {
                ctr(&public, &iv).apply_keystream(&mut c);
            }
            nfs = decapsulate(secret, &c)?;
            if let Some(next) = cfg.keys.get(i + 1) {
                let mut hash = read(&mut io, 32).await?;
                let mut stream = ctr(&nfs, &iv);
                stream.apply_keystream(&mut hash);
                if hash != blake3::hash(&config::public(next)).as_bytes() {
                    return Err(bad("relay key mismatch"));
                }
                last = Some(stream);
            }
        }
        let encrypted_len = read(&mut io, 18).await?;
        let mut b = encrypted_len.clone();
        let mut a = Aead::new(&iv, &nfs, true);
        if a.open(&mut b, &[]).is_err() {
            a = Aead::new(&iv, &nfs, false);
            b = encrypted_len;
            a.open(&mut b, &[])?;
        }
        let n = u16::from_be_bytes(b.try_into().unwrap()) as usize;
        if n == 32 {
            let mut encrypted_ticket = read(&mut io, 32).await?;
            let context = encrypted_ticket.clone();
            a.open(&mut encrypted_ticket, &[])?;
            let ticket: [u8; 16] = encrypted_ticket
                .try_into()
                .map_err(|_| bad("ticket length"))?;
            let mut united = {
                let mut sessions = lock(&self.sessions);
                sessions.retain(|_, s| s.expires > Instant::now());
                let all: usize = sessions.values().map(|s| s.seen.len()).sum();
                let s = sessions
                    .get_mut(&ticket)
                    .ok_or_else(|| bad("expired ticket"))?;
                if all >= MAX_SEEN_ALL
                    || s.seen.len() >= MAX_SEEN
                    || !s.seen.insert(nfs.as_slice().try_into().unwrap())
                {
                    return Err(bad("0-RTT replay/limit"));
                }
                s.pfs.clone()
            };
            united.extend(nfs);
            let random = random::<16>();
            io.write_all(&random).await?;
            io.flush().await?;
            let tx = Aead::new(&random, &united, a.aes);
            let rx = Aead::new(&context, &united, a.aes);
            let (tc, rc) = if cfg.mode == Mode::Random {
                (Some(ctr(&united, &random)), Some(ctr(&united, &iv)))
            } else {
                (None, None)
            };
            return Ok(Encrypted::new(io, united, tx, Some(rx), tc, rc, None));
        }
        if n < 1232 {
            return Err(bad("short PFS key"));
        }
        let peer = open(&mut io, &mut a, n).await?;
        let (mut pfs, mut public) = encapsulate(&peer[..1184])?;
        let x = StaticSecret::random_from_rng(&mut UnwrapErr(SysRng));
        pfs.extend(dh(&x, &peer[1184..1216])?);
        public.extend(PublicKey::from(&x).as_bytes());
        let mut united = pfs.clone();
        united.extend(nfs);
        let mut tx = Aead::new(&public, &united, a.aes);
        let rx = Aead::new(&peer[..1216], &united, a.aes);
        let seconds = if cfg.seconds.0 == cfg.seconds.1 {
            config::choose(cfg.seconds.0 as u32 / 2, cfg.seconds.0 as u32)
        } else {
            config::choose(cfg.seconds.0 as u32, cfg.seconds.1 as u32)
        } as u16;
        let mut ticket = random::<16>();
        // A zero lifetime keeps the full handshake usable without offering resumption.
        ticket[..2].fill(0);
        if seconds > 0 {
            let mut sessions = lock(&self.sessions);
            sessions.retain(|_, s| s.expires > Instant::now());
            if sessions.len() < 4096 {
                ticket[..2].copy_from_slice(&seconds.to_be_bytes());
                sessions.insert(
                    ticket,
                    Session {
                        expires: Instant::now() + Duration::from_secs(seconds as u64),
                        pfs,
                        seen: HashSet::new(),
                    },
                );
            }
        }
        let mut hello = public;
        a.seal_at(&mut hello, &[], [255; 12])?;
        hello.extend(seal(&mut tx, &ticket)?);
        padded_write(&mut io, hello, &mut tx, &cfg.padding).await?;
        padding(&mut io, &mut a).await?;
        let (tc, rc) = if cfg.mode == Mode::Random {
            (Some(ctr(&united, &ticket)), Some(ctr(&united, &iv)))
        } else {
            (None, None)
        };
        Ok(Encrypted::new(io, united, tx, Some(rx), tc, rc, None))
    }
}
impl Drop for Ticket {
    fn drop(&mut self) {
        use zeroize::Zeroize;
        self.pfs.zeroize();
        self.ticket.zeroize();
    }
}
impl Drop for Session {
    fn drop(&mut self) {
        use zeroize::Zeroize;
        self.pfs.zeroize();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD as B64};
    #[test]
    fn invalid_config_is_rejected() {
        for text in [
            "bad",
            "mlkem768x25519plus.native.0rtt.abc",
            "mlkem768x25519plus.random.1rtt.1-0-1.abc",
            "mlkem768x25519plus.random.1rtt.101-35-35.abc",
        ] {
            assert!(Client::new(text).is_err());
        }
    }
    /// Keys, ciphertexts and shared secrets from fixed inputs, as `ml-kem` 0.2.3 and
    /// `x25519-dalek` 2.0.1 gave them (BLAKE3 hashes): a seed in the config still means the
    /// same key.
    #[test]
    fn keys_match_the_earlier_crates() {
        let hash = |bytes: &[u8]| blake3::hash(bytes).to_hex().to_string();
        let seed: [u8; 64] = core::array::from_fn(|i| i as u8);
        let public = config::public(&seed);
        assert_eq!(
            hash(&public),
            "cc4b207d7b69fc89154fcfc6f0b96f989939873391969bc1fe2eea03e6f389aa"
        );
        let (ciphertext, shared) = EncapsulationKey768::new(public.as_slice().try_into().unwrap())
            .unwrap()
            .encapsulate_deterministic(&[7; 32].into());
        assert_eq!(
            hash(&ciphertext),
            "0a56337a013399ba5b89048d8a46ff9fe27690e58c29d3a06212385c585fd0d9"
        );
        assert_eq!(
            hash(&shared),
            "9615910814a3268ee860f3bb2340fecd2a54884628f291fb1ad973e2f78a3825"
        );
        assert_eq!(decapsulate(&seed, &ciphertext).unwrap(), shared.to_vec());
        let secret: [u8; 32] = core::array::from_fn(|i| (i as u8).wrapping_mul(13).wrapping_add(1));
        assert_eq!(
            hash(&config::public(&secret)),
            "9ca51fbf146d8e41f07053dfc4ab9bbfdbb31354c03626a63ae35b3d91d9b044"
        );
        assert_eq!(
            hash(&decapsulate(&secret, &[9; 32]).unwrap()),
            "e616c996f0d6868df09272ccc6fc2ec83d50f77143df986117417edf80367d28"
        );
    }
    /// A client holding the server's key seals what it likes: each part of its hello cut short or
    /// garbled, and the hello as a whole, is refused, never a panic; another X25519 key is as
    /// good as the first.
    #[test]
    fn hostile_client_hellos_are_errors() {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .build()
            .unwrap();
        let secret = [3u8; 32];
        let server = Server::new(&format!(
            "mlkem768x25519plus.native.0s.100-35-35.{}",
            B64.encode(secret)
        ))
        .unwrap()
        .unwrap();
        let iv = [1u8; 16];
        let (nfs, relay) = encapsulate(&config::public(&secret)).unwrap();
        let (_, ek) = MlKem768::generate_keypair_from_rng(&mut UnwrapErr(SysRng));
        let mut public = ek.to_bytes().to_vec();
        public.extend(
            PublicKey::from(&StaticSecret::random_from_rng(&mut UnwrapErr(SysRng))).as_bytes(),
        );
        let length = ((public.len() + 16) as u16).to_be_bytes();
        let padding = [0u8; 4];
        let padding_length = ((padding.len() + 16) as u16).to_be_bytes();
        let hello = |parts: [&[u8]; 4]| {
            let mut a = Aead::new(&iv, &nfs, true);
            let mut hello = [&iv[..], &relay].concat();
            for part in parts {
                hello.extend(seal(&mut a, part).unwrap());
            }
            hello
        };
        let accept = |hello: Vec<u8>| {
            runtime.block_on(async {
                let (mut client, conn) = tokio::io::duplex(1 << 20);
                client.write_all(&hello).await.unwrap();
                client.shutdown().await.unwrap();
                server.accept(conn).await.map(drop)
            })
        };
        let valid = hello([&length, &public, &padding_length, &padding]);
        accept(valid.clone()).unwrap();
        hostile::hostile_inputs(&valid, |bytes| {
            assert_eq!(accept(bytes.to_vec()).is_ok(), bytes.starts_with(&valid));
        });
        hostile::hostile_inputs(&length, |bytes| {
            let accepted = accept(hello([bytes, &public, &padding_length, &padding])).is_ok();
            assert_eq!(accepted, bytes == length);
        });
        // Each ML-KEM key garbled costs an encapsulation in a debug build: the table covers the
        // X25519 key and the lengths around it, and a coefficient past q stands for the rest.
        let (ek, x) = public.split_at(1184);
        hostile::hostile_inputs(x, |x| {
            let public = [ek, x].concat();
            drop(accept(hello([
                &((public.len() + 16) as u16).to_be_bytes(),
                &public,
                &padding_length,
                &padding,
            ])));
        });
        for length in [0, 1183, 1215] {
            assert!(
                accept(hello([
                    &((length + 16) as u16).to_be_bytes(),
                    &public[..length],
                    &padding_length,
                    &padding
                ]))
                .is_err(),
                "{length}"
            );
        }
        let mut noncanonical = public.clone();
        noncanonical[..2].copy_from_slice(&[0xff, 0xff]);
        assert!(accept(hello([&length, &noncanonical, &padding_length, &padding])).is_err());
        hostile::hostile_inputs(&padding_length, |bytes| {
            let accepted = accept(hello([&length, &public, bytes, &padding])).is_ok();
            assert_eq!(accepted, bytes == padding_length);
        });
    }

    /// A server holding the client's key seals what it likes: its key share, ticket and padding,
    /// each cut short or garbled, end the handshake, never a panic; any ticket will do.
    #[test]
    fn hostile_server_hellos_are_errors() {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .build()
            .unwrap();
        let secret = [3u8; 32];
        let client = Client::new(&format!(
            "mlkem768x25519plus.native.1rtt.100-35-35.{}",
            B64.encode(config::public(&secret))
        ))
        .unwrap()
        .unwrap();
        let serve = async |mut io: tokio::io::DuplexStream,
                           share: &dyn Fn(Vec<u8>) -> Vec<u8>,
                           rest: [&[u8]; 3]|
               -> io::Result<()> {
            let iv = read(&mut io, 16).await?;
            let nfs = decapsulate(&secret, &read(&mut io, 32).await?)?;
            let mut a = Aead::new(&iv, &nfs, true);
            let n = length(&mut io, &mut a).await?;
            let public = open(&mut io, &mut a, n).await?;
            padding(&mut io, &mut a).await?;
            let (mut pfs, mut valid) = encapsulate(&public[..1184])?;
            let x = StaticSecret::random_from_rng(&mut UnwrapErr(SysRng));
            pfs.extend(dh(&x, &public[1184..1216])?);
            valid.extend(PublicKey::from(&x).as_bytes());
            let mut reply = share(valid);
            let mut tx = Aead::new(&reply, &[pfs, nfs].concat(), true);
            a.seal_at(&mut reply, &[], [255; 12])?;
            for part in rest {
                reply.extend(seal(&mut tx, part)?);
            }
            io.write_all(&reply).await?;
            io.shutdown().await
        };
        let connect = |share: &dyn Fn(Vec<u8>) -> Vec<u8>, rest: [&[u8]; 3]| {
            runtime.block_on(async {
                let (near, far) = tokio::io::duplex(1 << 20);
                let (connected, _) = tokio::join!(client.connect(near), serve(far, share, rest));
                connected.map(drop)
            })
        };
        let ticket = [0u8; 16];
        let padding = [0u8; 4];
        let padding_length = ((padding.len() + 16) as u16).to_be_bytes();
        connect(&|share| share, [&ticket, &padding_length, &padding]).unwrap();
        // The share is new each time; the case garbles its X25519 key where it garbles the
        // template. ML-KEM takes any ciphertext of its length, a garbled one to another key.
        let template = [0x5au8; 32];
        hostile::hostile_inputs(&template, |bytes| {
            let garbled = std::cell::Cell::new(false);
            let share = |valid: Vec<u8>| {
                let (ct, x) = valid.split_at(1088);
                let mut share = ct.to_vec();
                share.extend(
                    bytes
                        .iter()
                        .zip(&template)
                        .zip(x)
                        .map(|((&byte, &old), &valid)| if byte == old { valid } else { byte }),
                );
                share.extend(bytes.get(template.len()..).unwrap_or_default());
                garbled.set(share != valid);
                share
            };
            let refused = connect(&share, [&ticket, &padding_length, &padding]).is_err();
            assert_eq!(refused, garbled.get());
        });
        hostile::hostile_inputs(&ticket, |bytes| {
            let connected = connect(&|share| share, [bytes, &padding_length, &padding]).is_ok();
            assert_eq!(connected, bytes.len() == ticket.len());
        });
        hostile::hostile_inputs(&padding_length, |bytes| {
            let connected = connect(&|share| share, [&ticket, bytes, &padding]).is_ok();
            assert_eq!(connected, bytes == padding_length);
        });
    }

    /// Records cut short, garbled or followed by junk end the read with an error or at the last
    /// whole one, with the headers masked as `random` masks them or not.
    #[test]
    fn hostile_records_are_errors() {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap();
        let key = b"test secret";
        let iv = [2u8; 16];
        for masked in [false, true] {
            let mut tx = Aead::new(b"ctx", key, true);
            let mut tc = masked.then(|| ctr(key, &iv));
            let mut wire = Vec::new();
            for payload in [&b"hello"[..], &[7; 300]] {
                let mut header = vec![23, 3, 3];
                header.extend(((payload.len() + 16) as u16).to_be_bytes());
                let mut body = payload.to_vec();
                tx.seal(&mut body, &header).unwrap();
                crypto::mask(&mut tc, &mut header);
                wire.extend(header);
                wire.extend(body);
            }
            let read = |wire: &[u8]| {
                runtime.block_on(async {
                    let (mut peer, conn) = tokio::io::duplex(1 << 16);
                    peer.write_all(wire).await.unwrap();
                    peer.shutdown().await.unwrap();
                    let rc = masked.then(|| ctr(key, &iv));
                    let mut conn = Encrypted::new(
                        conn,
                        key.to_vec(),
                        Aead::new(b"other", key, true),
                        Some(Aead::new(b"ctx", key, true)),
                        None,
                        rc,
                        None,
                    );
                    let mut data = Vec::new();
                    conn.read_to_end(&mut data).await.map(|_| data)
                })
            };
            let sent = [&b"hello"[..], &[7; 300]].concat();
            assert_eq!(read(&wire).unwrap(), sent, "masked={masked}");
            hostile::hostile_inputs(&wire, |bytes| {
                if let Ok(data) = read(bytes) {
                    assert!(wire.starts_with(bytes) && sent.starts_with(&data));
                }
            });
        }
    }

    #[tokio::test]
    async fn record_tamper_is_terminal() {
        for header in [false, true] {
            let (mut a, b) = tokio::io::duplex(1024);
            let key = b"test secret";
            let mut tx = Aead::new(b"ctx", key, true);
            let mut bytes = vec![23, 3, 3, 0, 21];
            let mut payload = b"hello".to_vec();
            tx.seal(&mut payload, &bytes).unwrap();
            bytes.extend(payload);
            bytes[if header { 3 } else { 6 }] ^= 1;
            a.write_all(&bytes).await.unwrap();
            a.shutdown().await.unwrap();
            let mut r = Encrypted::new(
                b,
                key.to_vec(),
                Aead::new(b"other", key, true),
                Some(Aead::new(b"ctx", key, true)),
                None,
                None,
                None,
            );
            let mut data = Vec::new();
            assert!(r.read_to_end(&mut data).await.is_err());
            assert!(data.is_empty());
            assert!(r.read_u8().await.is_err());
        }
    }
    #[tokio::test]
    async fn ticket_replay_and_expiry_are_rejected() {
        let secret = random::<32>();
        let ticket = random::<16>();
        let server = Server::new(&format!(
            "mlkem768x25519plus.native.60s.{}",
            B64.encode(secret)
        ))
        .unwrap()
        .unwrap();
        lock(&server.state.load().sessions).insert(
            ticket,
            Session {
                expires: Instant::now() + Duration::from_secs(60),
                pfs: vec![42; 64],
                seen: HashSet::new(),
            },
        );
        let hello = || {
            let iv = random::<16>();
            let (nfs, relay) = encapsulate(&config::public(&secret)).unwrap();
            let mut a = Aead::new(&iv, &nfs, true);
            let mut hello = iv.to_vec();
            hello.extend(relay);
            hello.extend(seal(&mut a, &32u16.to_be_bytes()).unwrap());
            hello.extend(seal(&mut a, &ticket).unwrap());
            hello
        };
        let accept = async |hello: &[u8]| {
            let (mut writer, reader) = tokio::io::duplex(4096);
            writer.write_all(hello).await.unwrap();
            server
                .accept(reader)
                .await
                .map(drop)
                .map_err(|error| error.to_string())
        };
        let first = hello();
        accept(&first).await.unwrap();
        assert_eq!(accept(&first).await.unwrap_err(), "0-RTT replay/limit");
        accept(&hello()).await.expect("the ticket is not used up");
        server
            .state
            .load()
            .sessions
            .lock()
            .unwrap()
            .get_mut(&ticket)
            .unwrap()
            .expires = Instant::now() - Duration::from_secs(1);
        assert_eq!(accept(&hello()).await.unwrap_err(), "expired ticket");
    }

    /// The same configuration keeps the tickets given out; another key drops them with the one
    /// they were made under, and what is no configuration changes nothing.
    #[tokio::test]
    async fn a_reload_changes_the_key_and_keeps_tickets_only_without_one() {
        let secrets = [random::<32>(), random::<32>()];
        let text = |secret: &[u8; 32]| {
            format!(
                "mlkem768x25519plus.native.60s.100-35-35.{}",
                B64.encode(secret)
            )
        };
        let server = Server::new(&text(&secrets[0])).unwrap().unwrap();
        let shake = async |secret: &[u8; 32]| {
            let client = Client::new(&format!(
                "mlkem768x25519plus.native.1rtt.100-35-35.{}",
                B64.encode(config::public(secret))
            ))
            .unwrap()
            .unwrap();
            let (near, far) = tokio::io::duplex(1 << 16);
            let (_, accepted) = tokio::join!(client.connect(near), server.accept(far));
            accepted.is_ok()
        };
        let tickets = || lock(&server.state.load().sessions).len();
        assert!(shake(&secrets[0]).await);
        server.reload(&text(&secrets[0])).unwrap();
        assert_eq!(tickets(), 1);
        for refused in ["none", "mlkem768x25519plus.native.60s.short"] {
            assert!(server.reload(refused).is_err(), "{refused}");
        }
        assert_eq!(tickets(), 1);
        server.reload(&text(&secrets[1])).unwrap();
        assert_eq!(tickets(), 0);
        assert!(!shake(&secrets[0]).await, "the key before the reload");
        assert!(shake(&secrets[1]).await);
    }
    /// Once all tickets together remember as many resumptions as they may, a fresh ticket is
    /// not resumed either.
    #[tokio::test]
    async fn resumptions_remembered_are_bounded_across_tickets() {
        let secret = random::<32>();
        let ticket = random::<16>();
        let server = Server::new(&format!(
            "mlkem768x25519plus.native.60s.{}",
            B64.encode(secret)
        ))
        .unwrap()
        .unwrap();
        {
            let state = server.state.load();
            let mut sessions = lock(&state.sessions);
            let expires = Instant::now() + Duration::from_secs(60);
            for index in 0..MAX_SEEN_ALL / MAX_SEEN {
                let mut seen = HashSet::with_capacity(MAX_SEEN);
                for n in 0..MAX_SEEN {
                    let mut entry = [0; 32];
                    entry[..8].copy_from_slice(&(n as u64).to_be_bytes());
                    seen.insert(entry);
                }
                sessions.insert(
                    (index as u128 + 1).to_be_bytes(),
                    Session {
                        expires,
                        pfs: vec![42; 64],
                        seen,
                    },
                );
            }
            sessions.insert(
                ticket,
                Session {
                    expires,
                    pfs: vec![42; 64],
                    seen: HashSet::new(),
                },
            );
        }
        let iv = random::<16>();
        let (nfs, relay) = encapsulate(&config::public(&secret)).unwrap();
        let mut a = Aead::new(&iv, &nfs, true);
        let mut hello = iv.to_vec();
        hello.extend(relay);
        hello.extend(seal(&mut a, &32u16.to_be_bytes()).unwrap());
        hello.extend(seal(&mut a, &ticket).unwrap());
        let (mut writer, reader) = tokio::io::duplex(4096);
        writer.write_all(&hello).await.unwrap();
        assert!(server.accept(reader).await.is_err());
    }
    #[tokio::test]
    async fn a_full_ticket_store_still_accepts_full_handshakes() {
        let secret = random::<32>();
        let server = Server::new(&format!(
            "mlkem768x25519plus.random.60s.{}",
            B64.encode(secret)
        ))
        .unwrap()
        .unwrap();
        let client = Client::new(&format!(
            "mlkem768x25519plus.random.0rtt.{}",
            B64.encode(config::public(&secret))
        ))
        .unwrap()
        .unwrap();
        let state = server.state.load();
        let expires = Instant::now() + Duration::from_secs(60);
        {
            let mut sessions = state.sessions.lock().unwrap();
            for index in 0..4096u128 {
                sessions.insert(
                    index.to_be_bytes(),
                    Session {
                        expires,
                        pfs: vec![42; 64],
                        seen: HashSet::new(),
                    },
                );
            }
        }

        // Both sides write their padded hello before they read: it has to fit in the pipe.
        let (client_io, server_io) = tokio::io::duplex(1 << 16);
        let (client_result, server_result) =
            tokio::join!(client.connect(client_io), server.accept(server_io));
        let mut client_io = client_result.unwrap();
        let mut server_io = server_result.unwrap();
        assert!(client.ticket.lock().unwrap().is_none());
        assert_eq!(state.sessions.lock().unwrap().len(), 4096);

        client_io.write_u8(42).await.unwrap();
        client_io.flush().await.unwrap();
        assert_eq!(server_io.read_u8().await.unwrap(), 42);
    }

    #[tokio::test]
    async fn rejected_resumption_invalidates_cached_ticket() {
        let secret = random::<32>();
        let client = Client::new(&format!(
            "mlkem768x25519plus.native.0rtt.{}",
            B64.encode(config::public(&secret))
        ))
        .unwrap()
        .unwrap();
        *lock(&client.ticket) = Some(Ticket {
            expires: Instant::now() + Duration::from_secs(60),
            pfs: vec![7; 64],
            ticket: [8; 16],
        });
        let (a, mut b) = tokio::io::duplex(4096);
        b.write_all(&[0; 21]).await.unwrap();
        let mut conn = client.connect(a).await.unwrap();
        assert!(conn.read_u8().await.is_err());
        assert!(lock(&client.ticket).is_none());
    }
    #[tokio::test]
    async fn modes_ciphers_resumption_and_relay_keys() {
        for mode in ["native", "xorpub", "random"] {
            for aes in [true, false] {
                for kem in [false, true] {
                    let key = if kem {
                        random::<64>().to_vec()
                    } else {
                        random::<32>().to_vec()
                    };
                    let key2 = random::<32>();
                    let client = Arc::new(
                        Client::with_cipher(
                            &format!(
                                "mlkem768x25519plus.{mode}.0rtt.100-35-35.{}.{}",
                                B64.encode(config::public(&key)),
                                B64.encode(config::public(&key2))
                            ),
                            aes,
                        )
                        .unwrap()
                        .unwrap(),
                    );
                    let server = Arc::new(
                        Server::new(&format!(
                            "mlkem768x25519plus.{mode}.60s.100-35-35.{}.{}",
                            B64.encode(&key),
                            B64.encode(key2)
                        ))
                        .unwrap()
                        .unwrap(),
                    );
                    for iteration in 0..2 {
                        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
                        let addr = listener.local_addr().unwrap();
                        let task_server = Arc::clone(&server);
                        let task = tokio::spawn(async move {
                            let (tcp, _) = listener.accept().await.unwrap();
                            let mut s = task_server.accept(tcp).await.unwrap();
                            let mut b = vec![0; 32769];
                            s.read_exact(&mut b).await.unwrap();
                            assert_eq!(b, vec![42; 32769]);
                            s.write_all(&b).await.unwrap();
                            s.shutdown().await.unwrap();
                        });
                        let mut s = client
                            .connect(tokio::net::TcpStream::connect(addr).await.unwrap())
                            .await
                            .unwrap();
                        s.write_all(&vec![42; 32769]).await.unwrap();
                        s.flush().await.unwrap();
                        let mut b = Vec::new();
                        s.read_to_end(&mut b).await.unwrap();
                        assert_eq!(
                            b,
                            vec![42; 32769],
                            "{mode} aes={aes} kem={kem} iteration={iteration}"
                        );
                        task.await.unwrap();
                        let state = server.state.load();
                        assert_eq!(
                            state
                                .sessions
                                .lock()
                                .unwrap()
                                .values()
                                .map(|s| s.seen.len())
                                .sum::<usize>(),
                            iteration
                        );
                    }
                }
            }
        }
    }
}
