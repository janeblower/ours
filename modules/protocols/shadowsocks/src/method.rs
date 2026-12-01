//! What a Shadowsocks method is: its ciphers, its key material and how a password becomes a key.
//!
//! Legacy AEAD takes a password of any text and stretches it with MD5; 2022 takes base64 PSKs,
//! one for a single-key server, or `server:user` for a multi-user one. The ciphers themselves and
//! both key derivations live in [`crate::crypto`].

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use ours_clock::Clock;
use sha2::{Digest, Sha256};

use std::cell::RefCell;
use std::rc::Rc;
use std::thread::LocalKey;

use crate::crypto::{self, Block, Cipher, Method as S2022Method};

/// The legacy AEAD methods, with their key and salt length. sing-box also has `aes-192-gcm`,
/// which `ring` lacks; see `docs/architecture/differences/protocols.md`.
pub const LEGACY: &[&str] = &[
    "aes-128-gcm",
    "aes-256-gcm",
    "chacha20-ietf-poly1305",
    "xchacha20-ietf-poly1305",
];

/// The 2022 methods, which the crate implements.
pub const METHODS_2022: &[&str] = &[
    "2022-blake3-aes-128-gcm",
    "2022-blake3-aes-256-gcm",
    "2022-blake3-chacha20-poly1305",
];

/// Legacy chunks are capped at 16 KiB - 1, as `sing-shadowsocks`' `MaxPacketSize`.
pub const LEGACY_MAX_PAYLOAD: usize = 16 * 1024 - 1;

/// 2022 chunks are capped by their two-byte length.
pub const MAX_PAYLOAD_2022: usize = 0xffff;

/// A 2022 datagram names its key by PSK and session id, and a flow sends many under one: a few
/// recent keys per thread spare each packet the BLAKE3 derivation and the AES key schedule.
type KeyCache<T> = RefCell<Vec<(S2022Method, u64, Vec<u8>, Rc<T>)>>;

const KEY_CACHE: usize = 16;

thread_local! {
    static UDP_CIPHERS: KeyCache<Cipher> = const { RefCell::new(Vec::new()) };
    static UDP_BLOCKS: KeyCache<Block> = const { RefCell::new(Vec::new()) };
}

fn cached<T>(
    cache: &'static LocalKey<KeyCache<T>>,
    (method, id, psk): (S2022Method, u64, &[u8]),
    make: impl FnOnce() -> Option<T>,
) -> Option<Rc<T>> {
    cache.with(|cache| {
        let mut cache = cache.borrow_mut();
        if let Some(index) = cache
            .iter()
            .position(|(m, i, k, _)| *m == method && *i == id && k.as_slice() == psk)
        {
            cache[..=index].rotate_right(1);
            return Some(Rc::clone(&cache[0].3));
        }
        let value = Rc::new(make()?);
        cache.truncate(KEY_CACHE - 1);
        cache.insert(0, (method, id, psk.to_vec(), Rc::clone(&value)));
        Some(value)
    })
}

#[derive(Clone)]
pub enum Method {
    Legacy {
        name: &'static str,
        key: Vec<u8>,
        salt_len: usize,
    },
    S2022 {
        method: S2022Method,
        psks: Vec<Vec<u8>>,
        /// The time headers carry and are checked against: the instance's.
        clock: Clock,
    },
}

impl Method {
    /// Parses a method and its password. `multi_server` marks a server configured for users,
    /// which only the AES 2022 methods support.
    pub fn parse(name: &str, password: &str) -> Result<Method, String> {
        if let Some(legacy) = LEGACY.iter().find(|method| **method == name) {
            if password.is_empty() {
                return Err("missing password".to_string());
            }
            let salt_len = legacy_salt_len(legacy);
            let key = crypto::evp_bytes_to_key(password.as_bytes(), salt_len);
            return Ok(Method::Legacy {
                name: legacy,
                key,
                salt_len,
            });
        }
        let method = match name {
            "2022-blake3-aes-128-gcm" => S2022Method::Aes128,
            "2022-blake3-aes-256-gcm" => S2022Method::Aes256,
            "2022-blake3-chacha20-poly1305" => S2022Method::ChaCha,
            "" => return Err("`method` is required".to_string()),
            "aes-192-gcm" => {
                return Err(
                    "unsupported method: aes-192-gcm (use aes-128-gcm, aes-256-gcm or a 2022 method)"
                        .to_string(),
                );
            }
            other => return Err(format!("unsupported method: {other}")),
        };
        if password.is_empty() {
            return Err("`password` is required".to_string());
        }
        let key_len = method.key_len();
        let mut psks = Vec::new();
        for part in password.split(':') {
            let psk = STANDARD.decode(part).map_err(|_| format!("password: a {name} key is {key_len} bytes in base64, as `ours generate rand {key_len} --base64` gives"))?;
            psks.push(normalize_psk(&psk, key_len)?);
        }
        if method == S2022Method::ChaCha && psks.len() > 1 {
            // sing-shadowsocks refuses a chacha method with more than one PSK.
            return Err("2022-blake3-chacha20-poly1305: a single PSK only".to_string());
        }
        Ok(Method::S2022 {
            method,
            psks,
            clock: Clock::default(),
        })
    }

    /// The same method, reading the time from `clock`.
    pub fn with_clock(self, clock: Clock) -> Method {
        match self {
            Method::S2022 { method, psks, .. } => Method::S2022 {
                method,
                psks,
                clock,
            },
            legacy => legacy,
        }
    }

    /// The time the method reads: the instance's for a 2022 method, the system's otherwise.
    pub fn clock(&self) -> Clock {
        match self {
            Method::S2022 { clock, .. } => clock.clone(),
            Method::Legacy { .. } => Clock::default(),
        }
    }

    /// Seconds since the epoch, which a 2022 header carries: by the `ntp` service's time, as
    /// the peer's 30-second window is checked against it.
    pub fn timestamp(&self) -> u64 {
        match self {
            Method::S2022 { clock, .. } => clock.unix_seconds(),
            Method::Legacy { .. } => Clock::default().unix_seconds(),
        }
    }

    pub fn is_2022(&self) -> bool {
        matches!(self, Method::S2022 { .. })
    }

    pub fn salt_len(&self) -> usize {
        match self {
            Method::Legacy { salt_len, .. } => *salt_len,
            Method::S2022 { method, .. } => method.key_len(),
        }
    }

    pub fn max_payload(&self) -> usize {
        match self {
            Method::Legacy { .. } => LEGACY_MAX_PAYLOAD,
            Method::S2022 { .. } => MAX_PAYLOAD_2022,
        }
    }

    /// The nonce each chunk's cipher takes.
    pub fn nonce_len(&self) -> usize {
        match self {
            Method::Legacy { name, .. } if name.starts_with('x') => crypto::XNONCE_LEN,
            _ => crypto::NONCE_LEN,
        }
    }

    /// The cipher of a stream direction, for `psk` (the last of a 2022 password; unused by legacy)
    /// and the salt that direction started with.
    pub fn stream_cipher(&self, psk: &[u8], salt: &[u8]) -> Cipher {
        match self {
            Method::Legacy {
                name,
                key,
                salt_len,
            } => {
                let session = crypto::legacy_session_key(key, salt, *salt_len);
                legacy_cipher(name, &session)
            }
            Method::S2022 { method, psks, .. } => {
                let psk = if psk.is_empty() {
                    psks.last().map(Vec::as_slice).unwrap_or_default()
                } else {
                    psk
                };
                method.cipher(&crypto::session_subkey(psk, salt, method.key_len()))
            }
        }
    }

    /// The UDP cipher of a 2022 method's session id, where the cipher is keyed from the id alone.
    pub fn udp_cipher(&self, psk: &[u8], session_id: u64) -> Option<Rc<Cipher>> {
        let Method::S2022 { method, .. } = self else {
            return None;
        };
        let method = *method;
        let id = if method == S2022Method::ChaCha {
            0
        } else {
            session_id
        };
        cached(&UDP_CIPHERS, (method, id, psk), || {
            if method == S2022Method::ChaCha {
                // The chacha method seals with the PSK itself and a random 24-byte prefix as the
                // XChaCha nonce, so the session id names no subkey: every packet opens with the PSK.
                return Some(Cipher::XChaCha(Box::new(psk.try_into().ok()?)));
            }
            Some(method.cipher(&crypto::session_subkey(
                psk,
                &session_id.to_be_bytes(),
                method.key_len(),
            )))
        })
    }

    /// The block the AES 2022 UDP header is encrypted with, from a PSK.
    pub fn udp_block(&self, psk: &[u8]) -> Option<Rc<Block>> {
        let Method::S2022 { method, .. } = self else {
            return None;
        };
        cached(&UDP_BLOCKS, (*method, 0, psk), || Block::new(*method, psk))
    }

    /// The 2022 method, for the identity and session derivations.
    pub fn method_2022(&self) -> Option<S2022Method> {
        match self {
            Method::S2022 { method, .. } => Some(*method),
            Method::Legacy { .. } => None,
        }
    }

    /// The PSKs a client sends with: the last is the session key, the ones before it are identities.
    pub fn psks(&self) -> &[Vec<u8>] {
        match self {
            Method::S2022 { psks, .. } => psks,
            Method::Legacy { .. } => &[],
        }
    }

    /// The PSK a client seals its session with.
    pub fn client_psk(&self) -> &[u8] {
        match self {
            Method::S2022 { psks, .. } => psks.last().map(Vec::as_slice).unwrap_or_default(),
            Method::Legacy { .. } => &[],
        }
    }
}

fn legacy_salt_len(name: &str) -> usize {
    match name {
        "aes-128-gcm" => 16,
        "aes-256-gcm" => 32,
        "chacha20-ietf-poly1305" => 32,
        "xchacha20-ietf-poly1305" => 32,
        _ => unreachable!("only the listed methods reach here"),
    }
}

/// A legacy AEAD cipher over a session key.
pub fn legacy_cipher(name: &str, key: &[u8]) -> Cipher {
    match name {
        "aes-128-gcm" => Cipher::ring(&ring::aead::AES_128_GCM, key),
        "aes-256-gcm" => Cipher::ring(&ring::aead::AES_256_GCM, key),
        "chacha20-ietf-poly1305" => Cipher::ring(&ring::aead::CHACHA20_POLY1305, key),
        "xchacha20-ietf-poly1305" => {
            Cipher::XChaCha(Box::new(key.try_into().expect("a 32-byte key")))
        }
        _ => unreachable!("only the listed methods reach here"),
    }
}

/// Decodes a base64 PSK, for callers that hold one on its own.
pub fn base64_psk(text: &str) -> Result<Vec<u8>, String> {
    STANDARD
        .decode(text)
        .map_err(|error| format!("password: not base64: {error}"))
}

/// A PSK of the wrong length: short ones are refused, long ones are hashed down as sing-box does.
pub fn normalize_psk(psk: &[u8], key_len: usize) -> Result<Vec<u8>, String> {
    match psk.len() {
        len if len == key_len => Ok(psk.to_vec()),
        len if len < key_len => Err(format!(
            "password: the key is {len} bytes, the method takes {key_len}, as `ours generate rand {key_len} --base64` gives"
        )),
        _ => Ok(Sha256::digest(psk)[..key_len].to_vec()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_legacy_password_is_stretched_with_md5() {
        let method = Method::parse("aes-128-gcm", "password").unwrap();
        let Method::Legacy { key, salt_len, .. } = &method else {
            panic!()
        };
        assert_eq!(*salt_len, 16);
        assert_eq!(key, &crypto::evp_bytes_to_key(b"password", 16));
        assert_eq!(method.max_payload(), LEGACY_MAX_PAYLOAD);
        assert_eq!(method.nonce_len(), 12);
    }

    #[test]
    fn xchacha_takes_a_24_byte_nonce() {
        let method = Method::parse("xchacha20-ietf-poly1305", "password").unwrap();
        assert_eq!(method.nonce_len(), 24);
        assert_eq!(method.salt_len(), 32);
    }

    #[test]
    fn an_empty_password_is_an_error() {
        assert_eq!(
            Method::parse("aes-256-gcm", "").err().unwrap(),
            "missing password"
        );
        assert_eq!(
            Method::parse("2022-blake3-aes-128-gcm", "").err().unwrap(),
            "`password` is required"
        );
    }

    #[test]
    fn a_2022_password_is_base64_psks() {
        let one = STANDARD.encode([1u8; 16]);
        let two = STANDARD.encode([2u8; 16]);
        let method = Method::parse("2022-blake3-aes-128-gcm", &format!("{one}:{two}")).unwrap();
        assert_eq!(method.psks(), &[vec![1u8; 16], vec![2u8; 16]]);
        assert_eq!(method.client_psk(), &[2u8; 16]);
        assert_eq!(method.salt_len(), 16);
        assert!(method.is_2022());
        assert_eq!(method.max_payload(), MAX_PAYLOAD_2022);
    }

    #[test]
    fn a_psk_of_the_wrong_length_is_refused_or_hashed() {
        assert!(Method::parse("2022-blake3-aes-256-gcm", &STANDARD.encode([1u8; 16])).is_err());
        let long = Method::parse("2022-blake3-aes-128-gcm", &STANDARD.encode([1u8; 40])).unwrap();
        assert_eq!(long.client_psk(), &Sha256::digest([1u8; 40])[..16]);
    }

    #[test]
    fn chacha_2022_takes_one_psk_only() {
        let one = STANDARD.encode([1u8; 32]);
        let two = STANDARD.encode([2u8; 32]);
        assert!(Method::parse("2022-blake3-chacha20-poly1305", &one).is_ok());
        assert!(Method::parse("2022-blake3-chacha20-poly1305", &format!("{one}:{two}")).is_err());
    }

    #[test]
    fn an_unknown_method_names_itself() {
        assert_eq!(
            Method::parse("rc4-md5", "x").err().unwrap(),
            "unsupported method: rc4-md5"
        );
        assert!(
            Method::parse("aes-192-gcm", "x")
                .err()
                .unwrap()
                .contains("aes-256-gcm")
        );
    }
}
