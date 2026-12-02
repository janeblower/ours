//! The ciphers, key derivation and framing both Shadowsocks families share.
//!
//! Legacy AEAD derives its session key with HKDF-SHA1 from a password stretched with MD5; 2022
//! derives it with BLAKE3 from a base64 PSK. Both then frame a stream the same way: a two-byte
//! length chunk and a payload chunk, each sealed with a nonce that counts up in little-endian.

use std::io;

use aes::cipher::KeyInit;
use aes::{Aes128, Aes256};
use hkdf::Hkdf;
use md5::{Digest, Md5};
use sha1::Sha1;

/// The AEAD tag every chunk carries.
pub const TAG: usize = 16;

/// The largest payload one chunk carries: its length is two bytes.
pub const MAX_PAYLOAD: usize = 0xffff;

/// The fixed request header of 2022: type, timestamp, variable header length.
pub const REQUEST_FIXED: usize = 1 + 8 + 2;

/// The AES block the 2022 UDP header and identity headers are made of.
pub const BLOCK: usize = 16;

const LENGTH: usize = 2;

pub const NONCE_LEN: usize = 12;
pub const XNONCE_LEN: usize = 24;

/// The two 2022 key-derivation contexts, as sing-shadowsocks spells them.
pub const SESSION: &str = "shadowsocks 2022 session subkey";
pub const IDENTITY: &str = "shadowsocks 2022 identity subkey";

/// What a chunk is sealed with.
///
/// AES-GCM and ChaCha20-Poly1305 are `ring`'s: on a CPU with AES and carry-less multiply its
/// AES-GCM is several times the throughput of `aes-gcm`'s, which a stream of chunks pays for.
/// XChaCha is `ring`'s
/// ChaCha20-Poly1305 under an HChaCha20 subkey (see [`xchacha`]); it holds the key it derives from.
pub enum Cipher {
    Ring(Box<ring::aead::LessSafeKey>),
    XChaCha(Box<[u8; 32]>),
}

impl Clone for Cipher {
    fn clone(&self) -> Cipher {
        match self {
            Cipher::Ring(key) => Cipher::Ring(key.clone()),
            Cipher::XChaCha(key) => Cipher::XChaCha(key.clone()),
        }
    }
}

impl Cipher {
    /// The `ring` key of a 128- or 256-bit AES-GCM method.
    pub fn ring(algorithm: &'static ring::aead::Algorithm, key: &[u8]) -> Cipher {
        let key =
            ring::aead::UnboundKey::new(algorithm, key).expect("a key of the method's length");
        Cipher::Ring(Box::new(ring::aead::LessSafeKey::new(key)))
    }
}

/// XChaCha20-Poly1305 of `key` and a 24-byte `nonce` as ChaCha20-Poly1305: keyed with the
/// HChaCha20 of the nonce's first sixteen bytes, with its last eight as the nonce. `ring` seals
/// in assembly; RustCrypto's chacha20poly1305 in release builds XORs a byte at a time.
fn xchacha(key: &[u8; 32], nonce: &[u8]) -> (ring::aead::LessSafeKey, ring::aead::Nonce) {
    let (prefix, suffix) = nonce.split_at(16);
    let prefix: [u8; 16] = prefix.try_into().expect("a 192-bit nonce");
    let subkey = chacha20::hchacha::<chacha20::R20>(&(*key).into(), &prefix.into());
    let subkey = ring::aead::UnboundKey::new(&ring::aead::CHACHA20_POLY1305, &subkey)
        .expect("a 256-bit key");
    let mut short = [0u8; NONCE_LEN];
    short[4..].copy_from_slice(suffix);
    (
        ring::aead::LessSafeKey::new(subkey),
        ring::aead::Nonce::assume_unique_for_key(short),
    )
}

impl Cipher {
    pub fn nonce_len(&self) -> usize {
        match self {
            Cipher::XChaCha(_) => XNONCE_LEN,
            _ => NONCE_LEN,
        }
    }

    /// Seals `data`, appending the tag.
    pub fn seal(&self, nonce: &[u8], data: &[u8]) -> Vec<u8> {
        let mut out = Vec::with_capacity(data.len() + TAG);
        self.seal_into(nonce, &mut out, data);
        out
    }

    /// Seals `data` onto the end of `out`, the tag after it.
    pub fn seal_into(&self, nonce: &[u8], out: &mut Vec<u8>, data: &[u8]) {
        let start = out.len();
        out.extend_from_slice(data);
        let tag = self.seal_in_place(nonce, &mut out[start..]);
        out.extend_from_slice(tag.as_ref());
    }

    /// Seals `data` where it lies and returns its tag.
    pub fn seal_in_place(&self, nonce: &[u8], data: &mut [u8]) -> ring::aead::Tag {
        match self {
            Cipher::Ring(key) => key
                .seal_in_place_separate_tag(ring_nonce(nonce), ring::aead::Aad::empty(), data)
                .expect("a chunk fits"),
            Cipher::XChaCha(key) => {
                let (key, nonce) = xchacha(key, nonce);
                key.seal_in_place_separate_tag(nonce, ring::aead::Aad::empty(), data)
                    .expect("a chunk fits")
            }
        }
    }

    /// Opens `data` into its plaintext, without the tag; `None` when it does not verify.
    pub fn open(&self, nonce: &[u8], data: &[u8]) -> Option<Vec<u8>> {
        let mut out = data.to_vec();
        if !self.open_in_place(nonce, &mut out) {
            return None;
        }
        out.truncate(out.len() - TAG);
        Some(out)
    }

    /// Opens `data`, tag included, where it lies: the plaintext is all but the last [`TAG`] bytes.
    pub fn open_in_place(&self, nonce: &[u8], data: &mut [u8]) -> bool {
        if data.len() < TAG {
            return false;
        }
        match self {
            Cipher::Ring(key) => key
                .open_in_place(ring_nonce(nonce), ring::aead::Aad::empty(), data)
                .is_ok(),
            Cipher::XChaCha(key) => {
                let (key, nonce) = xchacha(key, nonce);
                key.open_in_place(nonce, ring::aead::Aad::empty(), data)
                    .is_ok()
            }
        }
    }
}

fn ring_nonce(nonce: &[u8]) -> ring::aead::Nonce {
    let bytes: [u8; NONCE_LEN] = nonce.try_into().expect("a 96-bit nonce");
    ring::aead::Nonce::assume_unique_for_key(bytes)
}

/// The legacy AEAD key: OpenSSL's `EVP_BytesToKey` with MD5 and no salt, as `shadowsocks.Key`.
pub fn evp_bytes_to_key(password: &[u8], key_len: usize) -> Vec<u8> {
    let mut key = Vec::with_capacity(key_len + 16);
    let mut previous = [0u8; 16];
    let mut first = true;
    while key.len() < key_len {
        let mut hasher = Md5::new();
        if !first {
            Digest::update(&mut hasher, previous);
        }
        Digest::update(&mut hasher, password);
        previous = hasher.finalize().into();
        key.extend_from_slice(&previous);
        first = false;
    }
    key.truncate(key_len);
    key
}

/// The legacy AEAD session key: HKDF-SHA1 with the salt and the `ss-subkey` info.
pub fn legacy_session_key(key: &[u8], salt: &[u8], key_len: usize) -> Vec<u8> {
    let hkdf = Hkdf::<Sha1>::new(Some(salt), key);
    let mut out = vec![0u8; key_len];
    hkdf.expand(b"ss-subkey", &mut out)
        .expect("a subkey fits in one block");
    out
}

/// The 2022 session key: BLAKE3 key derivation over PSK and salt.
pub fn session_subkey(psk: &[u8], salt: &[u8], key_len: usize) -> Vec<u8> {
    derive_key(SESSION, psk, salt, key_len)
}

/// The 2022 identity key, which encrypts the hash that names the next user.
pub fn identity_subkey(psk: &[u8], salt: &[u8], key_len: usize) -> Vec<u8> {
    derive_key(IDENTITY, psk, salt, key_len)
}

/// BLAKE3 key derivation over PSK and salt, as `blake3.DeriveKey` in Go.
pub fn derive_key(context: &str, psk: &[u8], salt: &[u8], len: usize) -> Vec<u8> {
    let mut hasher = blake3::Hasher::new_derive_key(context);
    hasher.update(psk);
    hasher.update(salt);
    let mut out = vec![0u8; len];
    hasher.finalize_xof().fill(&mut out);
    out
}

/// The first 16 bytes of the BLAKE3 hash of a PSK: the identity header's plaintext.
pub fn psk_hash(psk: &[u8]) -> [u8; BLOCK] {
    let hash = blake3::hash(psk);
    let mut out = [0u8; BLOCK];
    out.copy_from_slice(&hash.as_bytes()[..BLOCK]);
    out
}

/// The 2022 methods, which differ in key length and cipher.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Method {
    Aes128,
    Aes256,
    ChaCha,
}

impl Method {
    pub fn key_len(self) -> usize {
        match self {
            Method::Aes128 => 16,
            Method::Aes256 | Method::ChaCha => 32,
        }
    }

    /// The cipher a session key of this method is sealed with.
    pub fn cipher(self, key: &[u8]) -> Cipher {
        match self {
            Method::Aes128 => Cipher::ring(&ring::aead::AES_128_GCM, key),
            Method::Aes256 => Cipher::ring(&ring::aead::AES_256_GCM, key),
            Method::ChaCha => Cipher::ring(&ring::aead::CHACHA20_POLY1305, key),
        }
    }
}

/// AES as a block cipher, for the 2022 UDP identity headers. The chacha method has no block form.
#[derive(Clone)]
pub enum Block {
    Aes128(Box<Aes128>),
    Aes256(Box<Aes256>),
}

impl Block {
    pub fn new(method: Method, key: &[u8]) -> Option<Block> {
        Some(match method {
            Method::Aes128 => Block::Aes128(Box::new(Aes128::new_from_slice(key).ok()?)),
            Method::Aes256 => Block::Aes256(Box::new(Aes256::new_from_slice(key).ok()?)),
            Method::ChaCha => return None,
        })
    }

    pub fn encrypt(&self, block: &mut [u8; BLOCK]) {
        use aes::cipher::BlockCipherEncrypt;
        match self {
            Block::Aes128(cipher) => cipher.encrypt_block(block.into()),
            Block::Aes256(cipher) => cipher.encrypt_block(block.into()),
        }
    }

    pub fn decrypt(&self, block: &mut [u8; BLOCK]) {
        use aes::cipher::BlockCipherDecrypt;
        match self {
            Block::Aes128(cipher) => cipher.decrypt_block(block.into()),
            Block::Aes256(cipher) => cipher.decrypt_block(block.into()),
        }
    }
}

/// A nonce counter that only ever goes up, little-endian, as both senders do it.
#[derive(Clone, Copy)]
pub struct Nonce {
    bytes: [u8; XNONCE_LEN],
    len: usize,
}

impl Nonce {
    pub fn new(len: usize) -> Nonce {
        Nonce {
            bytes: [0; XNONCE_LEN],
            len,
        }
    }

    pub fn as_slice(&self) -> &[u8] {
        &self.bytes[..self.len]
    }

    pub fn increase(&mut self) {
        for byte in &mut self.bytes[..self.len] {
            *byte = byte.wrapping_add(1);
            if *byte != 0 {
                return;
            }
        }
    }
}

/// Seals a chunk onto `out`: the length chunk, then the payload chunk and its tag.
pub fn seal_chunk_into(cipher: &Cipher, nonce: &mut Nonce, out: &mut Vec<u8>, data: &[u8]) {
    debug_assert!(data.len() <= MAX_PAYLOAD);
    cipher.seal_into(nonce.as_slice(), out, &(data.len() as u16).to_be_bytes());
    nonce.increase();
    cipher.seal_into(nonce.as_slice(), out, data);
    nonce.increase();
}

/// The room a chunk of `len` payload bytes takes sealed.
pub const fn sealed_len(len: usize) -> usize {
    LENGTH + TAG + len + TAG
}

/// Seals a chunk where it lies: `chunk` is [`sealed_len`] of its payload long, with the payload
/// after room for the length chunk and room for its tag at the end.
pub fn seal_chunk_in_place(cipher: &Cipher, nonce: &mut Nonce, chunk: &mut [u8]) {
    let len = chunk.len() - sealed_len(0);
    debug_assert!(len <= MAX_PAYLOAD);
    let (length, rest) = chunk.split_at_mut(LENGTH + TAG);
    let (length, length_tag) = length.split_at_mut(LENGTH);
    length.copy_from_slice(&(len as u16).to_be_bytes());
    length_tag.copy_from_slice(cipher.seal_in_place(nonce.as_slice(), length).as_ref());
    nonce.increase();
    let (payload, tag) = rest.split_at_mut(len);
    tag.copy_from_slice(cipher.seal_in_place(nonce.as_slice(), payload).as_ref());
    nonce.increase();
}

/// Opens the length chunk and returns the payload length it carries.
pub fn open_length(cipher: &Cipher, nonce: &mut Nonce, length_chunk: &[u8]) -> io::Result<usize> {
    let mut chunk = length_chunk.to_vec();
    open_length_in_place(cipher, nonce, &mut chunk)
}

/// Opens the length chunk where it lies, with its tag, and returns the payload length.
pub fn open_length_in_place(
    cipher: &Cipher,
    nonce: &mut Nonce,
    chunk: &mut [u8],
) -> io::Result<usize> {
    if chunk.len() != LENGTH + TAG || !cipher.open_in_place(nonce.as_slice(), chunk) {
        return Err(bad_chunk());
    }
    nonce.increase();
    Ok(u16::from_be_bytes([chunk[0], chunk[1]]) as usize)
}

/// Opens the payload chunk.
pub fn open_payload(cipher: &Cipher, nonce: &mut Nonce, payload: &[u8]) -> io::Result<Vec<u8>> {
    let mut chunk = payload.to_vec();
    let len = open_payload_in_place(cipher, nonce, &mut chunk)?;
    chunk.truncate(len);
    Ok(chunk)
}

/// Opens the payload chunk where it lies, with its tag, and returns the plaintext length: the
/// plaintext is the front of the slice afterwards.
pub fn open_payload_in_place(
    cipher: &Cipher,
    nonce: &mut Nonce,
    chunk: &mut [u8],
) -> io::Result<usize> {
    if chunk.len() < TAG || !cipher.open_in_place(nonce.as_slice(), chunk) {
        return Err(bad_chunk());
    }
    nonce.increase();
    Ok(chunk.len() - TAG)
}

pub fn bad_chunk() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, "bad shadowsocks chunk")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|byte| format!("{byte:02x}")).collect()
    }

    /// `EVP_BytesToKey(MD5, no salt)`, the keys OpenSSL and sing-box's `shadowsocks.Key` produce.
    #[test]
    fn evp_bytes_to_key_matches_openssl() {
        assert_eq!(
            hex(&evp_bytes_to_key(b"password", 16)),
            "5f4dcc3b5aa765d61d8327deb882cf99"
        );
        assert_eq!(
            hex(&evp_bytes_to_key(b"password", 24)),
            "5f4dcc3b5aa765d61d8327deb882cf992b95990a9151374a"
        );
        assert_eq!(
            hex(&evp_bytes_to_key(b"password", 32)),
            "5f4dcc3b5aa765d61d8327deb882cf992b95990a9151374abd8ff8c5a7a0fe08"
        );
    }

    #[test]
    fn the_first_evp_block_is_the_md5_of_the_password() {
        use md5::Digest;
        let md5 = Md5::digest(b"password");
        assert_eq!(&evp_bytes_to_key(b"password", 16)[..], &md5[..]);
    }

    #[test]
    fn an_evp_key_is_a_prefix_of_the_longer_one() {
        let full = evp_bytes_to_key(b"hunter2", 48);
        for len in [16, 24, 32] {
            assert_eq!(evp_bytes_to_key(b"hunter2", len), full[..len]);
        }
    }

    #[test]
    fn a_legacy_session_key_is_hkdf_sha1_with_the_ss_subkey_info() {
        use hkdf::Hkdf;
        let key = evp_bytes_to_key(b"password", 16);
        let salt = [0x11u8; 16];
        let derived = legacy_session_key(&key, &salt, 16);
        let hkdf = Hkdf::<Sha1>::new(Some(&salt), &key);
        let mut expected = [0u8; 16];
        hkdf.expand(b"ss-subkey", &mut expected).unwrap();
        assert_eq!(derived, expected);
        assert_ne!(derived, key);
    }

    /// The vector `blake3.DeriveKey` in Go gives for the same context, which sing-shadowsocks
    /// uses, so the port matches the reference rather than only itself.
    #[test]
    fn blake3_derive_key_matches_go() {
        let key = derive_key("BLAKE3 2019-12-27 16:27:52 test", b"", b"", 32);
        assert_eq!(
            hex(&key),
            "d7b0c17b74780eca937ab64675b6796348ac7d529e47966a335d72dac2f453c9"
        );
    }

    /// `shadowaead_2022.SessionKey` and `DeriveIdentitySubKey`, printed by a Go program run
    /// against sing-shadowsocks: PSK of 16 bytes of 7, salt of 16 bytes of 9.
    #[test]
    fn a_2022_session_key_matches_sing_shadowsocks() {
        assert_eq!(
            hex(&session_subkey(&[7u8; 16], &[9u8; 16], 16)),
            "059194f5305c930ac62ec4aa3fbaaa83"
        );
        assert_eq!(
            hex(&session_subkey(&[3u8; 32], &[9u8; 16], 32)),
            "f1550bccfbe39a5236d766a413d30213a10eedb03af6c7433f4a949be7622692"
        );
        assert_eq!(
            hex(&identity_subkey(&[7u8; 16], &[9u8; 16], 16)),
            "e3a4f4c188eefac1857120af7eb90b0d"
        );
        assert_eq!(
            hex(&psk_hash(&[7u8; 16])),
            "591207b6b8ec343c2961e3eccdf4f0e9"
        );
    }

    #[test]
    fn a_2022_subkey_names_its_context_psk_and_salt() {
        let psk = [7u8; 16];
        let salt = [9u8; 16];
        let key = session_subkey(&psk, &salt, 16);
        assert_eq!(key.len(), 16);
        assert_eq!(key, session_subkey(&psk, &salt, 16));
        assert_ne!(key, session_subkey(&psk, &[8u8; 16], 16));
        assert_ne!(key, session_subkey(&[6u8; 16], &salt, 16));
        assert_ne!(key, identity_subkey(&psk, &salt, 16));
    }

    #[test]
    fn psk_hash_is_the_first_half_of_the_blake3_hash() {
        let psk = [1u8; 16];
        let expected = blake3::hash(&psk);
        assert_eq!(&psk_hash(&psk)[..], &expected.as_bytes()[..16]);
    }

    #[test]
    fn a_chunk_round_trips_and_advances_both_nonces_alike() {
        for (method, key) in [
            (Method::Aes128, vec![3u8; 16]),
            (Method::Aes256, vec![3u8; 32]),
            (Method::ChaCha, vec![3u8; 32]),
        ] {
            let cipher = method.cipher(&key);
            let mut seal = Nonce::new(cipher.nonce_len());
            let mut open = seal;
            let data = b"the quick brown fox";
            let mut chunk = Vec::new();
            seal_chunk_into(&cipher, &mut seal, &mut chunk, data);
            assert_eq!(chunk.len(), data.len() + LENGTH + 2 * TAG);
            assert_eq!(
                open_length(&cipher, &mut open, &chunk[..LENGTH + TAG]).unwrap(),
                data.len()
            );
            assert_eq!(
                open_payload(&cipher, &mut open, &chunk[LENGTH + TAG..]).unwrap(),
                data
            );
            assert_eq!(seal.as_slice(), open.as_slice(), "four increments each way");
        }
    }

    /// draft-irtf-cfrg-xchacha-03, A.3.1.
    #[test]
    fn xchacha_matches_the_draft_vector() {
        let unhex = |text: &str| -> Vec<u8> {
            (0..text.len())
                .step_by(2)
                .map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap())
                .collect()
        };
        let key: [u8; 32] = std::array::from_fn(|i| 0x80 + i as u8);
        let nonce: [u8; XNONCE_LEN] = std::array::from_fn(|i| 0x40 + i as u8);
        let aad = unhex("50515253c0c1c2c3c4c5c6c7");
        let plain = b"Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.";
        let (sealer, short) = xchacha(&key, &nonce);
        let mut data = plain.to_vec();
        let tag = sealer
            .seal_in_place_separate_tag(short, ring::aead::Aad::from(&aad), &mut data)
            .unwrap();
        assert_eq!(
            hex(&data),
            "bd6d179d3e83d43b9576579493c0e939572a1700252bfaccbed2902c21396cbb731c7f1b0b4aa6440bf3a82f4eda7e39ae64c6708c54c216cb96b72e1213b4522f8c9ba40db5d945b11b69b982c1bb9e3f3fac2bc369488f76b2383565d3fff921f9664c97637da9768812f615c68b13b52e"
        );
        assert_eq!(hex(tag.as_ref()), "c0875924c1c7987947deafd8780acf49");
        let cipher = Cipher::XChaCha(Box::new(key));
        let sealed = cipher.seal(&nonce, plain);
        assert_eq!(cipher.open(&nonce, &sealed).as_deref(), Some(&plain[..]));
    }

    #[test]
    fn a_tampered_chunk_does_not_open() {
        let cipher = Method::Aes128.cipher(&[3u8; 16]);
        let mut seal = Nonce::new(NONCE_LEN);
        let mut chunk = Vec::new();
        seal_chunk_into(&cipher, &mut seal, &mut chunk, b"payload");
        chunk[0] ^= 1;
        let mut open = Nonce::new(NONCE_LEN);
        let error = open_length(&cipher, &mut open, &chunk[..LENGTH + TAG]).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
    }

    #[test]
    fn a_nonce_is_a_little_endian_counter_that_carries() {
        let mut nonce = Nonce::new(NONCE_LEN);
        nonce.increase();
        assert_eq!(nonce.as_slice()[0], 1);
        assert_eq!(nonce.as_slice()[1], 0);
        let mut full = Nonce {
            bytes: [0xff; XNONCE_LEN],
            len: NONCE_LEN,
        };
        full.increase();
        assert_eq!(full.as_slice(), &[0u8; NONCE_LEN]);
    }

    #[test]
    fn a_chunk_opens_in_place_like_a_copy() {
        let cipher = Method::Aes256.cipher(&[3u8; 32]);
        let mut seal = Nonce::new(NONCE_LEN);
        let mut chunk = Vec::new();
        seal_chunk_into(&cipher, &mut seal, &mut chunk, b"in place");
        let mut open = Nonce::new(NONCE_LEN);
        assert_eq!(
            open_length(&cipher, &mut open, &chunk[..LENGTH + TAG]).unwrap(),
            8
        );
        let mut in_place = chunk.clone();
        let len = open_payload_in_place(&cipher, &mut open, &mut in_place[LENGTH + TAG..]).unwrap();
        assert_eq!(&in_place[LENGTH + TAG..LENGTH + TAG + len], b"in place");
        assert_eq!(open.as_slice(), seal.as_slice());
        // The same chunk opens the allocating way, with the same nonce steps.
        let mut copy = Nonce::new(NONCE_LEN);
        assert_eq!(
            open_length(&cipher, &mut copy, &chunk[..LENGTH + TAG]).unwrap(),
            8
        );
        assert_eq!(
            open_payload(&cipher, &mut copy, &chunk[LENGTH + TAG..]).unwrap(),
            b"in place"
        );
        assert_eq!(copy.as_slice(), seal.as_slice());
        // A damaged chunk opens neither way.
        let mut damaged = chunk;
        damaged[0] ^= 1;
        let mut again = Nonce::new(NONCE_LEN);
        assert!(open_length_in_place(&cipher, &mut again, &mut damaged[..LENGTH + TAG]).is_err());
    }

    #[test]
    fn the_2022_aes_methods_have_a_block_cipher() {
        assert!(Block::new(Method::Aes128, &[0u8; 16]).is_some());
        assert!(Block::new(Method::Aes256, &[0u8; 32]).is_some());
        assert!(Block::new(Method::ChaCha, &[0u8; 32]).is_none());
    }

    #[test]
    fn a_block_cipher_round_trips_one_block() {
        let block = Block::new(Method::Aes256, &[5u8; 32]).unwrap();
        let plain = [7u8; BLOCK];
        let mut cipher = plain;
        block.encrypt(&mut cipher);
        assert_ne!(cipher, plain);
        block.decrypt(&mut cipher);
        assert_eq!(cipher, plain);
    }
}
