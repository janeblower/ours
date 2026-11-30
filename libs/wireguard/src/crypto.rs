//! The primitives of the WireGuard whitepaper, section 5.4: BLAKE2s hashing, keyed MACs, the
//! HMAC-based KDF, ChaCha20-Poly1305 and XChaCha20-Poly1305.

use blake2::digest::consts::U16;
use blake2::digest::{KeyInit, Mac};
use blake2::{Blake2s256, Blake2sMac, Digest};
use chacha20poly1305::XChaCha20Poly1305;
use chacha20poly1305::aead::AeadInOut;
use ring::aead::{Aad, CHACHA20_POLY1305, LessSafeKey, Nonce, UnboundKey};

pub const TAG_LEN: usize = 16;

pub fn hash(parts: &[&[u8]]) -> [u8; 32] {
    let mut hasher = Blake2s256::new();
    for part in parts {
        hasher.update(part);
    }
    hasher.finalize().into()
}

/// Keyed BLAKE2s with a 16-byte output: `MAC` of the whitepaper.
pub fn mac(key: &[u8], parts: &[&[u8]]) -> [u8; 16] {
    let mut mac =
        <Blake2sMac<U16> as KeyInit>::new_from_slice(key).expect("a key of at most 32 bytes");
    for part in parts {
        mac.update(part);
    }
    mac.finalize().into_bytes().into()
}

/// `KDF1`..`KDF3` of the whitepaper: HKDF over HMAC-BLAKE2s with `key` as the salt.
fn kdf<const N: usize>(key: &[u8; 32], input: &[u8]) -> [[u8; 32]; N] {
    let mut out = [[0u8; 32]; N];
    hkdf::SimpleHkdf::<Blake2s256>::new(Some(key), input)
        .expand(&[], out.as_flattened_mut())
        .expect("three blocks at most");
    out
}

pub fn kdf1(key: &[u8; 32], input: &[u8]) -> [u8; 32] {
    let [t1] = kdf(key, input);
    t1
}

pub fn kdf2(key: &[u8; 32], input: &[u8]) -> ([u8; 32], [u8; 32]) {
    let [t1, t2] = kdf(key, input);
    (t1, t2)
}

pub fn kdf3(key: &[u8; 32], input: &[u8]) -> ([u8; 32], [u8; 32], [u8; 32]) {
    let [t1, t2, t3] = kdf(key, input);
    (t1, t2, t3)
}

/// The 96-bit nonce of a counter: four zero bytes, then the counter little-endian.
pub fn nonce(counter: u64) -> Nonce {
    let mut bytes = [0u8; 12];
    bytes[4..].copy_from_slice(&counter.to_le_bytes());
    Nonce::assume_unique_for_key(bytes)
}

fn chacha(key: &[u8; 32]) -> LessSafeKey {
    LessSafeKey::new(UnboundKey::new(&CHACHA20_POLY1305, key).expect("a 32-byte key"))
}

/// Seals `buffer[..len - TAG_LEN]` in place and writes the tag after it.
pub fn seal(key: &[u8; 32], counter: u64, aad: &[u8], buffer: &mut [u8]) {
    let split = buffer.len() - TAG_LEN;
    let (plain, tag) = buffer.split_at_mut(split);
    let sealed = chacha(key)
        .seal_in_place_separate_tag(nonce(counter), Aad::from(aad), plain)
        .expect("a handshake field fits");
    tag.copy_from_slice(sealed.as_ref());
}

/// Opens `buffer` (ciphertext and tag) in place; the plaintext is `buffer[..len - TAG_LEN]`.
pub fn open(key: &[u8; 32], counter: u64, aad: &[u8], buffer: &mut [u8]) -> bool {
    chacha(key)
        .open_in_place(nonce(counter), Aad::from(aad), buffer)
        .is_ok()
}

pub fn xseal(key: &[u8; 32], nonce: &[u8; 24], aad: &[u8], buffer: &mut [u8]) {
    let split = buffer.len() - TAG_LEN;
    let (plain, tag) = buffer.split_at_mut(split);
    let cipher = XChaCha20Poly1305::new_from_slice(key).expect("a 32-byte key");
    let sealed = cipher
        .encrypt_inout_detached(&(*nonce).into(), aad, plain.into())
        .expect("a cookie fits");
    tag.copy_from_slice(&sealed);
}

pub fn xopen(key: &[u8; 32], nonce: &[u8; 24], aad: &[u8], buffer: &mut [u8]) -> bool {
    let split = buffer.len() - TAG_LEN;
    let (sealed, tag) = buffer.split_at_mut(split);
    let mut expected = [0u8; TAG_LEN];
    expected.copy_from_slice(tag);
    let cipher = XChaCha20Poly1305::new_from_slice(key).expect("a 32-byte key");
    cipher
        .decrypt_inout_detached(&(*nonce).into(), aad, sealed.into(), &expected.into())
        .is_ok()
}

/// TAI64N of now with the low 24 bits of the nanoseconds cleared, as wireguard-go and the kernel
/// write it: the precise time says nothing the peer needs and fingerprints the host.
pub fn tai64n(now: std::time::SystemTime) -> [u8; 12] {
    let since = now
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default();
    let mut out = [0u8; 12];
    out[..8].copy_from_slice(&(0x4000_0000_0000_000a_u64 + since.as_secs()).to_be_bytes());
    out[8..].copy_from_slice(&(since.subsec_nanos() & !0x00ff_ffff).to_be_bytes());
    out
}

pub fn random<const N: usize>() -> [u8; N] {
    let mut out = [0u8; N];
    rand_core::Rng::fill_bytes(&mut rand_core::UnwrapErr(getrandom::SysRng), &mut out);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn kdf3_matches_the_hand_written_hmac_chain() {
        // Taken from the HMAC chain this replaced, which handshakes with other implementations.
        let key = [5u8.wrapping_mul(31); 32];
        let input: Vec<u8> = (0..15).map(|i| i as u8 ^ 5).collect();
        let hex = |t: [u8; 32]| t.iter().map(|b| format!("{b:02x}")).collect::<String>();
        let (a, b, c) = kdf3(&key, &input);
        assert_eq!(
            [hex(a), hex(b), hex(c)],
            [
                "8a9c5bd00220db465030df76ab866481b71f439d02574fbe0704f5514e35da84",
                "652326d83bb8e2e30a3124fd0dc082914ce45c98ef09de5a2c41c94ddf68c3c6",
                "a773da71beb73ca4af2e3592042b46fc14a3653e8fff2e283a7dfb0b8770acea",
            ]
        );
        assert_eq!(kdf2(&key, &input), (a, b));
        assert_eq!(kdf1(&key, &input), a);
    }

    #[test]
    fn seal_and_open_round_trip() {
        let key = [3u8; 32];
        let mut buffer = *b"hello world.....\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0";
        seal(&key, 5, b"aad", &mut buffer);
        assert!(open(&key, 5, b"aad", &mut buffer));
        assert_eq!(&buffer[..16], b"hello world.....");
        let mut cookie = [9u8; 32];
        xseal(&key, &[1; 24], b"m", &mut cookie);
        assert!(xopen(&key, &[1; 24], b"m", &mut cookie));
        assert_eq!(cookie[..16], [9u8; 16]);
    }
}
