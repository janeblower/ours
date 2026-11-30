//! Keys as configurations write them: 32 bytes in standard base64.

use base64::Engine;

pub fn decode(text: &str) -> Result<[u8; 32], String> {
    let bytes = base64::engine::general_purpose::STANDARD
        .decode(text.trim())
        .map_err(|error| format!("invalid base64: {error}"))?;
    bytes
        .try_into()
        .map_err(|bytes: Vec<u8>| format!("a key is 32 bytes, this one is {}", bytes.len()))
}

pub fn encode(key: &[u8; 32]) -> String {
    base64::engine::general_purpose::STANDARD.encode(key)
}

/// The public key of a private one.
pub fn public(private: &[u8; 32]) -> [u8; 32] {
    crate::noise::StaticKeys::new(*private).public
}

/// 32 random bytes: a preshared key.
pub fn random() -> [u8; 32] {
    let mut key = [0; 32];
    rand_core::Rng::fill_bytes(&mut rand_core::UnwrapErr(getrandom::SysRng), &mut key);
    key
}

/// A private key as `wg genkey` makes one: random, clamped.
pub fn generate() -> [u8; 32] {
    let mut key = random();
    key[0] &= 248;
    key[31] = (key[31] & 127) | 64;
    key
}
