use crate::{bad, kdf};
use ctr::cipher::{KeyIvInit, StreamCipher};
use ring::aead;
use std::io;
pub type Ctr = ctr::Ctr128BE<aes::Aes256>;
pub fn ctr(key: &[u8], iv: &[u8]) -> Ctr {
    Ctr::new(
        &kdf::derive(b"VLESS", key).into(),
        iv.try_into().expect("16-byte IV"),
    )
}
pub fn mask(c: &mut Option<Ctr>, header: &mut [u8]) {
    if let Some(c) = c {
        c.apply_keystream(header);
    }
}
pub struct Aead {
    key: aead::LessSafeKey,
    nonce: [u8; 12],
    pub aes: bool,
}
impl Aead {
    pub fn new(ctx: &[u8], key: &[u8], aes: bool) -> Self {
        let alg = if aes {
            &aead::AES_256_GCM
        } else {
            &aead::CHACHA20_POLY1305
        };
        Self {
            key: aead::LessSafeKey::new(
                aead::UnboundKey::new(alg, &kdf::derive(ctx, key)).unwrap(),
            ),
            nonce: [0; 12],
            aes,
        }
    }
    fn next(&mut self) -> io::Result<[u8; 12]> {
        for b in self.nonce.iter_mut().rev() {
            *b = b.wrapping_add(1);
            if *b != 0 {
                break;
            }
        }
        Ok(self.nonce)
    }
    pub fn seal(&mut self, data: &mut Vec<u8>, aad: &[u8]) -> io::Result<()> {
        let n = self.next()?;
        self.seal_at(data, aad, n)
    }
    pub fn seal_slice(&mut self, data: &mut [u8], aad: &[u8]) -> io::Result<[u8; 16]> {
        let nonce = self.next()?;
        let tag = self
            .key
            .seal_in_place_separate_tag(
                aead::Nonce::assume_unique_for_key(nonce),
                aead::Aad::from(aad),
                data,
            )
            .map_err(|_| bad("seal failed"))?;
        Ok(tag.as_ref().try_into().unwrap())
    }
    pub fn seal_at(&self, data: &mut Vec<u8>, aad: &[u8], nonce: [u8; 12]) -> io::Result<()> {
        self.key
            .seal_in_place_append_tag(
                aead::Nonce::assume_unique_for_key(nonce),
                aead::Aad::from(aad),
                data,
            )
            .map_err(|_| bad("seal failed"))
    }
    pub fn open(&mut self, data: &mut Vec<u8>, aad: &[u8]) -> io::Result<()> {
        let n = self.next()?;
        self.open_at(data, aad, n)
    }
    pub fn open_at(&self, data: &mut Vec<u8>, aad: &[u8], nonce: [u8; 12]) -> io::Result<()> {
        let len = self
            .key
            .open_in_place(
                aead::Nonce::assume_unique_for_key(nonce),
                aead::Aad::from(aad),
                data,
            )
            .map_err(|_| bad("authentication failed"))?
            .len();
        data.truncate(len);
        Ok(())
    }
    /// Opens a sealed body where it lies; ready with the length of its plaintext.
    pub fn open_slice(&mut self, data: &mut [u8], aad: &[u8]) -> io::Result<usize> {
        let nonce = self.next()?;
        self.key
            .open_in_place(
                aead::Nonce::assume_unique_for_key(nonce),
                aead::Aad::from(aad),
                data,
            )
            .map(|plain| plain.len())
            .map_err(|_| bad("authentication failed"))
    }
    pub fn last(&self) -> bool {
        self.nonce == [255; 12]
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn authenticated_lengths_and_nonce_boundary() {
        for aes in [false, true] {
            let mut tx = Aead::new(b"context", b"key", aes);
            let mut rx = Aead::new(b"context", b"key", aes);
            let mut message = b"payload".to_vec();
            tx.seal(&mut message, b"header").unwrap();
            assert!(rx.open(&mut message, b"tampered").is_err());
            let mut tx = Aead::new(b"context", b"key", aes);
            tx.nonce = [255; 12];
            assert!(tx.last());
            let mut payload = b"boundary".to_vec();
            tx.seal(&mut payload, b"header").unwrap();
            let rx = Aead::new(b"context", b"key", aes);
            rx.open_at(&mut payload, b"header", [0; 12]).unwrap();
            assert_eq!(payload, b"boundary");
        }
    }
}
