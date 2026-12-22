//! TLS 1.3 records: the 5-byte header, and AEAD protection under a traffic secret with the
//! sequence number in the nonce.

use std::borrow::Cow;

use ring::aead::{Aad, LessSafeKey, Nonce, UnboundKey};

use super::schedule::Suite;

pub const HEADER: usize = 5;
/// The largest plaintext a record carries.
pub const MAX_PLAINTEXT: usize = 1 << 14;
/// The largest protected payload a peer may send: plaintext, content type, padding and tag.
pub const MAX_CIPHERTEXT: usize = MAX_PLAINTEXT + 256;
pub const TAG: usize = 16;

pub const CHANGE_CIPHER_SPEC: u8 = 20;
pub const ALERT: u8 = 21;
pub const HANDSHAKE: u8 = 22;
pub const APPLICATION_DATA: u8 = 23;

/// A record as it went over the wire, unprotected: `version` is what the header said.
pub fn plain(kind: u8, version: u16, payload: &[u8]) -> Vec<u8> {
    let mut record = Vec::with_capacity(HEADER + payload.len());
    record.push(kind);
    record.extend_from_slice(&version.to_be_bytes());
    record.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    record.extend_from_slice(payload);
    record
}

/// The protection of one direction: a key, an IV and the next sequence number.
pub struct Keys {
    pub suite: Suite,
    // A traffic secret already determines the raw key. Keep just one allocation;
    // rustls handover may initially provide only a raw key, without its secret.
    material: Material,
    // Kernel TLS needs the raw key and traffic secret, not an expanded userspace cipher.
    key: Option<Box<LessSafeKey>>,
    pub iv: [u8; 12],
    pub sequence: u64,
}

enum Material {
    Secret(Vec<u8>),
    Raw(Vec<u8>),
}

impl Drop for Material {
    fn drop(&mut self) {
        let (Material::Secret(bytes) | Material::Raw(bytes)) = self;
        zeroize::Zeroize::zeroize(bytes);
    }
}

#[derive(Debug, PartialEq, Eq)]
pub enum RecordError {
    /// The tag did not match: alert `bad_record_mac`.
    BadMac,
    /// Too long, or no content type: alert `record_overflow` or `unexpected_message`.
    Malformed,
}

impl Keys {
    pub fn new(suite: Suite, secret: Vec<u8>) -> Keys {
        let hash = suite.hash;
        let iv: [u8; 12] = hash
            .expand_label(&secret, "iv", &[], 12)
            .try_into()
            .expect("12 bytes");
        Keys {
            suite,
            material: Material::Secret(secret),
            key: None,
            iv,
            sequence: 0,
        }
    }

    /// Keys known only as the key and IV, at `sequence`.
    pub fn from_key(suite: Suite, raw_key: Vec<u8>, iv: [u8; 12], sequence: u64) -> Keys {
        Keys {
            suite,
            material: Material::Raw(raw_key),
            key: None,
            iv,
            sequence,
        }
    }

    /// kTLS needs the raw key once per install; software expands it once per epoch.
    pub fn raw_key(&self) -> Cow<'_, [u8]> {
        match &self.material {
            Material::Secret(secret) => Cow::Owned(self.suite.hash.expand_label(
                secret,
                "key",
                &[],
                self.suite.aead.key_len(),
            )),
            Material::Raw(key) => Cow::Borrowed(key),
        }
    }

    /// The caller has matched this secret against the key and IV received from rustls.
    pub fn set_secret(&mut self, secret: Vec<u8>) {
        self.material = Material::Secret(secret);
    }

    fn secret(&self) -> Option<&[u8]> {
        match &self.material {
            Material::Secret(secret) => Some(secret),
            Material::Raw(_) => None,
        }
    }

    fn cipher(&mut self) -> &LessSafeKey {
        if self.key.is_none() {
            self.key = Some(Box::new(LessSafeKey::new(
                UnboundKey::new(self.suite.aead, &self.raw_key())
                    .expect("key of the AEAD's length"),
            )));
        }
        self.key.as_ref().expect("initialized cipher")
    }

    #[cfg(any(feature = "unstable-ktls", test))]
    pub fn release_cipher(&mut self) {
        self.key = None;
    }

    /// The keys after a KeyUpdate; none without the secret.
    pub fn next(&self) -> Option<Keys> {
        let secret = self.secret()?;
        Some(Keys::new(
            self.suite,
            self.suite
                .hash
                .expand_label(secret, "traffic upd", &[], self.suite.hash.len()),
        ))
    }

    /// Whether `secret` is the traffic secret these keys were made from. Keys taken from rustls
    /// come without it, and only a secret that derives the same key and IV belongs to them.
    pub fn derives(&self, secret: &[u8]) -> bool {
        // The IV first: one expansion for each secret that is not this one.
        let hash = self.suite.hash;
        let derive =
            |label, len| zeroize::Zeroizing::new(hash.expand_label(secret, label, &[], len));
        *derive("iv", 12) == self.iv && *derive("key", self.suite.aead.key_len()) == *self.raw_key()
    }

    fn nonce(&self) -> Nonce {
        let mut nonce = self.iv;
        for (byte, sequence) in nonce[4..].iter_mut().zip(self.sequence.to_be_bytes()) {
            *byte ^= sequence;
        }
        Nonce::assume_unique_for_key(nonce)
    }

    /// Appends a protected record of `kind` holding `plaintext` to `out`.
    pub fn seal(&mut self, kind: u8, plaintext: &[u8], out: &mut Vec<u8>) {
        self.seal_padded(kind, plaintext, 0, out);
    }

    /// As `seal`, with `padding` zeros after the content type, as REALITY pads its records to
    /// the lengths of the site's.
    pub fn seal_padded(&mut self, kind: u8, plaintext: &[u8], padding: usize, out: &mut Vec<u8>) {
        self.seal_with(kind, plaintext.len(), padding, out, |out| {
            out.extend_from_slice(plaintext)
        });
    }

    /// As `seal`, with `len` bytes of plaintext that `fill` appends to `out`.
    pub fn seal_with(
        &mut self,
        kind: u8,
        len: usize,
        padding: usize,
        out: &mut Vec<u8>,
        fill: impl FnOnce(&mut Vec<u8>),
    ) {
        let start = out.len();
        let length = len + 1 + padding + TAG;
        out.push(APPLICATION_DATA);
        out.extend_from_slice(&[3, 3]);
        out.extend_from_slice(&(length as u16).to_be_bytes());
        fill(out);
        debug_assert_eq!(out.len(), start + HEADER + len);
        out.push(kind);
        out.resize(out.len() + padding, 0);
        let header: [u8; HEADER] = out[start..start + HEADER].try_into().expect("header");
        let nonce = self.nonce();
        let tag = self
            .cipher()
            .seal_in_place_separate_tag(nonce, Aad::from(header), &mut out[start + HEADER..])
            .expect("record within AEAD limits");
        out.extend_from_slice(tag.as_ref());
        self.sequence += 1;
    }

    /// Seals the record laid out in `record`: its plaintext, `len` bytes, already lies after
    /// room for the header, and room for the content type and tag follows it. Returns the
    /// record's length.
    pub fn seal_in_place(&mut self, kind: u8, record: &mut [u8], len: usize) -> usize {
        let length = len + 1 + TAG;
        let header = [APPLICATION_DATA, 3, 3, (length >> 8) as u8, length as u8];
        record[..HEADER].copy_from_slice(&header);
        record[HEADER + len] = kind;
        let nonce = self.nonce();
        let tag = self
            .cipher()
            .seal_in_place_separate_tag(
                nonce,
                Aad::from(header),
                &mut record[HEADER..HEADER + len + 1],
            )
            .expect("record within AEAD limits");
        record[HEADER + len + 1..HEADER + length].copy_from_slice(tag.as_ref());
        self.sequence += 1;
        HEADER + length
    }

    /// Opens a protected record in place: its content type and the length of its plaintext,
    /// which starts `payload`.
    pub fn open(
        &mut self,
        header: &[u8; HEADER],
        payload: &mut [u8],
    ) -> Result<(u8, usize), RecordError> {
        if payload.len() > MAX_CIPHERTEXT {
            return Err(RecordError::Malformed);
        }
        let nonce = self.nonce();
        let plaintext = self
            .cipher()
            .open_in_place(nonce, Aad::from(*header), payload)
            .map_err(|_| RecordError::BadMac)?;
        self.sequence += 1;
        let end = plaintext
            .iter()
            .rposition(|&byte| byte != 0)
            .ok_or(RecordError::Malformed)?;
        if end > MAX_PLAINTEXT {
            return Err(RecordError::Malformed);
        }
        Ok((plaintext[end], end))
    }
}

#[cfg(test)]
mod tests {
    use super::super::schedule::SUITES;
    use super::*;

    #[test]
    fn matching_secret_replaces_raw_material_without_changing_records() {
        for suite in SUITES {
            let secret = vec![11; suite.hash.len()];
            let mut original = Keys::new(suite, secret.clone());
            let raw = original.raw_key().into_owned();
            let mut taken = Keys::from_key(suite, raw.clone(), original.iv, 0);
            assert!(taken.derives(&secret));
            assert!(taken.next().is_none());
            // Handover may happen after the software cipher was initialized.
            taken.cipher();
            taken.set_secret(secret);
            assert!(matches!(taken.material, Material::Secret(_)));
            assert_eq!(taken.raw_key().as_ref(), raw);
            taken.release_cipher();
            for message in [b"first".as_slice(), b"second"] {
                let mut expected = Vec::new();
                let mut actual = Vec::new();
                original.seal(APPLICATION_DATA, message, &mut expected);
                taken.seal(APPLICATION_DATA, message, &mut actual);
                assert_eq!(actual, expected);
            }
            assert_eq!(
                taken.next().unwrap().raw_key(),
                original.next().unwrap().raw_key()
            );
        }
    }

    #[test]
    fn a_record_sealed_in_place_is_the_one_sealed_from_a_copy() {
        for suite in SUITES {
            let secret = vec![5; suite.hash.len()];
            let (mut copied, mut placed) =
                (Keys::new(suite, secret.clone()), Keys::new(suite, secret));
            for message in [&b"hello"[..], &b""[..], &[9u8; MAX_PLAINTEXT][..]] {
                let mut expected = Vec::new();
                copied.seal(APPLICATION_DATA, message, &mut expected);
                let mut record = vec![0xee; HEADER + message.len() + 1 + TAG + 3];
                record[HEADER..HEADER + message.len()].copy_from_slice(message);
                let length = placed.seal_in_place(APPLICATION_DATA, &mut record, message.len());
                assert_eq!(&record[..length], &expected[..], "{} bytes", message.len());
            }
        }
    }

    #[test]
    fn records_round_trip_and_count() {
        for suite in SUITES {
            let secret = vec![7; suite.hash.len()];
            let (mut sealer, mut opener) =
                (Keys::new(suite, secret.clone()), Keys::new(suite, secret));
            for message in [&b"hello"[..], &b""[..], &[0u8; MAX_PLAINTEXT][..]] {
                let mut out = Vec::new();
                sealer.seal(APPLICATION_DATA, message, &mut out);
                let header: [u8; HEADER] = out[..HEADER].try_into().unwrap();
                let (kind, length) = opener.open(&header, &mut out[HEADER..]).unwrap();
                assert_eq!(
                    (kind, &out[HEADER..HEADER + length]),
                    (APPLICATION_DATA, message)
                );
            }
            let mut out = Vec::new();
            sealer.seal(HANDSHAKE, b"x", &mut out);
            out[HEADER] ^= 1;
            let header: [u8; HEADER] = out[..HEADER].try_into().unwrap();
            assert_eq!(
                opener.open(&header, &mut out[HEADER..]),
                Err(RecordError::BadMac)
            );
            let updated = sealer.next().unwrap();
            let next = updated.secret().unwrap();
            assert_eq!(
                next,
                suite.hash.expand_label(
                    sealer.secret().unwrap(),
                    "traffic upd",
                    &[],
                    suite.hash.len()
                )
            );
        }
    }
}
