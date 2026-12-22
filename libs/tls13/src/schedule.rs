//! The TLS 1.3 key schedule (RFC 8446, section 7) over HMAC, so every secret stays at hand for
//! what takes over the connection later: kTLS, REALITY.

use ring::{aead, digest, hmac};
use zeroize::Zeroizing;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Hash {
    Sha256,
    Sha384,
}

impl Hash {
    pub fn len(self) -> usize {
        match self {
            Hash::Sha256 => 32,
            Hash::Sha384 => 48,
        }
    }

    fn digest(self) -> &'static digest::Algorithm {
        match self {
            Hash::Sha256 => &digest::SHA256,
            Hash::Sha384 => &digest::SHA384,
        }
    }

    fn hmac(self) -> hmac::Algorithm {
        match self {
            Hash::Sha256 => hmac::HMAC_SHA256,
            Hash::Sha384 => hmac::HMAC_SHA384,
        }
    }

    pub fn hash(self, data: &[u8]) -> Vec<u8> {
        digest::digest(self.digest(), data).as_ref().to_vec()
    }

    pub fn hmac_sign(self, key: &[u8], data: &[u8]) -> Vec<u8> {
        hmac::sign(&hmac::Key::new(self.hmac(), key), data)
            .as_ref()
            .to_vec()
    }

    /// Whether `tag` is the HMAC of `data`, compared in constant time.
    pub fn hmac_verify(self, key: &[u8], data: &[u8], tag: &[u8]) -> bool {
        hmac::verify(&hmac::Key::new(self.hmac(), key), data, tag).is_ok()
    }

    /// HKDF-Extract; no salt is a string of zeros.
    pub fn extract(self, salt: &[u8], ikm: &[u8]) -> Vec<u8> {
        let zeros = vec![0; self.len()];
        self.hmac_sign(if salt.is_empty() { &zeros } else { salt }, ikm)
    }

    /// HKDF-Expand-Label; an exporter's label may be any bytes.
    pub fn expand_label(
        self,
        secret: &[u8],
        label: impl AsRef<[u8]>,
        context: &[u8],
        length: usize,
    ) -> Vec<u8> {
        let label = label.as_ref();
        let mut info = Vec::with_capacity(4 + 6 + label.len() + context.len());
        info.extend_from_slice(&(length as u16).to_be_bytes());
        info.push((6 + label.len()) as u8);
        info.extend_from_slice(b"tls13 ");
        info.extend_from_slice(label);
        info.push(context.len() as u8);
        info.extend_from_slice(context);
        self.expand(secret, &info, length)
    }

    /// HKDF-Expand.
    pub fn expand(self, secret: &[u8], info: &[u8], length: usize) -> Vec<u8> {
        let key = hmac::Key::new(self.hmac(), secret);
        let mut out = Vec::with_capacity(length);
        let mut previous = Zeroizing::new(Vec::new());
        let mut counter = 1u8;
        while out.len() < length {
            let mut context = hmac::Context::with_key(&key);
            context.update(&previous);
            context.update(info);
            context.update(&[counter]);
            previous = Zeroizing::new(context.sign().as_ref().to_vec());
            // Not a byte past `length`: a buffer that grows leaves a copy behind.
            let needed = previous.len().min(length - out.len());
            out.extend_from_slice(&previous[..needed]);
            counter += 1;
        }
        out
    }

    pub fn derive_secret(self, secret: &[u8], label: &str, transcript: &[u8]) -> Vec<u8> {
        self.expand_label(secret, label, transcript, self.len())
    }
}

#[derive(Clone, Copy, Debug)]
pub struct Suite {
    pub id: u16,
    pub hash: Hash,
    pub aead: &'static aead::Algorithm,
}

pub const SUITES: [Suite; 3] = [
    Suite {
        id: 0x1301,
        hash: Hash::Sha256,
        aead: &aead::AES_128_GCM,
    },
    Suite {
        id: 0x1302,
        hash: Hash::Sha384,
        aead: &aead::AES_256_GCM,
    },
    Suite {
        id: 0x1303,
        hash: Hash::Sha256,
        aead: &aead::CHACHA20_POLY1305,
    },
];

impl Suite {
    pub fn by_id(id: u16) -> Option<Suite> {
        SUITES.into_iter().find(|suite| suite.id == id)
    }
}

/// The handshake messages so far. Until the server picks a suite, which names the hash, they
/// are only kept.
#[derive(Clone)]
pub struct Transcript {
    hash: Option<(Hash, digest::Context)>,
    kept: Vec<u8>,
}

impl Transcript {
    pub fn new() -> Transcript {
        Transcript {
            hash: None,
            kept: Vec::new(),
        }
    }

    pub fn add(&mut self, message: &[u8]) {
        match &mut self.hash {
            Some((_, context)) => context.update(message),
            None => self.kept.extend_from_slice(message),
        }
    }

    pub fn start(&mut self, hash: Hash) {
        let mut context = digest::Context::new(hash.digest());
        context.update(&self.kept);
        self.kept = Vec::new();
        self.hash = Some((hash, context));
    }

    /// The hash so far; the transcript must have started.
    pub fn current(&self) -> Vec<u8> {
        let (_, context) = self.hash.as_ref().expect("transcript started");
        context.clone().finish().as_ref().to_vec()
    }

    /// For a HelloRetryRequest: the first hello becomes the `message_hash` that stands for it.
    pub fn restart_with_message_hash(&mut self) {
        let (hash, _) = self.hash.as_ref().expect("transcript started");
        let hash = *hash;
        let first = self.current();
        let mut context = digest::Context::new(hash.digest());
        context.update(&[254, 0, 0, first.len() as u8]);
        context.update(&first);
        self.hash = Some((hash, context));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(text: &str) -> Vec<u8> {
        let text: String = text.split_whitespace().collect();
        (0..text.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap())
            .collect()
    }

    /// RFC 8448, section 3: the simple 1-RTT handshake.
    #[test]
    fn schedule_follows_rfc8448() {
        let hash = Hash::Sha256;
        let early = hash.extract(&[], &[0; 32]);
        assert_eq!(
            early,
            hex("33ad0a1c607ec03b09e6cd9893680ce210adf300aa1f2660e1b22e10f170f92a")
        );
        let derived = hash.derive_secret(&early, "derived", &hash.hash(&[]));
        assert_eq!(
            derived,
            hex("6f2615a108c702c5678f54fc9dbab69716c076189c48250cebeac3576c3611ba")
        );
        let shared = hex("8bd4054fb55b9d63fdfbacf9f04b9f0d35e6d63f537563efd46272900f89492d");
        let handshake = hash.extract(&derived, &shared);
        assert_eq!(
            handshake,
            hex("1dc826e93606aa6fdc0aadc12f741b01046aa6b99f691ed221a9f0ca043fbeac")
        );
        let transcript = hex("860c06edc07858ee8e78f0e7428c58edd6b43f2ca3e6e95f02ed063cf0e1cad8");
        let client = hash.derive_secret(&handshake, "c hs traffic", &transcript);
        assert_eq!(
            client,
            hex("b3eddb126e067f35a780b3abf45e2d8f3b1a950738f52e9600746a0e27a55a21")
        );
        let server = hash.derive_secret(&handshake, "s hs traffic", &transcript);
        assert_eq!(
            server,
            hex("b67b7d690cc16c4e75e54213cb2d37b4e9c912bcded9105d42befd59d391ad38")
        );
        assert_eq!(
            hash.expand_label(&server, "key", &[], 16),
            hex("3fce516009c21727d0f2e4e86ee403bc")
        );
        assert_eq!(
            hash.expand_label(&server, "iv", &[], 12),
            hex("5d313eb2671276ee13000b30")
        );
    }

    #[test]
    fn transcript_keeps_until_started() {
        let mut transcript = Transcript::new();
        transcript.add(b"ab");
        transcript.start(Hash::Sha256);
        transcript.add(b"c");
        assert_eq!(transcript.current(), Hash::Sha256.hash(b"abc"));
        transcript.restart_with_message_hash();
        let mut expected = vec![254, 0, 0, 32];
        expected.extend(Hash::Sha256.hash(b"abc"));
        assert_eq!(transcript.current(), Hash::Sha256.hash(&expected));
    }
}
