//! Key shares of the groups the client offers: X25519 and P-256/P-384 by ECDH, and the X25519 and
//! ML-KEM-768 hybrid Go and Chrome prefer.

use getrandom::SysRng;
use ml_kem::{
    Decapsulate, DecapsulationKey768, Encapsulate, EncapsulationKey768, Kem, KeyExport, MlKem768,
};
use rand_core::UnwrapErr;
use ring::agreement;
use rustls::crypto::ring::kx_group;
use rustls::crypto::{ActiveKeyExchange, CompletedKeyExchange, SharedSecret, SupportedKxGroup};
use rustls::{NamedGroup, ProtocolVersion};
use x25519_dalek::{PublicKey, StaticSecret};
use zeroize::{Zeroize, Zeroizing};

pub const SECP256R1: u16 = 0x0017;
pub const SECP384R1: u16 = 0x0018;
pub const X25519: u16 = 0x001d;
pub const X25519MLKEM768: u16 = 0x11ec;

pub const MLKEM768_ENCAPSULATION_KEY: usize = 1184;
pub const MLKEM768_CIPHERTEXT: usize = 1088;

enum Private {
    X25519(StaticSecret),
    Ecdh(agreement::EphemeralPrivateKey),
    Hybrid(Box<Hybrid>),
}

struct Hybrid {
    mlkem: DecapsulationKey768,
    x25519: StaticSecret,
}

pub struct KeyShare {
    pub group: u16,
    pub public: Vec<u8>,
    private: Private,
}

impl KeyShare {
    /// A fresh share of `group`; none for a group this client cannot compute.
    pub fn generate(group: u16) -> Option<KeyShare> {
        let rng = ring::rand::SystemRandom::new();
        let (public, private) = match group {
            X25519 => {
                let secret = StaticSecret::random_from_rng(&mut UnwrapErr(SysRng));
                (
                    PublicKey::from(&secret).as_bytes().to_vec(),
                    Private::X25519(secret),
                )
            }
            SECP256R1 | SECP384R1 => {
                let algorithm = if group == SECP256R1 {
                    &agreement::ECDH_P256
                } else {
                    &agreement::ECDH_P384
                };
                let private = agreement::EphemeralPrivateKey::generate(algorithm, &rng).ok()?;
                let public = private.compute_public_key().ok()?.as_ref().to_vec();
                (public, Private::Ecdh(private))
            }
            X25519MLKEM768 => {
                let (mlkem, encapsulation) =
                    MlKem768::generate_keypair_from_rng(&mut UnwrapErr(SysRng));
                let x25519 = StaticSecret::random_from_rng(&mut UnwrapErr(SysRng));
                let mut public = encapsulation.to_bytes().to_vec();
                public.extend_from_slice(PublicKey::from(&x25519).as_bytes());
                (public, Private::Hybrid(Box::new(Hybrid { mlkem, x25519 })))
            }
            _ => return None,
        };
        Some(KeyShare {
            group,
            public,
            private,
        })
    }

    /// An X25519 share of the key in the X25519 half of `hybrid`, as NSS and Go offer the two.
    pub fn x25519_half(hybrid: &KeyShare) -> Option<KeyShare> {
        let Private::Hybrid(inner) = &hybrid.private else {
            return None;
        };
        let public = hybrid.public[hybrid.public.len() - 32..].to_vec();
        Some(KeyShare {
            group: X25519,
            public,
            private: Private::X25519(inner.x25519.clone()),
        })
    }

    /// The X25519 secret of the share, alone or in the hybrid: REALITY derives its key from it.
    pub fn x25519(&self) -> Option<&StaticSecret> {
        match &self.private {
            Private::X25519(secret) => Some(secret),
            Private::Hybrid(hybrid) => Some(&hybrid.x25519),
            Private::Ecdh(_) => None,
        }
    }

    /// The shared secret with the server's share; none if that share is malformed.
    pub fn agree(self, peer: &[u8]) -> Option<Zeroizing<Vec<u8>>> {
        match self.private {
            Private::X25519(secret) => x25519(&secret, peer),
            Private::Ecdh(private) => {
                let algorithm = private.algorithm();
                agreement::agree_ephemeral(
                    private,
                    &agreement::UnparsedPublicKey::new(algorithm, peer),
                    |secret| Zeroizing::new(secret.to_vec()),
                )
                .ok()
            }
            Private::Hybrid(hybrid) => {
                let Hybrid {
                    mlkem,
                    x25519: secret,
                } = *hybrid;
                if peer.len() != MLKEM768_CIPHERTEXT + 32 {
                    return None;
                }
                let (ciphertext, classic) = peer.split_at(MLKEM768_CIPHERTEXT);
                let ciphertext = ml_kem::Ciphertext::<MlKem768>::try_from(ciphertext).ok()?;
                let classic = x25519(&secret, classic)?;
                Some(hybrid_secret(mlkem.decapsulate(&ciphertext), &classic))
            }
        }
    }
}

/// X25519MLKEM768 for rustls, which has it only with aws-lc-rs: ML-KEM-768 here, X25519 by
/// ring. The X25519 half can also be offered and agreed on alone, as Go offers it.
pub static RUSTLS_X25519MLKEM768: &dyn SupportedKxGroup = &RustlsHybrid;

/// rustls's *ring* provider. rustls deprecates it for lacking post-quantum key exchange, which
/// [`RUSTLS_X25519MLKEM768`] adds here.
#[allow(deprecated, reason = "ours brings its own post-quantum group to ring")]
pub fn ring_provider() -> rustls::crypto::CryptoProvider {
    rustls::crypto::ring::default_provider()
}

#[derive(Debug)]
struct RustlsHybrid;

fn invalid_share() -> rustls::Error {
    rustls::Error::PeerMisbehaved(rustls::PeerMisbehaved::InvalidKeyShare)
}

impl SupportedKxGroup for RustlsHybrid {
    fn start(&self) -> Result<Box<dyn ActiveKeyExchange>, rustls::Error> {
        let classical = kx_group::X25519.start()?;
        let (mlkem, encapsulation) = MlKem768::generate_keypair_from_rng(&mut UnwrapErr(SysRng));
        let mut public = encapsulation.to_bytes().to_vec();
        public.extend_from_slice(classical.pub_key());
        Ok(Box::new(RustlsActiveHybrid {
            classical,
            mlkem,
            public,
        }))
    }

    fn start_and_complete(
        &self,
        client_share: &[u8],
    ) -> Result<CompletedKeyExchange, rustls::Error> {
        if client_share.len() != MLKEM768_ENCAPSULATION_KEY + 32 {
            return Err(invalid_share());
        }
        let (encapsulation, classic) = client_share.split_at(MLKEM768_ENCAPSULATION_KEY);
        let encapsulation =
            EncapsulationKey768::new(encapsulation.try_into().map_err(|_| invalid_share())?)
                .map_err(|_| invalid_share())?;
        let classical = kx_group::X25519.start_and_complete(classic)?;
        let (ciphertext, mlkem) = encapsulation.encapsulate_with_rng(&mut UnwrapErr(SysRng));
        let mut pub_key = ciphertext.to_vec();
        pub_key.extend_from_slice(&classical.pub_key);
        let mut secret = hybrid_secret(mlkem, classical.secret.secret_bytes());
        Ok(CompletedKeyExchange {
            group: NamedGroup::X25519MLKEM768,
            pub_key,
            secret: SharedSecret::from(std::mem::take(&mut *secret)),
        })
    }

    fn name(&self) -> NamedGroup {
        NamedGroup::X25519MLKEM768
    }

    fn usable_for_version(&self, version: ProtocolVersion) -> bool {
        version == ProtocolVersion::TLSv1_3
    }
}

struct RustlsActiveHybrid {
    classical: Box<dyn ActiveKeyExchange>,
    mlkem: DecapsulationKey768,
    public: Vec<u8>,
}

impl ActiveKeyExchange for RustlsActiveHybrid {
    fn complete(self: Box<Self>, peer: &[u8]) -> Result<SharedSecret, rustls::Error> {
        if peer.len() != MLKEM768_CIPHERTEXT + 32 {
            return Err(invalid_share());
        }
        let (ciphertext, classic) = peer.split_at(MLKEM768_CIPHERTEXT);
        let ciphertext =
            ml_kem::Ciphertext::<MlKem768>::try_from(ciphertext).map_err(|_| invalid_share())?;
        let classic = self.classical.complete(classic)?;
        let mut secret = hybrid_secret(self.mlkem.decapsulate(&ciphertext), classic.secret_bytes());
        Ok(SharedSecret::from(std::mem::take(&mut *secret)))
    }

    fn hybrid_component(&self) -> Option<(NamedGroup, &[u8])> {
        Some((self.classical.group(), self.classical.pub_key()))
    }

    fn complete_hybrid_component(
        self: Box<Self>,
        peer: &[u8],
    ) -> Result<SharedSecret, rustls::Error> {
        self.classical.complete(peer)
    }

    fn pub_key(&self) -> &[u8] {
        &self.public
    }

    fn group(&self) -> NamedGroup {
        NamedGroup::X25519MLKEM768
    }
}

/// The shared secret of the hybrid: ML-KEM's, then X25519's.
pub fn hybrid_secret(mut mlkem: ml_kem::SharedKey, x25519: &[u8]) -> Zeroizing<Vec<u8>> {
    let secret = Zeroizing::new([&mlkem[..], x25519].concat());
    mlkem.as_mut_slice().zeroize();
    secret
}

/// X25519, refusing the all-zero result of a low-order point as Go does.
pub fn x25519(secret: &StaticSecret, peer: &[u8]) -> Option<Zeroizing<Vec<u8>>> {
    let peer: [u8; 32] = peer.try_into().ok()?;
    let shared = secret.diffie_hellman(&PublicKey::from(peer));
    shared
        .was_contributory()
        .then(|| Zeroizing::new(shared.as_bytes().to_vec()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classic_groups_agree() {
        for group in [X25519, SECP256R1, SECP384R1] {
            let a = KeyShare::generate(group).unwrap();
            let b = KeyShare::generate(group).unwrap();
            let a_public = a.public.clone();
            assert_eq!(
                a.agree(&b.public).unwrap(),
                b.agree(&a_public).unwrap(),
                "{group:#x}"
            );
        }
        assert!(KeyShare::generate(0x0019).is_none());
        let share = KeyShare::generate(X25519).unwrap();
        assert!(share.agree(&[0; 32]).is_none(), "low-order point");
    }

    #[test]
    fn the_x25519_half_of_a_hybrid_agrees_alone() {
        let hybrid = KeyShare::generate(X25519MLKEM768).unwrap();
        let half = KeyShare::x25519_half(&hybrid).unwrap();
        assert_eq!(half.public, hybrid.public[1184..]);
        let server = KeyShare::generate(X25519).unwrap();
        let server_public = server.public.clone();
        assert_eq!(
            half.agree(&server_public).unwrap(),
            server.agree(&hybrid.public[1184..]).unwrap()
        );
        assert!(KeyShare::x25519_half(&KeyShare::generate(X25519).unwrap()).is_none());
    }

    #[test]
    fn hybrid_agrees_with_an_encapsulating_server() {
        let client = KeyShare::generate(X25519MLKEM768).unwrap();
        assert_eq!(client.public.len(), 1184 + 32);
        let (encapsulation, classic) = client.public.split_at(1184);
        let encapsulation = EncapsulationKey768::new(encapsulation.try_into().unwrap()).unwrap();
        let (ciphertext, mlkem_shared) = encapsulation.encapsulate_with_rng(&mut UnwrapErr(SysRng));
        let server = StaticSecret::random_from_rng(&mut UnwrapErr(SysRng));
        let mut expected = mlkem_shared.to_vec();
        expected.extend_from_slice(&x25519(&server, classic).unwrap());
        let mut reply = ciphertext.to_vec();
        reply.extend_from_slice(PublicKey::from(&server).as_bytes());
        assert_eq!(*client.agree(&reply).unwrap(), expected);
    }
}
