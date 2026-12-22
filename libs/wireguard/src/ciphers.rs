//! Transport cipher negotiation, as the `feat/aes-gcm` branch of janeblower/amneziawg-go does it
//! (its CIPHERS.md). The initiator's list rides in the low bits of the TAI64N nanoseconds that
//! wireguard-go and the kernel clear, a nibble per cipher, inside the initiation's AEAD. The
//! responder answers with the 1-based slot of its pick in the low nibble of its sender index,
//! masked with a nibble of tau, and mixes the slot into the hash before sealing `Empty`. The
//! handshake itself stays ChaCha20-Poly1305 and no message changes its size.
//!
//! After amneziawg-go, a fork of wireguard-go: Copyright (C) 2017-2025 WireGuard LLC; MIT, see
//! `LICENSES/wireguard-go.txt` and `NOTICE`.

use ring::aead::{AES_128_GCM, AES_256_GCM, Algorithm, CHACHA20_POLY1305};

use crate::ext::{Choice, Negotiation, Refused};

/// A transport AEAD. The numbers travel on the wire as nibbles: they are protocol.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Cipher {
    ChaCha20Poly1305 = 1,
    AesGcm128 = 2,
    AesGcm256 = 3,
}

/// How many ciphers a list holds: 12 of the 24 cleared bits, a nibble each.
pub const MAX_CIPHERS: usize = 3;

/// The cleared low bits of the TAI64N nanoseconds.
const WHITENED: u32 = 0x00ff_ffff;
/// The cleared bits the list never uses. BoringTun does not clear the nanoseconds, so one of
/// these set means the timestamp is no list.
const RESERVED: u32 = 0x00ff_f000;

impl Cipher {
    pub const ALL: [Cipher; 3] = [
        Cipher::ChaCha20Poly1305,
        Cipher::AesGcm128,
        Cipher::AesGcm256,
    ];

    pub fn name(self) -> &'static str {
        match self {
            Cipher::ChaCha20Poly1305 => "chacha20-poly1305",
            Cipher::AesGcm128 => "aes-gcm-128",
            Cipher::AesGcm256 => "aes-gcm-256",
        }
    }

    /// The cipher of a name as the reference parses it: trimmed, any case.
    pub fn from_name(name: &str) -> Option<Cipher> {
        let name = name.trim();
        Cipher::ALL
            .into_iter()
            .find(|cipher| cipher.name().eq_ignore_ascii_case(name))
    }

    /// The cipher of an AEAD a session agreed on.
    pub fn of(algorithm: &Algorithm) -> Option<Cipher> {
        Cipher::ALL
            .into_iter()
            .find(|cipher| cipher.algorithm() == algorithm)
    }

    fn from_id(id: u32) -> Option<Cipher> {
        Cipher::ALL.into_iter().find(|cipher| *cipher as u32 == id)
    }

    /// The AEAD keyed with the KDF's 32 bytes; AES-GCM-128 takes the first 16 of them.
    pub fn algorithm(self) -> &'static Algorithm {
        match self {
            Cipher::ChaCha20Poly1305 => &CHACHA20_POLY1305,
            Cipher::AesGcm128 => &AES_128_GCM,
            Cipher::AesGcm256 => &AES_256_GCM,
        }
    }

    pub fn is_aes(self) -> bool {
        self != Cipher::ChaCha20Poly1305
    }
}

/// Whether this CPU has the instructions AES-GCM is fast with; without them ChaCha20-Poly1305 is.
pub fn aes_accelerated() -> bool {
    #[cfg(any(target_arch = "x86_64", target_arch = "x86"))]
    {
        std::arch::is_x86_feature_detected!("aes")
            && std::arch::is_x86_feature_detected!("pclmulqdq")
    }
    #[cfg(target_arch = "aarch64")]
    {
        std::arch::is_aarch64_feature_detected!("aes")
            && std::arch::is_aarch64_feature_detected!("pmull")
    }
    #[cfg(not(any(target_arch = "x86_64", target_arch = "x86", target_arch = "aarch64")))]
    {
        false
    }
}

/// A preference list, most preferred first, and the negotiation it makes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Ciphers {
    list: Vec<Cipher>,
}

impl Ciphers {
    /// One to three distinct ciphers.
    pub fn new(list: &[Cipher]) -> Result<Ciphers, String> {
        if list.is_empty() {
            return Err("at least one cipher".to_string());
        }
        if list.len() > MAX_CIPHERS {
            return Err(format!("at most {MAX_CIPHERS} ciphers"));
        }
        if let Some((index, cipher)) = list
            .iter()
            .enumerate()
            .find(|(index, cipher)| list[..*index].contains(cipher))
        {
            return Err(format!("`{}` twice, at {index}", cipher.name()));
        }
        Ok(Ciphers {
            list: list.to_vec(),
        })
    }

    /// The list when none is configured. ChaCha20-Poly1305 leads, so an initiator never asks a
    /// peer for AES; AES-GCM-256 follows, as in the reference's default, only where this CPU
    /// has AES instructions, so a peer that prefers it is not refused it where it is cheap and
    /// is answered with ChaCha20-Poly1305 where it is not.
    pub fn default_for(aes_accelerated: bool) -> Ciphers {
        let list = if aes_accelerated {
            vec![Cipher::ChaCha20Poly1305, Cipher::AesGcm256]
        } else {
            vec![Cipher::ChaCha20Poly1305]
        };
        Ciphers { list }
    }

    pub fn list(&self) -> &[Cipher] {
        &self.list
    }

    /// The nibbles, most preferred lowest. ChaCha20-Poly1305 alone is nothing to negotiate and
    /// stamps nothing, as plain WireGuard.
    fn tag(&self) -> u32 {
        if self.list == [Cipher::ChaCha20Poly1305] {
            return 0;
        }
        self.list
            .iter()
            .enumerate()
            .fold(0, |tag, (index, cipher)| {
                tag | ((*cipher as u32) << (4 * index))
            })
    }
}

/// The list a timestamp's cleared bits carry; empty when they carry none, which is a peer that
/// does not negotiate. An unknown or repeated cipher is no list either.
fn decode(tag: u32) -> Vec<Cipher> {
    let mut list = Vec::new();
    if tag & RESERVED != 0 {
        return list;
    }
    for index in 0..MAX_CIPHERS {
        let id = (tag >> (4 * index)) & 0xf;
        if id == 0 {
            break;
        }
        match Cipher::from_id(id) {
            Some(cipher) if !list.contains(&cipher) => list.push(cipher),
            _ => return Vec::new(),
        }
    }
    list
}

/// The first offered cipher that is supported and its 1-based slot; slot 0 for a peer that
/// offers nothing, which speaks ChaCha20-Poly1305.
fn negotiate(offered: &[Cipher], supported: &[Cipher]) -> Result<(u32, Cipher), Refused> {
    if offered.is_empty() {
        return if supported.contains(&Cipher::ChaCha20Poly1305) {
            Ok((0, Cipher::ChaCha20Poly1305))
        } else {
            Err(Refused)
        };
    }
    offered
        .iter()
        .zip(1..)
        .find(|(cipher, _)| supported.contains(cipher))
        .map(|(cipher, slot)| (slot, *cipher))
        .ok_or(Refused)
}

/// The nibble of tau the slot is masked with: tau is secret to both sides and keys nothing.
fn mask(tau: &[u8; 32]) -> u32 {
    u32::from(tau[0] & 0xf)
}

fn choice(cipher: Cipher, slot: u32, tau: &[u8; 32]) -> Choice {
    Choice {
        algorithm: cipher.algorithm(),
        mix: vec![slot as u8],
        index_mask: 0xf,
        index_bits: slot ^ mask(tau),
    }
}

impl Negotiation for Ciphers {
    fn stamp(&self, timestamp: &mut [u8; 12]) {
        let nanos = u32::from_be_bytes(timestamp[8..].try_into().expect("four bytes"))
            | (self.tag() & WHITENED);
        timestamp[8..].copy_from_slice(&nanos.to_be_bytes());
    }

    fn choose(&self, timestamp: &[u8; 12], tau: &[u8; 32]) -> Result<Option<Choice>, Refused> {
        let tag = u32::from_be_bytes(timestamp[8..].try_into().expect("four bytes")) & WHITENED;
        let (slot, cipher) = negotiate(&decode(tag), &self.list)?;
        Ok((slot != 0).then(|| choice(cipher, slot, tau)))
    }

    fn recognize(&self, sender: u32, tau: &[u8; 32]) -> Option<Choice> {
        let slot = (sender & 0xf) ^ mask(tau);
        let cipher = *self.list.get(usize::try_from(slot).ok()?.checked_sub(1)?)?;
        Some(choice(cipher, slot, tau))
    }

    fn accepts_plain(&self) -> bool {
        self.list.contains(&Cipher::ChaCha20Poly1305)
    }
}

#[cfg(test)]
mod vectors;

#[cfg(test)]
mod tests {
    use super::vectors;
    use super::*;
    use crate::crypto::random;
    use crate::ext::{INITIATION_LEN, Plain, RESPONSE_LEN, Vanilla};
    use crate::noise::{
        PeerKeys, StaticKeys, initiate, receive_initiation, receive_response, respond,
    };

    fn list(names: &str) -> Ciphers {
        Ciphers::new(
            &names
                .split(',')
                .map(|name| Cipher::from_name(name).unwrap())
                .collect::<Vec<_>>(),
        )
        .unwrap()
    }

    #[test]
    fn lists_encode_as_the_reference() {
        assert_eq!(list("chacha20-poly1305").tag(), 0);
        assert_eq!(list("chacha20-poly1305,aes-gcm-256").tag(), 0x31);
        assert_eq!(list("aes-gcm-256,chacha20-poly1305").tag(), 0x13);
        assert_eq!(
            list("aes-gcm-128,aes-gcm-256,chacha20-poly1305").tag(),
            0x132
        );
        assert_eq!(
            decode(0x132),
            list("aes-gcm-128,aes-gcm-256,chacha20-poly1305").list
        );
        assert!(decode(0x1031).is_empty(), "a set reserved bit is no list");
        assert!(decode(0x11).is_empty() && decode(0x4).is_empty() && decode(0x10).is_empty());
        assert!(Ciphers::new(&[]).is_err());
        assert!(Ciphers::new(&[Cipher::AesGcm128, Cipher::AesGcm128]).is_err());
        assert_eq!(Cipher::from_name(" AES-GCM-256 "), Some(Cipher::AesGcm256));
    }

    struct Pair {
        initiator: StaticKeys,
        responder: StaticKeys,
        to_responder: PeerKeys,
        to_initiator: PeerKeys,
    }

    fn pair() -> Pair {
        let initiator = StaticKeys::new(random());
        let responder = StaticKeys::new(random());
        let psk = random();
        let to_responder = PeerKeys::new(&initiator, responder.public, psk);
        let to_initiator = PeerKeys::new(&responder, initiator.public, psk);
        Pair {
            initiator,
            responder,
            to_responder,
            to_initiator,
        }
    }

    /// A handshake between the two negotiations: the ciphers each side ends with.
    #[expect(
        clippy::disallowed_methods,
        reason = "TAI64N timestamps must not step with the NTP offset"
    )]
    fn handshake(
        initiator: &dyn Negotiation,
        responder: &dyn Negotiation,
    ) -> Option<(&'static Algorithm, &'static Algorithm, u32)> {
        let pair = pair();
        let mut initiation = [0u8; INITIATION_LEN];
        let initiated = initiate(
            &pair.initiator,
            &pair.to_responder,
            1,
            &Plain,
            initiator,
            std::time::SystemTime::now(),
            &mut initiation,
        );
        let received = receive_initiation(&pair.responder, &initiation)?;
        let mut response = [0u8; RESPONSE_LEN];
        let index = crate::noise::random_index();
        let theirs = respond(
            &received,
            &pair.to_initiator,
            index,
            &Plain,
            responder,
            &mut response,
        )?;
        let ours = receive_response(
            &initiated,
            &pair.initiator,
            &pair.to_responder,
            initiator,
            &response,
        )?;
        assert_eq!(ours.send, theirs.receive);
        Some((ours.algorithm, theirs.algorithm, index ^ theirs.local_index))
    }

    /// An initiator that authenticated offers what its timestamp's low bits say, and a responder
    /// chooses by its sender index: every offer and every index is a choice or a refusal.
    #[test]
    fn every_offer_and_index_is_a_choice_or_a_refusal() {
        for supported in [
            list("chacha20-poly1305"),
            list("aes-gcm-128,aes-gcm-256,chacha20-poly1305"),
            list("aes-gcm-256"),
        ] {
            for tag in (0..0x1000).chain([RESERVED, WHITENED, u32::MAX]) {
                let mut timestamp = [0xa5u8; 12];
                timestamp[8..].copy_from_slice(&tag.to_be_bytes());
                if let Ok(Some(choice)) = supported.choose(&timestamp, &[0x5a; 32]) {
                    assert!(
                        supported
                            .list()
                            .iter()
                            .any(|cipher| std::ptr::eq(cipher.algorithm(), choice.algorithm)),
                        "{tag:#x}"
                    );
                }
            }
            for sender in 0..16 {
                for tau in 0..16 {
                    let mut key = [0u8; 32];
                    key[0] = tau;
                    let _ = supported.recognize(sender, &key);
                }
            }
        }
    }

    #[test]
    fn the_initiators_first_supported_cipher_wins() {
        let cases = [
            (
                "aes-gcm-256,chacha20-poly1305",
                "chacha20-poly1305,aes-gcm-256",
                Some(Cipher::AesGcm256),
            ),
            (
                "chacha20-poly1305,aes-gcm-256",
                "aes-gcm-256,chacha20-poly1305",
                Some(Cipher::ChaCha20Poly1305),
            ),
            (
                "aes-gcm-128,aes-gcm-256",
                "aes-gcm-256,aes-gcm-128",
                Some(Cipher::AesGcm128),
            ),
            (
                "aes-gcm-128,aes-gcm-256",
                "aes-gcm-256",
                Some(Cipher::AesGcm256),
            ),
            ("aes-gcm-128", "chacha20-poly1305,aes-gcm-256", None),
            ("chacha20-poly1305", "aes-gcm-256", None),
            (
                "chacha20-poly1305",
                "aes-gcm-256,chacha20-poly1305",
                Some(Cipher::ChaCha20Poly1305),
            ),
        ];
        for (offered, supported, expected) in cases {
            let outcome = handshake(&list(offered), &list(supported));
            let expected = expected.map(Cipher::algorithm);
            assert_eq!(
                outcome.map(|(ours, _, _)| ours),
                expected,
                "{offered} -> {supported}"
            );
            assert_eq!(
                outcome.map(|(_, theirs, _)| theirs),
                expected,
                "{offered} -> {supported}"
            );
        }
    }

    #[test]
    fn plain_peers_get_plain_wireguard() {
        let (ours, theirs, changed) =
            handshake(&list("chacha20-poly1305,aes-gcm-256"), &Vanilla).unwrap();
        assert_eq!(
            (ours, theirs, changed),
            (&CHACHA20_POLY1305, &CHACHA20_POLY1305, 0)
        );
        let (ours, theirs, changed) =
            handshake(&Vanilla, &list("aes-gcm-256,chacha20-poly1305")).unwrap();
        assert_eq!((ours, theirs), (&CHACHA20_POLY1305, &CHACHA20_POLY1305));
        assert_eq!(
            changed, 0,
            "the index stays unconstrained for a peer that does not negotiate"
        );
        assert!(handshake(&list("aes-gcm-256"), &Vanilla).is_none());
        assert!(handshake(&Vanilla, &list("aes-gcm-256")).is_none());
    }

    #[test]
    #[expect(
        clippy::disallowed_methods,
        reason = "TAI64N timestamps must not step with the NTP offset"
    )]
    fn a_flipped_index_bit_fails_the_handshake() {
        let pair = pair();
        let ours = list("aes-gcm-256,aes-gcm-128,chacha20-poly1305");
        for bit in 0..4 {
            let mut initiation = [0u8; INITIATION_LEN];
            let initiated = initiate(
                &pair.initiator,
                &pair.to_responder,
                1,
                &Plain,
                &ours,
                std::time::SystemTime::now(),
                &mut initiation,
            );
            let received = receive_initiation(&pair.responder, &initiation).unwrap();
            let mut response = [0u8; RESPONSE_LEN];
            respond(
                &received,
                &pair.to_initiator,
                0x1234_5670,
                &Plain,
                &ours,
                &mut response,
            )
            .unwrap();
            response[4] ^= 1 << bit;
            assert!(
                receive_response(
                    &initiated,
                    &pair.initiator,
                    &pair.to_responder,
                    &ours,
                    &response
                )
                .is_none(),
                "bit {bit}"
            );
        }
    }

    fn unhex(text: &str) -> Vec<u8> {
        (0..text.len())
            .step_by(2)
            .map(|at| u8::from_str_radix(&text[at..at + 2], 16).unwrap())
            .collect()
    }

    fn names(list: &[Cipher]) -> String {
        list.iter()
            .map(|cipher| cipher.name())
            .collect::<Vec<_>>()
            .join(",")
    }

    fn digest(text: &str) -> String {
        crate::crypto::hash(&[text.as_bytes()])
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect()
    }

    /// Every list of distinct ciphers, empty first, in the harness's order.
    fn all_lists() -> Vec<Vec<Cipher>> {
        let mut out = vec![vec![]];
        for a in Cipher::ALL {
            out.push(vec![a]);
            for b in Cipher::ALL.into_iter().filter(|b| *b != a) {
                out.push(vec![a, b]);
                for c in Cipher::ALL.into_iter().filter(|c| *c != a && *c != b) {
                    out.push(vec![a, b, c]);
                }
            }
        }
        out
    }

    #[test]
    fn decoding_and_choosing_match_the_reference_for_every_input() {
        let mut text = String::new();
        for tag in (0..0x1000).chain(vectors::DECODE_TAGS_EXTRA) {
            text += &format!("{tag:06x}:{}\n", names(&decode(tag)));
        }
        assert_eq!(digest(&text), vectors::DECODE_DIGEST);
        let mut text = String::new();
        let lists = all_lists();
        for offered in &lists {
            for supported in &lists[1..] {
                text += &match negotiate(offered, supported) {
                    Ok((slot, chosen)) => format!(
                        "{}|{}={slot},{}\n",
                        names(offered),
                        names(supported),
                        chosen.name()
                    ),
                    Err(Refused) => format!("{}|{}=refused\n", names(offered), names(supported)),
                };
            }
        }
        assert_eq!(digest(&text), vectors::NEGOTIATE_DIGEST);
    }

    fn secret(text: &str) -> x25519_dalek::StaticSecret {
        x25519_dalek::StaticSecret::from(<[u8; 32]>::try_from(unhex(text)).unwrap())
    }

    fn opens(session: &crate::noise::Session, index: u32, sealed: &str) -> bool {
        let mut message = vec![4, 0, 0, 0];
        message.extend_from_slice(&index.to_le_bytes());
        message.extend_from_slice(&[0; 8]);
        message.extend_from_slice(&unhex(sealed));
        let keypair = crate::session::Keypair::new(session);
        keypair
            .open(&mut message)
            .is_some_and(|(_, len)| &message[16..16 + len] == vectors::PAYLOAD)
    }

    #[test]
    fn handshakes_match_the_reference_byte_for_byte() {
        use crate::noise::{initiate_from, respond_from};
        for case in vectors::CASES {
            let name = case.name;
            let initiator = StaticKeys::new(unhex(case.initiator_private).try_into().unwrap());
            let responder = StaticKeys::new(unhex(case.responder_private).try_into().unwrap());
            let psk: [u8; 32] = unhex(case.psk).try_into().unwrap();
            let to_responder = PeerKeys::new(&initiator, responder.public, psk);
            let to_initiator = PeerKeys::new(&responder, initiator.public, psk);
            let (offers, supports) = (list(case.initiator), list(case.responder));

            let theirs: [u8; INITIATION_LEN] = unhex(case.initiation).try_into().unwrap();
            let received = receive_initiation(&responder, &theirs).expect(name);
            let stamp = &received.timestamp;
            let seconds =
                u64::from_be_bytes(stamp[..8].try_into().unwrap()) - 0x4000_0000_0000_000a;
            let nanos = u32::from_be_bytes(stamp[8..].try_into().unwrap()) & !WHITENED;
            let at = std::time::UNIX_EPOCH + std::time::Duration::new(seconds, nanos);
            let mut ours = [0u8; INITIATION_LEN];
            let index = u32::from_le_bytes(theirs[4..8].try_into().unwrap());
            let initiated = initiate_from(
                secret(case.initiator_ephemeral),
                &initiator,
                &to_responder,
                index,
                &Plain,
                &offers,
                at,
                &mut ours,
            );
            assert_eq!(ours[..116], theirs[..116], "{name}: initiation");

            let mut response = [0u8; RESPONSE_LEN];
            if case.response.is_empty() {
                let refused = respond_from(
                    secret(&"00".repeat(32)),
                    &received,
                    &to_initiator,
                    0,
                    &Plain,
                    &supports,
                    &mut response,
                );
                assert!(refused.is_none(), "{name}: the reference refuses");
                continue;
            }
            let theirs: [u8; RESPONSE_LEN] = unhex(case.response).try_into().unwrap();
            let index = u32::from_le_bytes(theirs[4..8].try_into().unwrap());
            let session = respond_from(
                secret(case.responder_ephemeral),
                &received,
                &to_initiator,
                index,
                &Plain,
                &supports,
                &mut response,
            )
            .expect(name);
            assert_eq!(response[..60], theirs[..60], "{name}: response");
            let Some(mine) =
                receive_response(&initiated, &initiator, &to_responder, &offers, &theirs)
            else {
                assert_eq!(case.cipher, 0, "{name}: the reference takes the response");
                continue;
            };
            let cipher = Cipher::from_id(case.cipher.into()).expect(name);
            assert_eq!(
                (mine.algorithm, session.algorithm),
                (cipher.algorithm(), cipher.algorithm()),
                "{name}"
            );
            assert!(
                opens(&mine, index, case.from_responder),
                "{name}: from the responder"
            );
            assert!(
                opens(&session, index, case.from_initiator),
                "{name}: from the initiator"
            );
        }
    }

    #[test]
    fn the_default_asks_no_peer_for_aes() {
        assert_eq!(Ciphers::default_for(false).tag(), 0);
        assert_eq!(
            Ciphers::default_for(true).list(),
            [Cipher::ChaCha20Poly1305, Cipher::AesGcm256]
        );
    }
}
