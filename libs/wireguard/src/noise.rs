//! The Noise IKpsk2 handshake of the whitepaper, section 5.4.2-5.4.4: the initiation, the
//! response and the transport keys they derive. MAC1/MAC2 are the cookie module's.

use x25519_dalek::{PublicKey, StaticSecret};
use zeroize::Zeroize;

use crate::crypto::{TAG_LEN, hash, kdf1, kdf2, kdf3, open, random, seal, tai64n};
use crate::ext::{INITIATION_LEN, Kind, Negotiation, RESPONSE_LEN, Wire, default_algorithm};

const CONSTRUCTION: &[u8] = b"Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s";
const IDENTIFIER: &[u8] = b"WireGuard v1 zx2c4 Jason@zx2c4.com";
pub const LABEL_MAC1: &[u8] = b"mac1----";
pub const LABEL_COOKIE: &[u8] = b"cookie--";

fn initial_chaining() -> [u8; 32] {
    hash(&[CONSTRUCTION])
}

fn initial_hash() -> [u8; 32] {
    hash(&[&initial_chaining(), IDENTIFIER])
}

/// This side's static key and what is derived from it once.
pub struct StaticKeys {
    secret: StaticSecret,
    pub public: [u8; 32],
    /// MAC1 of messages sent to us is keyed with this.
    pub mac1_key: [u8; 32],
    /// Cookie replies we send are sealed with this.
    pub cookie_key: [u8; 32],
}

impl StaticKeys {
    pub fn new(private: [u8; 32]) -> StaticKeys {
        let secret = StaticSecret::from(private);
        let public = PublicKey::from(&secret).to_bytes();
        StaticKeys {
            secret,
            public,
            mac1_key: hash(&[LABEL_MAC1, &public]),
            cookie_key: hash(&[LABEL_COOKIE, &public]),
        }
    }

    /// The X25519 result with `public`; none for a low-order key, as wireguard-go refuses.
    pub fn dh(&self, public: &[u8; 32]) -> Option<[u8; 32]> {
        shared(&self.secret, public)
    }
}

/// Whether `public` is of low order: X25519 with it gives the same zero whatever the secret, so a
/// handshake with it proves nothing of the peer.
pub fn low_order(public: &[u8; 32]) -> bool {
    shared(&StaticSecret::from([1; 32]), public).is_none()
}

/// The X25519 result of `secret` and `public`; none for a low-order `public`, whose result is
/// the same whatever the secret.
fn shared(secret: &StaticSecret, public: &[u8; 32]) -> Option<[u8; 32]> {
    let shared = secret.diffie_hellman(&PublicKey::from(*public));
    shared.was_contributory().then(|| shared.to_bytes())
}

/// What a handshake with one peer needs of it.
pub struct PeerKeys {
    pub public: [u8; 32],
    pub psk: [u8; 32],
    /// DH(our static, its static), the same for every handshake.
    static_static: [u8; 32],
    /// MAC1 of messages we send to the peer is keyed with this.
    pub mac1_key: [u8; 32],
    pub cookie_key: [u8; 32],
    /// The initiator's hash before its ephemeral: HASH(Hi || responder's static).
    initiator_hash: [u8; 32],
}

impl PeerKeys {
    pub fn new(local: &StaticKeys, public: [u8; 32], psk: [u8; 32]) -> PeerKeys {
        PeerKeys {
            public,
            psk,
            // A low-order peer key leaves a handshake that no peer completes.
            static_static: local.dh(&public).unwrap_or_default(),
            mac1_key: hash(&[LABEL_MAC1, &public]),
            cookie_key: hash(&[LABEL_COOKIE, &public]),
            initiator_hash: hash(&[&initial_hash(), &public]),
        }
    }
}

impl Drop for PeerKeys {
    fn drop(&mut self) {
        self.psk.zeroize();
        self.static_static.zeroize();
    }
}

/// The keys of one session, and who it is between.
pub struct Session {
    pub send: [u8; 32],
    pub receive: [u8; 32],
    pub local_index: u32,
    pub remote_index: u32,
    pub initiator: bool,
    pub algorithm: &'static ring::aead::Algorithm,
}

impl Drop for Session {
    fn drop(&mut self) {
        self.send.zeroize();
        self.receive.zeroize();
    }
}

/// An initiation we sent and wait the response to.
pub struct Initiated {
    pub local_index: u32,
    chaining: [u8; 32],
    hash: [u8; 32],
    ephemeral: StaticSecret,
}

impl Drop for Initiated {
    fn drop(&mut self) {
        self.chaining.zeroize();
        self.hash.zeroize();
    }
}

/// Writes an initiation from `local_index` into `out` (MAC fields zero) and keeps its state.
pub fn initiate(
    local: &StaticKeys,
    peer: &PeerKeys,
    local_index: u32,
    wire: &dyn Wire,
    negotiation: &dyn Negotiation,
    now: std::time::SystemTime,
    out: &mut [u8; INITIATION_LEN],
) -> Initiated {
    initiate_from(
        StaticSecret::random_from_rng(&mut rand_core::UnwrapErr(getrandom::SysRng)),
        local,
        peer,
        local_index,
        wire,
        negotiation,
        now,
        out,
    )
}

#[allow(
    clippy::too_many_arguments,
    reason = "each argument is a distinct piece of per-call state; a bundling struct would only restate them"
)]
pub(crate) fn initiate_from(
    ephemeral: StaticSecret,
    local: &StaticKeys,
    peer: &PeerKeys,
    local_index: u32,
    wire: &dyn Wire,
    negotiation: &dyn Negotiation,
    now: std::time::SystemTime,
    out: &mut [u8; INITIATION_LEN],
) -> Initiated {
    let ephemeral_public = PublicKey::from(&ephemeral).to_bytes();
    out.fill(0);
    out[..4].copy_from_slice(&wire.header(Kind::Initiation));
    out[4..8].copy_from_slice(&local_index.to_le_bytes());
    let mut chaining = kdf1(&initial_chaining(), &ephemeral_public);
    let mut h = hash(&[&peer.initiator_hash, &ephemeral_public]);
    out[8..40].copy_from_slice(&ephemeral_public);

    let shared = ephemeral
        .diffie_hellman(&PublicKey::from(peer.public))
        .to_bytes();
    let (c, key) = kdf2(&chaining, &shared);
    chaining = c;
    out[40..72].copy_from_slice(&local.public);
    seal(&key, 0, &h, &mut out[40..88]);
    h = hash(&[&h, &out[40..88]]);

    let (c, key) = kdf2(&chaining, &peer.static_static);
    chaining = c;
    let mut timestamp = tai64n(now);
    negotiation.stamp(&mut timestamp);
    out[88..100].copy_from_slice(&timestamp);
    seal(&key, 0, &h, &mut out[88..116]);
    h = hash(&[&h, &out[88..116]]);
    Initiated {
        local_index,
        chaining,
        hash: h,
        ephemeral,
    }
}

/// An initiation as far as it can be read without knowing the peer: who sent it and when.
pub struct Received {
    pub remote_index: u32,
    pub remote_static: [u8; 32],
    pub timestamp: [u8; 12],
    remote_ephemeral: [u8; 32],
    chaining: [u8; 32],
    hash: [u8; 32],
}

impl Drop for Received {
    fn drop(&mut self) {
        self.chaining.zeroize();
        self.hash.zeroize();
    }
}

/// Opens an initiation addressed to `local`; `None` if it is not one.
pub fn receive_initiation(local: &StaticKeys, message: &[u8; INITIATION_LEN]) -> Option<Received> {
    let remote_index = u32::from_le_bytes(message[4..8].try_into().ok()?);
    let remote_ephemeral: [u8; 32] = message[8..40].try_into().ok()?;
    let mut chaining = kdf1(&initial_chaining(), &remote_ephemeral);
    let mut h = hash(&[&initial_hash(), &local.public]);
    h = hash(&[&h, &remote_ephemeral]);

    let shared = local.dh(&remote_ephemeral)?;
    let (c, key) = kdf2(&chaining, &shared);
    chaining = c;
    let mut field = [0u8; 48];
    field.copy_from_slice(&message[40..88]);
    if !open(&key, 0, &h, &mut field) {
        return None;
    }
    let remote_static: [u8; 32] = field[..32].try_into().ok()?;
    h = hash(&[&h, &message[40..88]]);

    let (c, key) = kdf2(&chaining, &local.dh(&remote_static)?);
    chaining = c;
    let mut field = [0u8; 28];
    field.copy_from_slice(&message[88..116]);
    if !open(&key, 0, &h, &mut field) {
        return None;
    }
    let timestamp: [u8; 12] = field[..12].try_into().ok()?;
    h = hash(&[&h, &message[88..116]]);
    Some(Received {
        remote_index,
        remote_static,
        timestamp,
        remote_ephemeral,
        chaining,
        hash: h,
    })
}

/// Writes the response to `received` into `out` (MAC fields zero) and derives the session;
/// `None` if the negotiation refuses the initiation.
pub fn respond(
    received: &Received,
    peer: &PeerKeys,
    local_index: u32,
    wire: &dyn Wire,
    negotiation: &dyn Negotiation,
    out: &mut [u8; RESPONSE_LEN],
) -> Option<Session> {
    respond_from(
        StaticSecret::random_from_rng(&mut rand_core::UnwrapErr(getrandom::SysRng)),
        received,
        peer,
        local_index,
        wire,
        negotiation,
        out,
    )
}

pub(crate) fn respond_from(
    ephemeral: StaticSecret,
    received: &Received,
    peer: &PeerKeys,
    local_index: u32,
    wire: &dyn Wire,
    negotiation: &dyn Negotiation,
    out: &mut [u8; RESPONSE_LEN],
) -> Option<Session> {
    let ephemeral_public = PublicKey::from(&ephemeral).to_bytes();
    let mut chaining = kdf1(&received.chaining, &ephemeral_public);
    let mut h = hash(&[&received.hash, &ephemeral_public]);
    chaining = kdf1(&chaining, &shared(&ephemeral, &received.remote_ephemeral)?);
    chaining = kdf1(
        &chaining,
        &ephemeral
            .diffie_hellman(&PublicKey::from(peer.public))
            .to_bytes(),
    );
    let (c, tau, key) = kdf3(&chaining, &peer.psk);
    chaining = c;
    h = hash(&[&h, &tau]);
    let choice = negotiation.choose(&received.timestamp, &tau).ok()?;
    let mut sender = local_index;
    if let Some(choice) = &choice {
        sender = (local_index & !choice.index_mask) | (choice.index_bits & choice.index_mask);
        h = hash(&[&h, &choice.mix]);
    }

    out.fill(0);
    out[..4].copy_from_slice(&wire.header(Kind::Response));
    out[4..8].copy_from_slice(&sender.to_le_bytes());
    out[8..12].copy_from_slice(&received.remote_index.to_le_bytes());
    out[12..44].copy_from_slice(&ephemeral_public);
    seal(&key, 0, &h, &mut out[44..44 + TAG_LEN]);
    let (receive, send) = kdf2(&chaining, &[]);
    chaining.zeroize();
    Some(Session {
        send,
        receive,
        local_index: sender,
        remote_index: received.remote_index,
        initiator: false,
        algorithm: choice.map_or_else(default_algorithm, |choice| choice.algorithm),
    })
}

/// The receiver index a response is addressed to.
pub fn response_receiver(message: &[u8; RESPONSE_LEN]) -> u32 {
    u32::from_le_bytes(message[8..12].try_into().expect("four bytes"))
}

/// Checks a response to `initiated` and derives the session; `None` if it does not answer it.
pub fn receive_response(
    initiated: &Initiated,
    local: &StaticKeys,
    peer: &PeerKeys,
    negotiation: &dyn Negotiation,
    message: &[u8; RESPONSE_LEN],
) -> Option<Session> {
    let remote_index = u32::from_le_bytes(message[4..8].try_into().ok()?);
    let remote_ephemeral: [u8; 32] = message[12..44].try_into().ok()?;
    let mut chaining = kdf1(&initiated.chaining, &remote_ephemeral);
    let mut h = hash(&[&initiated.hash, &remote_ephemeral]);
    chaining = kdf1(&chaining, &shared(&initiated.ephemeral, &remote_ephemeral)?);
    chaining = kdf1(&chaining, &local.dh(&remote_ephemeral)?);
    let (c, tau, key) = kdf3(&chaining, &peer.psk);
    chaining = c;
    h = hash(&[&h, &tau]);
    let sealed: [u8; TAG_LEN] = message[44..60].try_into().ok()?;
    let opens = |h: &[u8; 32]| {
        let mut field = sealed;
        open(&key, 0, h, &mut field)
    };
    let choice = match negotiation.recognize(remote_index, &tau) {
        Some(choice) if opens(&hash(&[&h, &choice.mix])) => Some(choice),
        _ if opens(&h) && negotiation.accepts_plain() => None,
        _ => return None,
    };
    let (send, receive) = kdf2(&chaining, &[]);
    chaining.zeroize();
    Some(Session {
        send,
        receive,
        local_index: initiated.local_index,
        remote_index,
        initiator: true,
        algorithm: choice.map_or_else(default_algorithm, |choice| choice.algorithm),
    })
}

/// A fresh random receiver index.
pub fn random_index() -> u32 {
    u32::from_le_bytes(random::<4>())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ext::{Plain, Vanilla};

    #[test]
    #[expect(
        clippy::disallowed_methods,
        reason = "TAI64N timestamps must not step with the NTP offset"
    )]
    fn a_handshake_derives_matching_sessions() {
        let initiator = StaticKeys::new(random());
        let responder = StaticKeys::new(random());
        let psk = random();
        let to_responder = PeerKeys::new(&initiator, responder.public, psk);
        let to_initiator = PeerKeys::new(&responder, initiator.public, psk);
        let mut initiation = [0u8; INITIATION_LEN];
        let initiated = initiate(
            &initiator,
            &to_responder,
            7,
            &Plain,
            &Vanilla,
            std::time::SystemTime::now(),
            &mut initiation,
        );
        assert_eq!(initiation[0], 1);
        let received = receive_initiation(&responder, &initiation).expect("opens");
        assert_eq!(received.remote_static, initiator.public);
        assert_eq!(received.remote_index, 7);
        let mut response = [0u8; RESPONSE_LEN];
        let theirs = respond(&received, &to_initiator, 9, &Plain, &Vanilla, &mut response)
            .expect("plain is never refused");
        assert_eq!(response_receiver(&response), 7);
        let ours = receive_response(&initiated, &initiator, &to_responder, &Vanilla, &response)
            .expect("answers");
        assert_eq!(ours.send, theirs.receive);
        assert_eq!(ours.receive, theirs.send);
        assert_eq!(ours.remote_index, 9);

        let mut wrong = PeerKeys::new(&initiator, responder.public, random());
        wrong.public = responder.public;
        assert!(receive_response(&initiated, &initiator, &wrong, &Vanilla, &response).is_none());
    }

    /// A low-order key, which gives every secret the same result, is refused before any work.
    #[test]
    fn a_low_order_key_has_no_shared_secret() {
        let local = StaticKeys::new(random());
        assert_eq!(local.dh(&[0; 32]), None);
        let mut one = [0; 32];
        one[0] = 1;
        assert_eq!(local.dh(&one), None);
        assert!(local.dh(&StaticKeys::new(random()).public).is_some());
    }
}
