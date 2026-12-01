//! A session's keys in use: sealing and opening transport messages in place, counters and the
//! replay window.

use ours_atomic64::AtomicU64;
use std::sync::Mutex;
use std::sync::atomic::Ordering;
use std::time::Instant;

use ring::aead::{Aad, LessSafeKey, Tag, UnboundKey};

use crate::crypto::{TAG_LEN, nonce};
use crate::ext::{Kind, TRANSPORT_HEADER_LEN, Wire};
use crate::noise::Session;
use crate::replay::{REJECT_AFTER_MESSAGES, Window};

/// Plaintext is padded to a multiple of this.
pub const PADDING: usize = 16;
/// A session's initiator starts a new handshake once it has sent this many messages.
pub const REKEY_AFTER_MESSAGES: u64 = 1 << 60;
/// `REKEY_AFTER_MESSAGES` of an AES-GCM session. GCM's confidentiality bound decays with the
/// square of the blocks a key seals, so its keys retire far sooner than ChaCha20-Poly1305's; only
/// the sender counts this, so the peer's limits are unaffected.
pub const AES_REKEY_AFTER_MESSAGES: u64 = 1 << 30;

pub struct Keypair {
    send: LessSafeKey,
    receive: LessSafeKey,
    /// The messages after which the initiator starts a new handshake; twice as many and the
    /// session sends no more.
    pub rekey_after: u64,
    pub local_index: u32,
    pub remote_index: u32,
    pub initiator: bool,
    pub created: Instant,
    send_counter: AtomicU64,
    window: Mutex<Window>,
}

fn key(algorithm: &'static ring::aead::Algorithm, bytes: &[u8; 32]) -> LessSafeKey {
    LessSafeKey::new(
        UnboundKey::new(algorithm, &bytes[..algorithm.key_len()])
            .expect("the algorithm's key length"),
    )
}

impl Keypair {
    pub fn new(session: &Session) -> Keypair {
        Keypair {
            send: key(session.algorithm, &session.send),
            receive: key(session.algorithm, &session.receive),
            rekey_after: if session.algorithm == &ring::aead::CHACHA20_POLY1305 {
                REKEY_AFTER_MESSAGES
            } else {
                AES_REKEY_AFTER_MESSAGES
            },
            local_index: session.local_index,
            remote_index: session.remote_index,
            initiator: session.initiator,
            created: Instant::now(),
            send_counter: AtomicU64::new(0),
            window: Mutex::default(),
        }
    }

    /// Reserves `count` consecutive counters; `None` once the session may send no more.
    pub fn reserve(&self, count: u64) -> Option<u64> {
        let first = self.send_counter.fetch_add(count, Ordering::Relaxed);
        (first.saturating_add(count) < REJECT_AFTER_MESSAGES).then_some(first)
    }

    pub fn sent(&self) -> u64 {
        self.send_counter.load(Ordering::Relaxed)
    }

    /// The length a packet of `len` bytes takes as a transport message.
    pub fn sealed_len(len: usize) -> usize {
        TRANSPORT_HEADER_LEN + len.next_multiple_of(PADDING) + TAG_LEN
    }

    /// Seals the packet at `message[16..16 + len]` into a transport message with `counter`; the
    /// buffer must hold `sealed_len(len)` bytes, and the bytes past the packet are overwritten.
    /// Returns the message's length.
    #[inline]
    pub fn seal(&self, wire: &dyn Wire, counter: u64, message: &mut [u8], len: usize) -> usize {
        self.seal_padded(wire, counter, message, len, len.next_multiple_of(PADDING))
    }

    /// `seal` with the packet padded with zeros to `padded` bytes instead.
    #[inline]
    pub fn seal_padded(
        &self,
        wire: &dyn Wire,
        counter: u64,
        message: &mut [u8],
        len: usize,
        padded: usize,
    ) -> usize {
        let padded = TRANSPORT_HEADER_LEN + padded;
        let total = padded + TAG_LEN;
        message[TRANSPORT_HEADER_LEN + len..padded].fill(0);
        message[..4].copy_from_slice(&wire.header(Kind::Transport));
        message[4..8].copy_from_slice(&self.remote_index.to_le_bytes());
        message[8..16].copy_from_slice(&counter.to_le_bytes());
        let tag: Tag = self
            .send
            .seal_in_place_separate_tag(
                nonce(counter),
                Aad::empty(),
                &mut message[TRANSPORT_HEADER_LEN..padded],
            )
            .expect("a packet fits");
        message[padded..total].copy_from_slice(tag.as_ref());
        total
    }

    /// Opens a transport message in place; its counter and the length of the padded packet now at
    /// `message[16..]`. The counter is not yet marked seen: `accept` does that.
    pub fn open(&self, message: &mut [u8]) -> Option<(u64, usize)> {
        let counter = u64::from_le_bytes(message.get(8..16)?.try_into().ok()?);
        if counter >= REJECT_AFTER_MESSAGES {
            return None;
        }
        let opened = self
            .receive
            .open_in_place(
                nonce(counter),
                Aad::empty(),
                message.get_mut(TRANSPORT_HEADER_LEN..)?,
            )
            .ok()?;
        Some((counter, opened.len()))
    }

    /// Whether `counter` is new to this session; marks it seen.
    pub fn accept(&self, counter: u64) -> bool {
        self.window
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .accept(counter)
    }
}

/// The receiver index of a transport message.
pub fn receiver(message: &[u8]) -> Option<u32> {
    Some(u32::from_le_bytes(message.get(4..8)?.try_into().ok()?))
}
