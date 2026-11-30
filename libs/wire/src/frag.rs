//! UDP packets split into fragments that each fit one QUIC datagram, and put back together, as
//! the `fragUDPMessage` and `udpDefragger` of sing-quic do for Hysteria, Hysteria 2 and TUIC.
//!
//! A fragment carries an index and a count in one byte each. The caller keeps the header and
//! the address: the reassembler only holds what `M` gives it, by a key `K` that names a packet.
//! Time is an argument, so the age at which a packet is dropped can be tested.

use std::collections::HashMap;
use std::collections::hash_map::Entry;
use std::hash::Hash;
use std::time::{Duration, Instant};

/// Which fragment's meta (the address) a whole packet takes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Meta {
    /// The fragment of index 0, wherever it came in the order.
    First,
    /// The fragment that completed the packet.
    Last,
}

/// How one protocol puts its packets back together.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Variant {
    /// How long a packet waits since its last new fragment: one this old or older is dropped
    /// when the next fragment of any packet comes in.
    pub age: Duration,
    pub meta: Meta,
}

/// Hysteria: the address of the first fragment.
pub const HYSTERIA: Variant = HYSTERIA2;

/// Hysteria 2: the address of the first fragment.
pub const HYSTERIA2: Variant = Variant {
    age: Duration::from_secs(10),
    meta: Meta::First,
};

/// TUIC: the address of the first fragment, the only one that has one.
pub const TUIC: Variant = HYSTERIA2;

/// A fragment as it came in.
pub struct Fragment<M> {
    pub index: u8,
    pub count: u8,
    pub meta: M,
    pub data: Vec<u8>,
}

/// A piece of a packet to send.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Piece<'a> {
    pub index: u8,
    pub count: u8,
    pub data: &'a [u8],
}

/// `data` cut into pieces that each fit `limit` beside a header of `header` bytes, or none when
/// it fits whole, no data fits beside the header, or it takes more pieces than a byte counts:
/// the caller then sends it whole and the connection refuses it as too large, where a wrapped
/// count would make a set no peer puts back together.
pub fn pieces(
    data: &[u8],
    header: usize,
    limit: usize,
) -> Option<impl Iterator<Item = Piece<'_>> + '_> {
    let room = limit.saturating_sub(header);
    if room == 0 || data.len() <= room {
        return None;
    }
    let count = u8::try_from(data.len().div_ceil(room)).ok()?;
    Some(
        data.chunks(room)
            .enumerate()
            .map(move |(index, data)| Piece {
                index: index as u8,
                count,
                data,
            }),
    )
}

struct Partial<M> {
    parts: Vec<Option<Vec<u8>>>,
    have: usize,
    meta: Option<M>,
    since: Instant,
}

/// Puts packets back together from their fragments. A packet whose fragments stop arriving is
/// forgotten.
pub struct Defragger<K, M> {
    variant: Variant,
    packets: HashMap<K, Partial<M>>,
}

impl<K: Copy + Eq + Hash, M> Defragger<K, M> {
    pub fn new(variant: Variant) -> Self {
        Defragger {
            variant,
            packets: HashMap::new(),
        }
    }

    /// The meta and data of the packet `key` that `fragment` completes, if it does. A fragment
    /// past the count, or one already in, is dropped; a count other than the one the packet
    /// started with starts it over. A packet whose data is empty is dropped whole.
    pub fn feed(&mut self, now: Instant, key: K, fragment: Fragment<M>) -> Option<(M, Vec<u8>)> {
        if fragment.index >= fragment.count {
            return None;
        }
        let age = self.variant.age;
        self.packets
            .retain(|_, partial| now.duration_since(partial.since) < age);
        let count = usize::from(fragment.count);
        let mut entry = match self.packets.entry(key) {
            Entry::Occupied(entry) => entry,
            Entry::Vacant(entry) => entry.insert_entry(Partial {
                parts: Vec::new(),
                have: 0,
                meta: None,
                since: now,
            }),
        };
        let partial = entry.get_mut();
        if partial.parts.len() != count {
            *partial = Partial {
                parts: vec![None; count],
                have: 0,
                meta: None,
                since: now,
            };
        }
        let slot = &mut partial.parts[usize::from(fragment.index)];
        if slot.is_some() {
            return None;
        }
        *slot = Some(fragment.data);
        partial.have += 1;
        partial.since = now;
        let meta = match self.variant.meta {
            Meta::Last => Some(fragment.meta),
            Meta::First if fragment.index == 0 => {
                partial.meta = Some(fragment.meta);
                None
            }
            Meta::First => None,
        };
        if partial.have != count {
            return None;
        }
        let partial = entry.remove();
        let meta = meta.or(partial.meta)?;
        let data: Vec<u8> = partial.parts.into_iter().flatten().flatten().collect();
        (!data.is_empty()).then_some((meta, data))
    }
}
