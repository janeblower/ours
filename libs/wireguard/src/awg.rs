//! AmneziaWG on the wire, as amneziawg-go 3.1 (and the amneziawg kernel module of the same
//! version) send and receive it: junk and signature datagrams before each initiation, random
//! prefixes before messages (S1-S4), message types drawn from ranges (H1-H4), header
//! protection, random trailers and content padding. Older parameter sets are subsets of it.
//!
//! A port of amneziawg-go, a fork of wireguard-go: Copyright (C) 2017-2025 WireGuard LLC; MIT, see
//! `LICENSES/wireguard-go.txt` and `NOTICE`.

use chacha20::ChaCha20;
use chacha20::cipher::{KeyIvInit, StreamCipher};

use crate::ext::{
    COOKIE_LEN, INITIATION_LEN, Kind, RESPONSE_LEN, TRANSPORT_HEADER_LEN, TRANSPORT_MIN_LEN, Wire,
};
use crate::range::{Range, below, fill};

/// The prefix header protection takes its nonce from needs at least this many bytes.
pub const NONCE_LEN: usize = 12;

/// The most a UDP datagram carries over IPv4. The kernel module takes signatures up to 65535 bytes,
/// amneziawg-go any, but neither can send more than this.
const MAX_DATAGRAM: usize = 65507;

/// XORs `data` with the ChaCha20 keystream of `key` and `nonce` from block zero.
fn protect(key: &[u8; 32], nonce: &[u8], data: &mut [u8]) {
    let nonce: [u8; NONCE_LEN] = nonce[..NONCE_LEN].try_into().expect("a nonce");
    ChaCha20::new(&(*key).into(), &nonce.into()).apply_keystream(data);
}

/// Transport headers protected at a time. Each takes one ChaCha20 block of its own nonce; the
/// blocks are computed side by side so the rounds fill vector registers, where a vectorized
/// stream cipher computes four blocks of one nonce to use sixteen bytes of the first.
pub const LANES: usize = 16;

#[inline(always)]
fn quarter<const N: usize>(x: &mut [[u32; N]; 16], a: usize, b: usize, c: usize, d: usize) {
    let (mut va, mut vb, mut vc, mut vd) = (x[a], x[b], x[c], x[d]);
    for lane in 0..N {
        va[lane] = va[lane].wrapping_add(vb[lane]);
        vd[lane] = (vd[lane] ^ va[lane]).rotate_left(16);
        vc[lane] = vc[lane].wrapping_add(vd[lane]);
        vb[lane] = (vb[lane] ^ vc[lane]).rotate_left(12);
        va[lane] = va[lane].wrapping_add(vb[lane]);
        vd[lane] = (vd[lane] ^ va[lane]).rotate_left(8);
        vc[lane] = vc[lane].wrapping_add(vd[lane]);
        vb[lane] = (vb[lane] ^ vc[lane]).rotate_left(7);
    }
    (x[a], x[b], x[c], x[d]) = (va, vb, vc, vd);
}

/// The first sixteen bytes of ChaCha20 block zero of `key` for each of `nonces`.
fn masks<const N: usize>(
    key: &[u32; 8],
    nonces: &[[u8; NONCE_LEN]; N],
) -> [[u8; TRANSPORT_HEADER_LEN]; N] {
    const SIGMA: [u32; 4] = [0x6170_7865, 0x3320_646e, 0x7962_2d32, 0x6b20_6574];
    let mut state = [[0u32; N]; 16];
    for (word, value) in state.iter_mut().zip(SIGMA.iter().chain(key)) {
        *word = [*value; N];
    }
    for (lane, nonce) in nonces.iter().enumerate() {
        for (word, bytes) in state[13..].iter_mut().zip(nonce.as_chunks::<4>().0) {
            word[lane] = u32::from_le_bytes(*bytes);
        }
    }
    // Block zero's first four words are the rounds' output plus the constants; nothing else of
    // the input is needed after the rounds, so they run on the state itself.
    let x = &mut state;
    for _ in 0..10 {
        quarter(x, 0, 4, 8, 12);
        quarter(x, 1, 5, 9, 13);
        quarter(x, 2, 6, 10, 14);
        quarter(x, 3, 7, 11, 15);
        quarter(x, 0, 5, 10, 15);
        quarter(x, 1, 6, 11, 12);
        quarter(x, 2, 7, 8, 13);
        quarter(x, 3, 4, 9, 14);
    }
    std::array::from_fn(|lane| {
        let mut mask = [0u8; TRANSPORT_HEADER_LEN];
        for (word, bytes) in mask.as_chunks_mut::<4>().0.iter_mut().enumerate() {
            *bytes = x[word][lane].wrapping_add(SIGMA[word]).to_le_bytes();
        }
        mask
    })
}

/// The header masks of the first `count` of `nonces`: side by side when they are half of the
/// lanes or more, else one by one.
fn chunk_masks(
    key: &[u32; 8],
    nonces: &[[u8; NONCE_LEN]; LANES],
    count: usize,
) -> [[u8; TRANSPORT_HEADER_LEN]; LANES] {
    if count >= LANES / 2 {
        return masks(key, nonces);
    }
    let mut out = [[0u8; TRANSPORT_HEADER_LEN]; LANES];
    for (mask, nonce) in out.iter_mut().zip(nonces).take(count) {
        *mask = masks(key, &[*nonce])[0];
    }
    out
}

#[inline]
fn xor(data: &mut [u8], mask: &[u8; TRANSPORT_HEADER_LEN]) {
    data.iter_mut()
        .zip(mask)
        .for_each(|(byte, mask)| *byte ^= mask);
}

/// The nonce at the start of `datagram`, zeros where it is shorter.
#[inline]
fn nonce_of(datagram: &[u8]) -> [u8; NONCE_LEN] {
    match datagram.first_chunk::<NONCE_LEN>() {
        Some(nonce) => *nonce,
        None => {
            let mut nonce = [0u8; NONCE_LEN];
            nonce[..datagram.len()].copy_from_slice(datagram);
            nonce
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum Tag {
    Bytes(Vec<u8>),
    Random(usize),
    Letters(usize),
    Digits(usize),
    /// The time in seconds, four bytes big-endian.
    Time,
    /// A counter the kernel module starts at random per initiation and counts per signature
    /// datagram, four bytes big-endian.
    Counter,
    /// `<dz N>`, `<d>`, `<ds>`: what amneziawg-go writes for data there is none of in a
    /// signature datagram, `N` zeros.
    Zeros(usize),
}

/// A signature datagram, I1-I5: a sequence of tags.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Signature {
    tags: Vec<Tag>,
    len: usize,
}

impl Signature {
    /// Parses a specification as amneziawg-go does: what is outside `<...>` is ignored, a tag
    /// is a name and an argument. `None` when there is no tag: no datagram is sent.
    pub fn parse(spec: &str) -> Result<Option<Signature>, String> {
        let mut tags = Vec::new();
        let mut errors = Vec::new();
        let mut rest = spec;
        while let Some(start) = rest.find('<') {
            let Some(end) = rest[start..].find('>') else {
                return Err("missing enclosing >".to_string());
            };
            let body = &rest[start + 1..start + end];
            rest = &rest[start + end + 1..];
            let mut parts = body.split_whitespace();
            let Some(name) = parts.next() else {
                errors.push("empty tag".to_string());
                continue;
            };
            let value = parts.next().unwrap_or("");
            let length = || match value.parse::<i64>() {
                Ok(length) if length >= 0 => {
                    usize::try_from(length).map_err(|_| format!("<{name}>: {value} is too long"))
                }
                Ok(length) => Err(format!(
                    "<{name}>: length must not be negative, got {length}"
                )),
                Err(_) => Err(format!("<{name}>: `{value}` is no length")),
            };
            let tag = match name {
                "b" => {
                    let hex = value.strip_prefix("0x").unwrap_or(value);
                    if hex.is_empty() {
                        Err("<b>: empty argument".to_string())
                    } else if !hex.len().is_multiple_of(2) {
                        Err("<b>: odd amount of symbols".to_string())
                    } else if !hex.bytes().all(|byte| byte.is_ascii_hexdigit()) {
                        Err(format!("<b>: `{value}` is not hex"))
                    } else {
                        (0..hex.len())
                            .step_by(2)
                            .map(|at| {
                                u8::from_str_radix(&hex[at..at + 2], 16)
                                    .map_err(|_| format!("<b>: `{value}` is not hex"))
                            })
                            .collect::<Result<Vec<u8>, _>>()
                            .map(Tag::Bytes)
                    }
                }
                "t" => Ok(Tag::Time),
                "c" => Ok(Tag::Counter),
                "r" => length().map(Tag::Random),
                "rc" => length().map(Tag::Letters),
                "rd" => length().map(Tag::Digits),
                "d" | "ds" => Ok(Tag::Zeros(0)),
                "dz" => length().map(Tag::Zeros),
                other => Err(format!("unknown tag <{other}>")),
            };
            match tag {
                Ok(tag) => tags.push(tag),
                Err(error) => errors.push(error),
            }
        }
        if !errors.is_empty() {
            return Err(errors.join("; "));
        }
        if tags.is_empty() {
            return Ok(None);
        }
        let len = tags
            .iter()
            .map(|tag| match tag {
                Tag::Bytes(bytes) => bytes.len(),
                Tag::Random(len) | Tag::Letters(len) | Tag::Digits(len) | Tag::Zeros(len) => *len,
                Tag::Time | Tag::Counter => 4,
            })
            .fold(0, usize::saturating_add);
        if len > MAX_DATAGRAM {
            return Err(format!(
                "longer than the {MAX_DATAGRAM} bytes a UDP datagram carries"
            ));
        }
        Ok(Some(Signature { tags, len }))
    }

    /// Why the amneziawg kernel module would refuse this specification, if it would: it knows
    /// no `<d>`, `<ds>`, `<dz>`, wants `0x` before bytes and no argument to `<t>` and `<c>`.
    pub fn kernel_refusal(spec: &str) -> Option<String> {
        let mut rest = spec;
        while let Some(start) = rest.find('<') {
            let end = rest[start..].find('>')?;
            let body = &rest[start + 1..start + end];
            rest = &rest[start + end + 1..];
            let (name, value) = match body.split_once(' ') {
                Some((name, value)) => (name, Some(value)),
                None => (body, None),
            };
            let refused = match name {
                "b" => !value.is_some_and(|value| value.starts_with("0x")),
                "t" | "c" => value.is_some(),
                "r" | "rc" | "rd" => value.is_none_or(|value| value.parse::<u16>().is_err()),
                _ => true,
            };
            if refused {
                return Some(format!(
                    "the amneziawg kernel module does not take <{body}>"
                ));
            }
        }
        None
    }

    pub fn len(&self) -> usize {
        self.len
    }

    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// The datagram, with `counter` for `<c>`.
    pub fn write(&self, counter: u32, now: u32) -> Vec<u8> {
        let mut out = Vec::with_capacity(self.len);
        for tag in &self.tags {
            let at = out.len();
            match tag {
                Tag::Bytes(bytes) => out.extend_from_slice(bytes),
                Tag::Random(len) => {
                    out.resize(at + len, 0);
                    fill(&mut out[at..]);
                }
                Tag::Letters(len) => {
                    const LETTERS: &[u8; 52] =
                        b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ";
                    out.resize(at + len, 0);
                    fill(&mut out[at..]);
                    out[at..]
                        .iter_mut()
                        .for_each(|byte| *byte = LETTERS[usize::from(*byte) % LETTERS.len()]);
                }
                Tag::Digits(len) => {
                    out.resize(at + len, 0);
                    fill(&mut out[at..]);
                    out[at..]
                        .iter_mut()
                        .for_each(|byte| *byte = b'0' + *byte % 10);
                }
                Tag::Time => out.extend_from_slice(&now.to_be_bytes()),
                Tag::Counter => out.extend_from_slice(&counter.to_be_bytes()),
                Tag::Zeros(len) => out.resize(at + len, 0),
            }
        }
        out
    }
}

/// The parameters of an AmneziaWG interface that shape its datagrams. The default is plain
/// WireGuard.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Params {
    /// Jc, Jmin, Jmax.
    pub junk_count: u32,
    pub junk_min: u32,
    pub junk_max: u32,
    /// S1-S4: random bytes before initiations, responses, cookie replies and transport messages.
    pub prefix: [usize; 4],
    /// H1-H4.
    pub headers: [Range; 4],
    /// I1-I5.
    pub signatures: [Option<Signature>; 5],
    pub header_key: Option<[u8; 32]>,
    pub content_padding: Option<Range>,
    pub random_trailers: bool,
    pub disable_cookies: bool,
}

impl Default for Params {
    fn default() -> Params {
        Params {
            junk_count: 0,
            junk_min: 0,
            junk_max: 0,
            prefix: [0; 4],
            headers: [Range::one(1), Range::one(2), Range::one(3), Range::one(4)],
            signatures: Default::default(),
            header_key: None,
            content_padding: None,
            random_trailers: false,
            disable_cookies: false,
        }
    }
}

const fn index(kind: Kind) -> usize {
    kind as usize - 1
}

const fn message_len(kind: Kind) -> usize {
    match kind {
        Kind::Initiation => INITIATION_LEN,
        Kind::Response => RESPONSE_LEN,
        Kind::Cookie => COOKIE_LEN,
        Kind::Transport => TRANSPORT_MIN_LEN,
    }
}

impl Params {
    /// The checks amneziawg-go makes when it is configured.
    pub fn check(&self) -> Result<(), String> {
        for (one, first) in self.headers.iter().enumerate() {
            for (other, second) in self.headers.iter().enumerate().skip(one + 1) {
                if first.overlaps(second) {
                    return Err(format!(
                        "h{} and h{} overlap: headers must not overlap",
                        one + 1,
                        other + 1
                    ));
                }
            }
        }
        if self.header_key.is_some()
            && let Some(short) = self.prefix.iter().position(|len| *len < NONCE_LEN)
        {
            return Err(format!(
                "header_protection_key: s{} must be at least {NONCE_LEN}",
                short + 1
            ));
        }
        if self.junk_min > self.junk_max {
            return Err(format!(
                "jmin ({}) must not be greater than jmax ({})",
                self.junk_min, self.junk_max
            ));
        }
        Ok(())
    }

    /// Whether datagrams are plain WireGuard's.
    pub fn is_plain(&self) -> bool {
        *self == Params::default()
    }
}

/// AmneziaWG's [`Wire`].
pub struct Awg {
    params: Params,
    /// The header protection key as ChaCha20's key words.
    header_words: Option<[u32; 8]>,
}

impl Awg {
    pub fn new(params: Params) -> Result<Awg, String> {
        params.check()?;
        let header_words = params.header_key.map(|key| {
            std::array::from_fn(|index| {
                u32::from_le_bytes(
                    key[index * 4..index * 4 + 4]
                        .try_into()
                        .expect("four bytes"),
                )
            })
        });
        Ok(Awg {
            params,
            header_words,
        })
    }

    pub fn params(&self) -> &Params {
        &self.params
    }

    /// Bytes of random trailer after a handshake datagram of `size` bytes: below what is left of
    /// `window`.
    fn trailer(&self, size: usize, window: u32) -> usize {
        if !self.params.random_trailers {
            return 0;
        }
        let window = window as usize;
        if window < size {
            0
        } else {
            below(u32::try_from(window - size).unwrap_or(u32::MAX)) as usize
        }
    }

    /// `classify` with the keystream over the transport header the datagram's nonce gives.
    fn classify_masked(
        &self,
        datagram: &mut [u8],
        mask: &[u8; TRANSPORT_HEADER_LEN],
    ) -> Option<(Kind, usize)> {
        let size = datagram.len();
        if self.header_words.is_some() && size < NONCE_LEN {
            return None;
        }
        let hash: [u8; 4] = mask[..4].try_into().expect("four bytes");
        let trailers = self.params.random_trailers;
        let mut found = None;
        for kind in [Kind::Initiation, Kind::Response, Kind::Cookie] {
            let prefix = self.prefix_len(kind);
            let expected = prefix + message_len(kind);
            if (size == expected || trailers && size > expected)
                && self.params.headers[index(kind)].contains(Self::type_at(datagram, prefix, hash))
            {
                found = Some((kind, prefix));
                break;
            }
        }
        if found.is_none() {
            let prefix = self.params.prefix[3];
            if size >= prefix + TRANSPORT_MIN_LEN
                && self.params.headers[3].contains(Self::type_at(datagram, prefix, hash))
            {
                found = Some((Kind::Transport, prefix));
            }
        }
        let (kind, prefix) = found?;
        if let Some(key) = &self.params.header_key {
            if kind == Kind::Transport {
                xor(&mut datagram[prefix..prefix + TRANSPORT_HEADER_LEN], mask);
            } else {
                let (nonce, message) = datagram.split_at_mut(prefix);
                protect(key, &nonce[..NONCE_LEN], &mut message[..message_len(kind)]);
            }
        }
        Some((kind, prefix))
    }

    /// The type field after removing protection, `hash` being the keystream's first four bytes.
    #[inline]
    fn type_at(datagram: &[u8], at: usize, hash: [u8; 4]) -> u32 {
        let field: [u8; 4] = datagram[at..at + 4].try_into().expect("four bytes");
        u32::from_le_bytes(field) ^ u32::from_le_bytes(hash)
    }
}

impl Wire for Awg {
    #[inline]
    fn header(&self, kind: Kind) -> [u8; 4] {
        self.params.headers[index(kind)].pick().to_le_bytes()
    }

    #[inline]
    fn prefix_len(&self, kind: Kind) -> usize {
        self.params.prefix[index(kind)]
    }

    fn finish(&self, kind: Kind, datagram: &mut Vec<u8>, window: u32) {
        let prefix = self.prefix_len(kind);
        fill(&mut datagram[..prefix]);
        if let Some(key) = &self.params.header_key {
            let (nonce, message) = datagram.split_at_mut(prefix);
            protect(key, nonce, &mut message[..message_len(kind)]);
        }
        let size = datagram.len();
        let trailer = self.trailer(size, window);
        if trailer > 0 {
            datagram.resize(size + trailer, 0);
            fill(&mut datagram[size..]);
        }
    }

    #[inline]
    fn transport_padding(&self, len: usize, window: u32) -> Option<usize> {
        let size = len + TRANSPORT_MIN_LEN + self.params.prefix[3];
        let window = window as usize;
        if let Some(addition) = &self.params.content_padding {
            if window < size {
                return Some(0);
            }
            return Some((addition.pick() as usize).min(window - size));
        }
        if self.params.random_trailers {
            if window < size {
                return Some(0);
            }
            return Some(below(u32::try_from(window - size).unwrap_or(u32::MAX)) as usize);
        }
        None
    }

    fn varies(&self) -> bool {
        self.params.content_padding.is_some() || self.params.random_trailers
    }

    #[inline]
    fn finish_transport(&self, datagram: &mut [u8]) {
        let prefix = self.params.prefix[3];
        fill(&mut datagram[..prefix]);
        if let Some(key) = &self.header_words {
            let mask = masks(key, &[nonce_of(datagram)])[0];
            xor(&mut datagram[prefix..prefix + TRANSPORT_HEADER_LEN], &mask);
        }
    }

    fn finish_transports(&self, out: &mut [u8], stride: usize, lens: &[usize]) {
        let prefix = self.params.prefix[3];
        for index in 0..lens.len() {
            fill(&mut out[index * stride..index * stride + prefix]);
        }
        let Some(key) = &self.header_words else {
            return;
        };
        for first in (0..lens.len()).step_by(LANES) {
            let count = (lens.len() - first).min(LANES);
            let nonces = std::array::from_fn(|lane| {
                nonce_of(&out[(first + lane.min(count - 1)) * stride..])
            });
            for (lane, mask) in chunk_masks(key, &nonces, count)
                .iter()
                .enumerate()
                .take(count)
            {
                let at = (first + lane) * stride + prefix;
                xor(&mut out[at..at + TRANSPORT_HEADER_LEN], mask);
            }
        }
    }

    fn classify(&self, datagram: &mut [u8]) -> Option<(Kind, usize)> {
        let mask = match &self.header_words {
            Some(key) => masks(key, &[nonce_of(datagram)])[0],
            None => [0; TRANSPORT_HEADER_LEN],
        };
        self.classify_masked(datagram, &mask)
    }

    fn classify_batch(&self, batch: &mut [u8], step: usize, out: &mut Vec<Option<(Kind, usize)>>) {
        out.clear();
        let count = batch.len().div_ceil(step);
        for first in (0..count).step_by(LANES) {
            let chunk = (count - first).min(LANES);
            let masks = match &self.header_words {
                Some(key) => {
                    let nonces = std::array::from_fn(|lane| {
                        nonce_of(&batch[(first + lane.min(chunk - 1)) * step..])
                    });
                    chunk_masks(key, &nonces, chunk)
                }
                None => [[0; TRANSPORT_HEADER_LEN]; LANES],
            };
            for (lane, mask) in masks.iter().enumerate().take(chunk) {
                let at = (first + lane) * step;
                let end = (at + step).min(batch.len());
                out.push(self.classify_masked(&mut batch[at..end], mask));
            }
        }
    }

    #[expect(
        clippy::disallowed_methods,
        reason = "TAI64N timestamps must not step with the NTP offset"
    )]
    fn before_initiation(&self, out: &mut Vec<Vec<u8>>) {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |elapsed| elapsed.as_secs() as u32);
        let mut counter = below(u32::MAX);
        for signature in self.params.signatures.iter().flatten() {
            out.push(signature.write(counter, now));
            counter = counter.wrapping_add(1);
        }
        if self.params.junk_max == 0 {
            return;
        }
        for _ in 0..self.params.junk_count {
            let len = self.params.junk_min + below(self.params.junk_max - self.params.junk_min);
            let mut junk = vec![0u8; len as usize];
            fill(&mut junk);
            out.push(junk);
        }
    }

    fn cookies(&self) -> bool {
        !self.params.disable_cookies
    }

    fn plain(&self) -> bool {
        false
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::device::DEFAULT_WINDOW;

    /// Found by fuzzing: a byte tag with a character of more than one byte panicked.
    #[test]
    fn a_byte_tag_that_is_not_hex_is_refused() {
        for spec in ["<b \u{fffd}0>", "<b 0x\u{fffd}0>", "<b 0x+1>"] {
            assert!(Signature::parse(spec).is_err(), "{spec}");
        }
    }

    /// Found by fuzzing: the lengths added up past `usize`, and one alone aborted the process
    /// when the datagram was allocated.
    #[test]
    fn a_signature_no_datagram_carries_is_refused() {
        for spec in [
            "<rc 9000000000000000>",
            "<rc 9223372036854775807><r 9223372036854775807><rd 9>",
            "<dz 65508>",
            "<r 65503><t><c>",
        ] {
            assert!(Signature::parse(spec).is_err(), "{spec}");
        }
        for spec in ["<dz 65507>", "<r 65499><t><c>"] {
            let signature = Signature::parse(spec).unwrap().unwrap();
            assert_eq!(signature.write(0, 0).len(), MAX_DATAGRAM, "{spec}");
        }
    }

    #[test]
    fn masks_are_chacha20_block_zero() {
        let key: [u8; 32] = std::array::from_fn(|index| index as u8 * 3 + 1);
        let words = std::array::from_fn(|index| {
            u32::from_le_bytes(key[index * 4..index * 4 + 4].try_into().unwrap())
        });
        let nonces: [[u8; NONCE_LEN]; LANES] =
            std::array::from_fn(|lane| std::array::from_fn(|index| (lane * 31 + index * 7) as u8));
        let masks = masks(&words, &nonces);
        for (lane, nonce) in nonces.iter().enumerate() {
            let mut expected = [0u8; TRANSPORT_HEADER_LEN];
            protect(&key, nonce, &mut expected);
            assert_eq!(masks[lane], expected, "lane {lane}");
        }
    }

    // Datagrams amneziawg-go 3.1.20261116 builds with header protection: key 1..=32, the bytes
    // `i * 7 + 3` with the type field set, H1 100-200, H2 300, H3 400-401, H4 1000-2000, S1 16,
    // S2 13, S3 12, S4 20.
    const INITIATION: &str = "030a11181f262d343b424950575e656ca0ed706e8224a701622644e5d0224fba870b57511843d9f29e7a8ee228ddf0de35deab896c2b6a73dd3e79a114cc1741bb6562d0e2ac12c6b23a3b338a6503026d3d05aef3f61a728ef1c73aa99621f6a56cbbe14cf82d288862feedeebb174015b14aeb09c4db2a1323c9c50c0b80eea396dbe766f215b2aeca39ba78f6dde372267ba506f33739f40d2e1058e919cb3cfc1d5b";
    const RESPONSE: &str = "030a11181f262d343b424950571aec706e7733b22a5f09598ea5555aa1aa347a4a0db42c198355b3c93dca85a558c186b2593c7f9820d1648a21fb025ad61a0fcbf79b27edafd5c6d89f723639402268d586e10f59b3dedad15c6134ed885396fa598f5843954dc3c6";
    const COOKIE: &str = "030a11181f262d343b424950a7ec706e7ec8bb2d46026081bc5e23a6a32f737504af251e7a5eaac604c19ca251ba8fad5007769f39da9d8538f03b5ddf0106b4fe802eea96dedfd766792f3e";
    const TRANSPORT: &str = "030a11181f262d343b424950575e656c737a8188eae8706ea60083650e5a28f9f4066b9eff060d141b222930373e454c535a61686f767d848b9299a0a7aeb5bcc3cad1d8dfe6edf4fb020910171e252c333a41484f565d646b727980878e959ca3aab1b8bfc6cdd4dbe2e9f0f7fe050c131a21282f363d444b525960676e757c838a91989fa6adb4bbc2c9d0d7dee5ecf3fa01080f161d24";

    fn hex(text: &str) -> Vec<u8> {
        (0..text.len())
            .step_by(2)
            .map(|at| u8::from_str_radix(&text[at..at + 2], 16).unwrap())
            .collect()
    }

    fn params() -> Params {
        Params {
            prefix: [16, 13, 12, 20],
            headers: [
                Range {
                    first: 100,
                    last: 200,
                },
                Range::one(300),
                Range {
                    first: 400,
                    last: 401,
                },
                Range {
                    first: 1000,
                    last: 2000,
                },
            ],
            header_key: Some(std::array::from_fn(|index| index as u8 + 1)),
            ..Params::default()
        }
    }

    fn pattern(len: usize, prefix: usize, kind: u32) -> Vec<u8> {
        let mut bytes: Vec<u8> = (0..len).map(|index| (index * 7 + 3) as u8).collect();
        bytes[prefix..prefix + 4].copy_from_slice(&kind.to_le_bytes());
        bytes
    }

    #[test]
    fn protected_datagrams_of_amneziawg_go_are_classified_and_restored() {
        let awg = Awg::new(params()).unwrap();
        for (text, kind, prefix, value, protected) in [
            (INITIATION, Kind::Initiation, 16, 150, INITIATION_LEN),
            (RESPONSE, Kind::Response, 13, 300, RESPONSE_LEN),
            (COOKIE, Kind::Cookie, 12, 401, COOKIE_LEN),
            (TRANSPORT, Kind::Transport, 20, 1500, TRANSPORT_HEADER_LEN),
        ] {
            let mut datagram = hex(text);
            assert_eq!(
                awg.classify(&mut datagram),
                Some((kind, prefix)),
                "{kind:?}"
            );
            assert_eq!(datagram, pattern(datagram.len(), prefix, value), "{kind:?}");
            let mut again = datagram.clone();
            let (nonce, message) = again.split_at_mut(prefix);
            protect(
                awg.params().header_key.as_ref().unwrap(),
                nonce,
                &mut message[..protected],
            );
            assert_eq!(again, hex(text), "{kind:?} sealed as amneziawg-go seals it");
        }
    }

    #[test]
    fn batches_are_finished_and_classified_as_single_datagrams() {
        let awg = Awg::new(params()).unwrap();
        let stride = 100;
        for count in [1, 7, 8, 9, 16, 17, 40] {
            let lens: Vec<usize> = (0..count)
                .map(|index| if index + 1 == count { 60 } else { stride })
                .collect();
            let mut out = vec![0u8; count * stride];
            for (index, len) in lens.iter().enumerate() {
                out[index * stride..index * stride + len].copy_from_slice(&pattern(
                    *len,
                    20,
                    1500 + index as u32,
                ));
            }
            let plain = out.clone();
            awg.finish_transports(&mut out, stride, &lens);
            let datagram = |out: &[u8], index: usize| {
                out[index * stride..index * stride + lens[index]].to_vec()
            };
            for index in 0..count {
                let mut single = datagram(&out, index);
                assert_eq!(
                    awg.classify(&mut single),
                    Some((Kind::Transport, 20)),
                    "{count}: {index}"
                );
                assert_eq!(
                    single[20..],
                    datagram(&plain, index)[20..],
                    "{count}: {index}"
                );
            }
            let mut batch = out[..(count - 1) * stride + lens[count - 1]].to_vec();
            let mut classified = Vec::new();
            awg.classify_batch(&mut batch, stride, &mut classified);
            assert_eq!(
                classified,
                vec![Some((Kind::Transport, 20)); count],
                "{count}"
            );
            for index in 0..count {
                assert_eq!(
                    datagram(&batch, index)[20..],
                    datagram(&plain, index)[20..],
                    "{count}: {index}"
                );
            }
        }
    }

    #[test]
    fn finished_datagrams_classify_back() {
        let awg = Awg::new(Params {
            random_trailers: true,
            ..params()
        })
        .unwrap();
        for kind in [Kind::Initiation, Kind::Response, Kind::Cookie] {
            let prefix = awg.prefix_len(kind);
            let mut datagram = vec![0u8; prefix + message_len(kind)];
            datagram[prefix..prefix + 4].copy_from_slice(&awg.header(kind));
            datagram[prefix + 4..].fill(9);
            let message = datagram[prefix..].to_vec();
            awg.finish(kind, &mut datagram, DEFAULT_WINDOW);
            assert!(
                datagram.len() <= DEFAULT_WINDOW as usize,
                "{kind:?}: trailer within the window"
            );
            assert_ne!(datagram[prefix..prefix + message.len()], message[..]);
            assert_eq!(awg.classify(&mut datagram), Some((kind, prefix)));
            assert_eq!(datagram[prefix..prefix + message.len()], message[..]);
        }
    }

    #[test]
    fn signatures_parse_as_amneziawg_go_parses_them() {
        let signature = Signature::parse("junk<b 0x0102ff> x <dz 3><d><ds><b abcd>")
            .unwrap()
            .unwrap();
        assert_eq!(signature.write(0, 0), hex("0102ff000000abcd"));
        for bad in ["<x 1>", "<r -1>", "<b 0x1>", "<>", "<r", "<rc>"] {
            assert!(Signature::parse(bad).is_err(), "{bad}");
        }
        assert_eq!(Signature::parse("plain text"), Ok(None));
        let signature = Signature::parse("<c><t><r 3><rc 5><rd 4>")
            .unwrap()
            .unwrap();
        let written = signature.write(7, 0x0102_0304);
        assert_eq!(written.len(), 20);
        assert_eq!(written[..8], [0, 0, 0, 7, 1, 2, 3, 4]);
        assert!(written[11..16].iter().all(u8::is_ascii_alphabetic));
        assert!(written[16..].iter().all(u8::is_ascii_digit));
        assert_eq!(
            Signature::kernel_refusal("<b 0x01><c><t><r 2><rc 3><rd 4>"),
            None
        );
        for refused in ["<b 01>", "<dz 3>", "<d>", "<t 1>"] {
            assert!(Signature::kernel_refusal(refused).is_some(), "{refused}");
        }
    }

    #[test]
    fn checks_are_amneziawg_go_s() {
        assert!(Params::default().is_plain());
        assert!(
            Params {
                headers: [
                    Range { first: 1, last: 2 },
                    Range::one(2),
                    Range::one(3),
                    Range::one(4)
                ],
                ..Params::default()
            }
            .check()
            .is_err()
        );
        assert!(
            Params {
                header_key: Some([1; 32]),
                prefix: [12, 12, 12, 11],
                ..Params::default()
            }
            .check()
            .is_err()
        );
        assert!(
            Params {
                junk_min: 2,
                junk_max: 1,
                ..Params::default()
            }
            .check()
            .is_err()
        );
        let range = Range { first: 5, last: 6 };
        assert!(
            (0..100)
                .map(|_| range.pick())
                .all(|value| range.contains(value))
        );
        assert_eq!(Range::parse(" 7-9 "), Ok(Some(range_of(7, 9))));
        assert!(Range::parse("9-7").is_err());
    }

    fn range_of(first: u32, last: u32) -> Range {
        Range { first, last }
    }

    #[test]
    fn transport_padding_stays_within_the_window() {
        let awg = Awg::new(Params {
            content_padding: Some(Range {
                first: 10,
                last: 1000,
            }),
            prefix: [0, 0, 0, 8],
            ..Params::default()
        })
        .unwrap();
        for _ in 0..100 {
            let padding = awg.transport_padding(100, 300).unwrap();
            assert!((10..=300 - 140).contains(&padding), "{padding}");
        }
        assert_eq!(awg.transport_padding(400, 300), Some(0));
        assert_eq!(
            Awg::new(Params::default())
                .unwrap()
                .transport_padding(100, 300),
            None
        );
    }
}
