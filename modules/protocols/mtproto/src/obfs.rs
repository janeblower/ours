//! obfuscated2: the 64 bytes a connection starts with, whose middle keys AES-256-CTR for each
//! direction, read forward for one and backward for the other, and whose tail says the transport
//! and the datacenter under that cipher.

use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use ctr::cipher::{KeyIvInit, StreamCipher};
use sha2::{Digest, Sha256};

pub type Ctr = ctr::Ctr128BE<aes::Aes256>;

/// Applies `first`'s keystream and then `second`'s to `data` in one pass over it. The ctr crate
/// XORs a byte at a time, and release builds are linked with LTO at `opt-level = "s"`, which
/// vectorizes no loop: written out first, the keystreams are XORed here a word at a time.
pub fn apply_both(first: &mut Ctr, second: &mut Ctr, data: &mut [u8]) {
    const CHUNK: usize = 2048;
    let (mut a, mut b) = ([0u8; CHUNK], [0u8; CHUNK]);
    for chunk in data.chunks_mut(CHUNK) {
        let (a, b) = (&mut a[..chunk.len()], &mut b[..chunk.len()]);
        first.write_keystream(a);
        second.write_keystream(b);
        let (words, tail) = chunk.as_chunks_mut::<16>();
        let ((a_words, a_tail), (b_words, b_tail)) = (a.as_chunks::<16>(), b.as_chunks::<16>());
        for ((word, a), b) in words.iter_mut().zip(a_words).zip(b_words) {
            let xored =
                u128::from_ne_bytes(*word) ^ u128::from_ne_bytes(*a) ^ u128::from_ne_bytes(*b);
            *word = xored.to_ne_bytes();
        }
        for ((byte, a), b) in tail.iter_mut().zip(a_tail).zip(b_tail) {
            *byte ^= a ^ b;
        }
    }
}

pub const HANDSHAKE: usize = 64;
/// abridged, intermediate and padded intermediate.
const TAGS: [[u8; 4]; 3] = [[0xef; 4], [0xee; 4], [0xdd; 4]];

const DATACENTERS: [Ipv4Addr; 5] = [
    Ipv4Addr::new(149, 154, 175, 50),
    Ipv4Addr::new(149, 154, 167, 51),
    Ipv4Addr::new(149, 154, 175, 100),
    Ipv4Addr::new(149, 154, 167, 91),
    Ipv4Addr::new(149, 154, 171, 5),
];

const DATACENTERS_V6: [Ipv6Addr; 5] = [
    Ipv6Addr::new(0x2001, 0xb28, 0xf23d, 0xf001, 0, 0, 0, 0xa),
    Ipv6Addr::new(0x2001, 0x67c, 0x4e8, 0xf002, 0, 0, 0, 0xa),
    Ipv6Addr::new(0x2001, 0xb28, 0xf23d, 0xf003, 0, 0, 0, 0xa),
    Ipv6Addr::new(0x2001, 0x67c, 0x4e8, 0xf004, 0, 0, 0, 0xa),
    Ipv6Addr::new(0x2001, 0xb28, 0xf23f, 0xf005, 0, 0, 0, 0xa),
];

pub struct Accepted {
    pub tag: [u8; 4],
    pub dc: i16,
    /// Decrypts what the client sends, encrypts what it receives.
    pub read: Ctr,
    pub write: Ctr,
}

pub struct Connect {
    /// What goes to the datacenter first.
    pub header: [u8; HANDSHAKE],
    pub write: Ctr,
    pub read: Ctr,
}

fn cipher(key_iv: &[u8], secret: Option<&[u8; 16]>) -> Ctr {
    let mut key: [u8; 32] = key_iv[..32].try_into().expect("48 bytes");
    if let Some(secret) = secret {
        key = Sha256::new()
            .chain_update(key)
            .chain_update(secret)
            .finalize()
            .into();
    }
    let iv: [u8; 16] = key_iv[32..48].try_into().expect("48 bytes");
    Ctr::new(&key.into(), &iv.into())
}

/// The cipher of the side that sent `nonce`, then the other side's.
pub fn pair(nonce: &[u8; HANDSHAKE], secret: Option<&[u8; 16]>) -> (Ctr, Ctr) {
    let mut reversed: [u8; 48] = nonce[8..56].try_into().expect("48 bytes");
    reversed.reverse();
    (cipher(&nonce[8..56], secret), cipher(&reversed, secret))
}

/// The client's handshake under `secret`, if it names a transport.
pub fn accept(handshake: &[u8; HANDSHAKE], secret: &[u8; 16]) -> Option<Accepted> {
    let (mut read, write) = pair(handshake, Some(secret));
    let mut plain = *handshake;
    read.apply_keystream(&mut plain);
    let tag: [u8; 4] = plain[56..60].try_into().ok()?;
    TAGS.contains(&tag).then(|| Accepted {
        tag,
        dc: i16::from_le_bytes([plain[60], plain[61]]),
        read,
        write,
    })
}

/// A handshake to a datacenter for the client's transport, as Telegram's clients make one: none
/// that could read as another protocol's first bytes.
pub fn connect(tag: [u8; 4]) -> io::Result<Connect> {
    const RESERVED: [&[u8; 4]; 7] = [
        b"HEAD",
        b"POST",
        b"GET ",
        b"OPTI",
        &[0xee; 4],
        &[0xdd; 4],
        &[0x16, 0x03, 0x01, 0x02],
    ];
    let mut nonce = [0u8; HANDSHAKE];
    loop {
        getrandom::fill(&mut nonce)
            .map_err(|error| io::Error::other(format!("random: {error}")))?;
        if nonce[0] != 0xef
            && !RESERVED.iter().any(|reserved| reserved[..] == nonce[..4])
            && nonce[4..8] != [0; 4]
        {
            break;
        }
    }
    nonce[56..60].copy_from_slice(&tag);
    let (mut write, read) = pair(&nonce, None);
    let mut encrypted = nonce;
    write.apply_keystream(&mut encrypted);
    nonce[56..].copy_from_slice(&encrypted[56..]);
    Ok(Connect {
        header: nonce,
        write,
        read,
    })
}

/// Negative indices are the same datacenter's media servers; an index past the five goes to the
/// second, as Telegram's MTProxy sends it.
pub fn datacenter(dc: i16, ipv6: bool) -> SocketAddr {
    let index = usize::from(dc.unsigned_abs()).wrapping_sub(1);
    let index = if index < DATACENTERS.len() { index } else { 1 };
    let ip = if ipv6 {
        IpAddr::V6(DATACENTERS_V6[index])
    } else {
        IpAddr::V4(DATACENTERS[index])
    };
    SocketAddr::new(ip, 443)
}

/// A client's handshake to `secret`, then its ciphers: to the server, from it.
#[cfg(test)]
pub fn client(secret: &[u8; 16], tag: [u8; 4], dc: i16) -> ([u8; HANDSHAKE], Ctr, Ctr) {
    let mut nonce = [7u8; HANDSHAKE];
    nonce[56..60].copy_from_slice(&tag);
    nonce[60..62].copy_from_slice(&dc.to_le_bytes());
    let (mut write, read) = pair(&nonce, Some(secret));
    let mut encrypted = nonce;
    write.apply_keystream(&mut encrypted);
    nonce[56..].copy_from_slice(&encrypted[56..]);
    (nonce, write, read)
}

/// The ciphers a datacenter takes from a handshake that comes to it: from the proxy, to it.
#[cfg(test)]
pub fn datacenter_side(header: &[u8; HANDSHAKE]) -> (Ctr, Ctr) {
    pair(header, None)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accepts_only_its_secret() {
        let (handshake, ..) = client(&[1; 16], [0xdd; 4], -2);
        let accepted = accept(&handshake, &[1; 16]).expect("own secret");
        assert_eq!((accepted.tag, accepted.dc), ([0xdd; 4], -2));
        assert!(accept(&handshake, &[2; 16]).is_none());
        assert_eq!(datacenter(-2, false), datacenter(2, false));
        assert_eq!(datacenter(203, false), datacenter(2, false));
        assert_eq!(datacenter(203, true), datacenter(2, true));
        assert!(datacenter(5, true).is_ipv6() && datacenter(5, false).is_ipv4());
    }

    #[test]
    fn both_keystreams_as_one_after_the_other() {
        let new = |key: u8| Ctr::new(&[key; 32].into(), &[key; 16].into());
        let (mut a, mut b, mut c, mut d) = (new(1), new(2), new(1), new(2));
        let data: Vec<u8> = (0..20_000u32).map(|i| (i * 31) as u8).collect();
        let (mut both, mut each) = (data.clone(), data);
        let mut at = 0;
        for length in [0, 1, 15, 17, 2047, 2049, 5000, 10_871] {
            apply_both(&mut a, &mut b, &mut both[at..at + length]);
            c.apply_keystream(&mut each[at..at + length]);
            d.apply_keystream(&mut each[at..at + length]);
            at += length;
        }
        assert_eq!(at, both.len());
        assert!(both == each, "keystreams differ");
    }
}
