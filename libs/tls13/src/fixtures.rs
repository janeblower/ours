//! uTLS's ClientHellos and the comparison of a hello with them, for tests here and in the crates
//! that send hellos through this one.

use super::codec::Reader;
use super::hello::{CLIENT_HELLO, Ext, GREASE};

/// Hellos uTLS v1.8.7 built for `example.com`, three of each preset (`chrome_131` is its
/// `HelloChrome_131`, one of the Chromes of `randomized`); Firefox 148's and Safari 26.3's by
/// Xray's uTLS (refraction-networking/utls v1.8.3-0.20260301010127-aa6edf4b11af).
const UTLS_HELLOS: &str = include_str!("testdata/utls-hellos.txt");

/// The fixtures as (preset name, hello message).
pub fn utls_hellos() -> impl Iterator<Item = (&'static str, Vec<u8>)> {
    UTLS_HELLOS.lines().map(|line| {
        let (name, hex) = line.split_once(' ').unwrap();
        (
            name,
            (0..hex.len())
                .step_by(2)
                .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
                .collect(),
        )
    })
}

pub fn is_grease(value: u16) -> bool {
    value & 0x0f0f == 0x0a0a && value >> 8 == value & 0xff
}

/// The hello with what is random in it masked: GREASE values, key share data, the GREASE ECH
/// and the random and session ID, which are left out.
pub fn normalize(hello: &[u8]) -> (Vec<u16>, Vec<(u16, Vec<u8>)>) {
    let mut r = Reader::new(hello);
    assert_eq!(r.u8().unwrap(), CLIENT_HELLO);
    let mut r = Reader::new(r.u24_prefixed().unwrap());
    assert_eq!(r.u16().unwrap(), 0x0303);
    r.take(32).unwrap();
    assert_eq!(r.u8_prefixed().unwrap().len(), 32);
    let mut ciphers = Reader::new(r.u16_prefixed().unwrap());
    let mut suites = Vec::new();
    while !ciphers.is_empty() {
        let suite = ciphers.u16().unwrap();
        suites.push(if is_grease(suite) { GREASE } else { suite });
    }
    assert_eq!(r.u8_prefixed().unwrap(), [0]);
    let mut extensions = Reader::new(r.u16_prefixed().unwrap());
    assert!(r.is_empty());
    let mut normalized = Vec::new();
    while !extensions.is_empty() {
        let kind = extensions.u16().unwrap();
        let body = extensions.u16_prefixed().unwrap();
        let kind = if is_grease(kind) { GREASE } else { kind };
        let body = match kind {
            0x000a | 0x002b | 0x000d => {
                let prefix = if kind == 0x002b { 1 } else { 2 };
                let pairs = body[prefix..].chunks(2).flat_map(|pair| {
                    if is_grease(u16::from_be_bytes([pair[0], pair[1]])) {
                        [0x0a, 0x0a].to_vec()
                    } else {
                        pair.to_vec()
                    }
                });
                body[..prefix].iter().copied().chain(pairs).collect()
            }
            0x0033 => {
                let mut shares = Reader::new(&body[2..]);
                let mut masked = Vec::new();
                while !shares.is_empty() {
                    let group = shares.u16().unwrap();
                    let data = shares.u16_prefixed().unwrap();
                    let group = if is_grease(group) { GREASE } else { group };
                    masked.extend_from_slice(&group.to_be_bytes());
                    masked.extend_from_slice(&(data.len() as u16).to_be_bytes());
                }
                masked
            }
            0xfe0d => {
                assert_eq!(&body[..3], &[0, 0, 1]);
                assert!(matches!(u16::from_be_bytes([body[3], body[4]]), 1 | 3));
                assert_eq!(&body[6..8], &[0, 32]);
                let payload = u16::from_be_bytes([body[40], body[41]]);
                assert_eq!(usize::from(payload), body.len() - 42);
                Vec::new()
            }
            _ => body.to_vec(),
        };
        normalized.push((kind, body));
    }
    (suites, normalized)
}

/// The preset a fixture is named after.
pub fn preset(name: &str) -> &'static super::hello::Preset {
    match name {
        "chrome_131" => &super::presets::CHROME_131,
        _ => super::presets::by_name(name).unwrap(),
    }
}

/// Asserts that `ours`, a hello of the named preset, is uTLS's `expected` up to what is random:
/// Chrome's shuffled extension order and, without a GREASE ECH, nothing else either, so the
/// lengths match too. `case` names the comparison in a failure.
pub fn assert_matches_utls(case: &str, name: &str, ours: &[u8], expected: &[u8]) {
    let preset = preset(name);
    let (expected_suites, mut expected_extensions) = normalize(expected);
    let (suites, mut extensions) = normalize(ours);
    assert_eq!(suites, expected_suites, "{case}");
    if preset.shuffle {
        for list in [&extensions, &expected_extensions] {
            assert_eq!(list.first().map(|(kind, _)| *kind), Some(GREASE), "{case}");
            assert_eq!(list.last().map(|(kind, _)| *kind), Some(GREASE), "{case}");
        }
        extensions.sort();
        expected_extensions.sort();
    } else if !preset
        .extensions
        .iter()
        .any(|ext| matches!(ext, Ext::GreaseEch(..)))
    {
        assert_eq!(ours.len(), expected.len(), "{case}");
    }
    assert_eq!(extensions, expected_extensions, "{case}");
}
