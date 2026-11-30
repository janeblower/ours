//! Writes geosite and geoip files from structured values the way Xray's protobuf does, and reads
//! them back: every entry is found by its code in any case, with the domains its attributes
//! select and the prefixes and flag it was written with.

#![no_main]

use std::net::IpAddr;

use arbitrary::Arbitrary;
use libfuzzer_sys::fuzz_target;
use ours_geodat::{Cidr, Domain, DomainType, Entry, Selector, codes, find};

const ENTRIES: usize = 8;
const ITEMS: usize = 16;
const ATTRS: [&str; 2] = ["cn", "ads"];

type Raw = (Option<[u8; 16]>, [u8; 4], u8);

#[derive(Arbitrary, Debug)]
struct Site {
    domains: Vec<(u8, String, Vec<bool>)>,
}

#[derive(Arbitrary, Debug)]
struct Ips {
    cidrs: Vec<Raw>,
    reverse: bool,
}

#[derive(Arbitrary, Debug)]
struct Input {
    sites: Vec<Site>,
    ips: Vec<Ips>,
}

fn varint(out: &mut Vec<u8>, mut value: u64) {
    while value >= 0x80 {
        out.push(value as u8 | 0x80);
        value >>= 7;
    }
    out.push(value as u8);
}

fn bytes(out: &mut Vec<u8>, field: u64, value: &[u8]) {
    varint(out, field << 3 | 2);
    varint(out, value.len() as u64);
    out.extend_from_slice(value);
}

fn number(out: &mut Vec<u8>, field: u64, value: u64) {
    varint(out, field << 3);
    varint(out, value);
}

fn kind(value: u8) -> (u64, DomainType) {
    match value % 4 {
        0 => (0, DomainType::Keyword),
        1 => (1, DomainType::Regex),
        2 => (2, DomainType::Suffix),
        _ => (3, DomainType::Full),
    }
}

fn cidr_of(raw: &Raw) -> Cidr {
    match raw.0 {
        Some(v6) => Cidr {
            ip: IpAddr::from(v6),
            prefix: raw.2 % 129,
        },
        None => Cidr {
            ip: IpAddr::from(raw.1),
            prefix: raw.2 % 33,
        },
    }
}

/// A domain of the default type with no value and no attributes writes as an empty item, which
/// reads as no item at all.
fn written(domain: &(u8, String, Vec<bool>)) -> bool {
    kind(domain.0).0 != 0 || !domain.1.is_empty() || domain.2.iter().take(ATTRS.len()).any(|a| *a)
}

fn wanted(site: &Site, attr: Option<usize>) -> Vec<Domain> {
    site.domains
        .iter()
        .take(ITEMS)
        .filter(|domain| written(domain))
        .filter(|(_, _, attrs)| attr.is_none_or(|at| attrs.get(at) == Some(&true)))
        .map(|(value_kind, value, _)| Domain {
            kind: kind(*value_kind).1,
            value: value.clone(),
        })
        .collect()
}

fuzz_target!(|input: Input| {
    let mut sites = Vec::new();
    let mut ips = Vec::new();
    for (index, site) in input.sites.iter().take(ENTRIES).enumerate() {
        let mut entry = Vec::new();
        bytes(&mut entry, 1, format!("S{index}").as_bytes());
        for (value_kind, value, attrs) in site.domains.iter().take(ITEMS).filter(|d| written(d)) {
            let mut item = Vec::new();
            let (wire, _) = kind(*value_kind);
            if wire != 0 {
                number(&mut item, 1, wire);
            }
            if !value.is_empty() {
                bytes(&mut item, 2, value.as_bytes());
            }
            for (at, attr) in ATTRS.iter().enumerate() {
                if attrs.get(at) == Some(&true) {
                    let mut attribute = Vec::new();
                    bytes(&mut attribute, 1, attr.as_bytes());
                    number(&mut attribute, 2, 1);
                    bytes(&mut item, 3, &attribute);
                }
            }
            bytes(&mut entry, 2, &item);
        }
        bytes(&mut sites, 1, &entry);
    }
    for (index, ip) in input.ips.iter().take(ENTRIES).enumerate() {
        let mut entry = Vec::new();
        bytes(&mut entry, 1, format!("I{index}").as_bytes());
        for raw in ip.cidrs.iter().take(ITEMS) {
            let cidr = cidr_of(raw);
            let mut item = Vec::new();
            match cidr.ip {
                IpAddr::V4(v4) => bytes(&mut item, 1, &v4.octets()),
                IpAddr::V6(v6) => bytes(&mut item, 1, &v6.octets()),
            }
            if cidr.prefix != 0 {
                number(&mut item, 2, u64::from(cidr.prefix));
            }
            bytes(&mut entry, 2, &item);
        }
        if ip.reverse {
            number(&mut entry, 3, 1);
        }
        bytes(&mut ips, 1, &entry);
    }

    assert_eq!(codes(&sites).unwrap().len(), input.sites.len().min(ENTRIES));
    assert_eq!(codes(&ips).unwrap().len(), input.ips.len().min(ENTRIES));
    for (index, site) in input.sites.iter().take(ENTRIES).enumerate() {
        for (text, attr) in [
            (format!("s{index}"), None),
            (format!("s{index}@cn"), Some(0)),
        ] {
            match find(&sites, &Selector::parse(&text).unwrap()) {
                Ok(Entry::Site(domains)) => assert_eq!(domains, wanted(site, attr), "{text}"),
                other => panic!("{text}: {other:?}"),
            }
        }
    }
    for (index, ip) in input.ips.iter().take(ENTRIES).enumerate() {
        for flip in [false, true] {
            let text = format!("{}i{index}", if flip { "!" } else { "" });
            if ip.cidrs.is_empty() && !ip.reverse {
                // Nothing is written that tells an empty address entry from an empty site.
                continue;
            }
            match find(&ips, &Selector::parse(&text).unwrap()) {
                Ok(Entry::Ip { cidrs, reverse }) => {
                    let want: Vec<Cidr> = ip.cidrs.iter().take(ITEMS).map(cidr_of).collect();
                    assert_eq!(cidrs, want, "{text}");
                    assert_eq!(reverse, ip.reverse != flip, "{text}");
                }
                other => panic!("{text}: {other:?}"),
            }
        }
    }
});
