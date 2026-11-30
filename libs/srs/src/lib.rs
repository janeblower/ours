//! sing-box's binary rule-set format (`.srs`, `common/srs` in sing-box 1.14.4), and the matchers
//! its rules are stored as: domains in a succinct trie, AdGuard rules in another, addresses as
//! ranges.
//!
//! A file is `SRS`, a version byte, then a zlib stream: the number of rules, then each rule. A
//! default rule is a list of items, each a type byte and its values, ended by `0xff` and the
//! invert flag; a logical rule is its mode, its rules and the invert flag.

#[cfg(feature = "binary")]
mod binary;
mod succinct;
#[cfg(feature = "binary")]
mod varbin;
#[cfg(feature = "binary")]
pub use binary::read;
#[cfg(feature = "binary")]
mod write;
#[cfg(feature = "binary")]
pub use write::write;

use std::net::IpAddr;

pub use succinct::{AdGuardMatcher, Matcher, MatcherBuilder, TAG_LIMIT, TaggedSet};

/// The newest binary rule-set version.
pub const VERSION_CURRENT: u8 = 5;

pub struct RuleSet {
    pub version: u8,
    pub rules: Vec<Rule>,
}

pub enum Rule {
    Default(Box<DefaultRule>),
    Logical(LogicalRule),
}

pub struct LogicalRule {
    /// `and`, else `or`.
    pub and: bool,
    pub rules: Vec<Rule>,
    pub invert: bool,
}

/// A default rule's items. Domains and addresses come as matchers, the rest as written.
#[derive(Default)]
pub struct DefaultRule {
    pub query_type: Vec<u16>,
    pub network: Vec<String>,
    pub domain: Option<Matcher>,
    pub domain_keyword: Vec<String>,
    pub domain_regex: Vec<String>,
    pub source_ip_cidr: Option<IpSet>,
    pub ip_cidr: Option<IpSet>,
    pub source_port: Vec<u16>,
    pub source_port_range: Vec<String>,
    pub port: Vec<u16>,
    pub port_range: Vec<String>,
    pub process_name: Vec<String>,
    pub process_path: Vec<String>,
    pub process_path_regex: Vec<String>,
    pub package_name: Vec<String>,
    pub package_name_regex: Vec<String>,
    pub network_type: Vec<u8>,
    pub network_is_expensive: bool,
    pub network_is_constrained: bool,
    pub wifi_ssid: Vec<String>,
    pub wifi_bssid: Vec<String>,
    /// By interface type.
    pub network_interface_address: Vec<(u8, Vec<Prefix>)>,
    pub default_interface_address: Vec<Prefix>,
    pub adguard_domain: Option<AdGuardMatcher>,
    pub invert: bool,
}

/// An address and a prefix length, as written: the length is not checked against the address.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Prefix {
    pub address: IpAddr,
    pub bits: u8,
}

/// Address ranges, merged and sorted for a binary search.
pub struct IpSet {
    v4: Vec<(u32, u32)>,
    v6: Vec<(u128, u128)>,
}

impl IpSet {
    /// Prefixes and single addresses, as sing-box takes them; a prefix with host bits set
    /// covers its whole network.
    pub fn parse(entries: &[String]) -> Result<IpSet, String> {
        let mut ranges = Vec::with_capacity(entries.len());
        for entry in entries {
            let bad = || format!("`{entry}` is not an IP address or prefix");
            let (address, bits) = match entry.split_once('/') {
                Some((address, bits)) => (address, Some(bits.parse::<u32>().map_err(|_| bad())?)),
                None => (entry.as_str(), None),
            };
            let address: IpAddr = address.parse().map_err(|_| bad())?;
            let width = if address.is_ipv4() { 32 } else { 128 };
            let bits = bits.unwrap_or(width);
            if bits > width {
                return Err(bad());
            }
            ranges.push(prefix_range(address, bits));
        }
        IpSet::from_ranges(ranges)
    }

    /// Prefixes as an address and a length no longer than it.
    pub fn from_prefixes(prefixes: impl IntoIterator<Item = (IpAddr, u8)>) -> IpSet {
        let ranges = prefixes
            .into_iter()
            .map(|(address, bits)| prefix_range(address, u32::from(bits)));
        IpSet::from_ranges(ranges).expect("a prefix is a range in one family")
    }

    /// Ranges from first to last address. One that starts in one family and ends in the other
    /// is refused: netipx never writes one.
    pub fn from_ranges(
        ranges: impl IntoIterator<Item = (IpAddr, IpAddr)>,
    ) -> Result<IpSet, String> {
        let (mut v4, mut v6) = (Vec::new(), Vec::new());
        for range in ranges {
            match range {
                (IpAddr::V4(from), IpAddr::V4(to)) if from <= to => {
                    v4.push((u32::from(from), u32::from(to)))
                }
                (IpAddr::V6(from), IpAddr::V6(to)) if from <= to => {
                    v6.push((u128::from(from), u128::from(to)))
                }
                (from, to) => return Err(format!("invalid address range: {from}-{to}")),
            }
        }
        Ok(IpSet {
            v4: merge(v4, |end| end.checked_add(1)),
            v6: merge(v6, |end| end.checked_add(1)),
        })
    }

    pub fn contains(&self, ip: IpAddr) -> bool {
        match ip {
            IpAddr::V4(v4) => within(&self.v4, u32::from(v4)),
            IpAddr::V6(v6) => within(&self.v6, u128::from(v6)),
        }
    }

    /// The ranges, IPv4 first.
    pub fn ranges(&self) -> impl Iterator<Item = (IpAddr, IpAddr)> + '_ {
        let v4 = self
            .v4
            .iter()
            .map(|&(from, to)| (IpAddr::V4(from.into()), IpAddr::V4(to.into())));
        v4.chain(
            self.v6
                .iter()
                .map(|&(from, to)| (IpAddr::V6(from.into()), IpAddr::V6(to.into()))),
        )
    }
}

fn prefix_range(address: IpAddr, bits: u32) -> (IpAddr, IpAddr) {
    match address {
        IpAddr::V4(ip) => {
            let host = u32::MAX.checked_shr(bits).unwrap_or(0);
            let value = u32::from(ip);
            (
                IpAddr::V4((value & !host).into()),
                IpAddr::V4((value | host).into()),
            )
        }
        IpAddr::V6(ip) => {
            let host = u128::MAX.checked_shr(bits).unwrap_or(0);
            let value = u128::from(ip);
            (
                IpAddr::V6((value & !host).into()),
                IpAddr::V6((value | host).into()),
            )
        }
    }
}

/// Sorts ranges and joins those that overlap or touch; `after` is the value after another.
fn merge<T: Ord + Copy>(mut ranges: Vec<(T, T)>, after: fn(T) -> Option<T>) -> Vec<(T, T)> {
    ranges.sort_unstable();
    let mut merged: Vec<(T, T)> = Vec::with_capacity(ranges.len());
    for (start, end) in ranges {
        match merged.last_mut() {
            Some(last) if after(last.1).is_none_or(|next| start <= next) => {
                last.1 = last.1.max(end)
            }
            _ => merged.push((start, end)),
        }
    }
    merged.shrink_to_fit();
    merged
}

fn within<T: Ord + Copy>(ranges: &[(T, T)], value: T) -> bool {
    let index = ranges.partition_point(|&(start, _)| start <= value);
    index > 0 && value <= ranges[index - 1].1
}

#[cfg(test)]
mod tests {
    use super::*;

    fn strings(values: &[&str]) -> Vec<String> {
        values.iter().map(ToString::to_string).collect()
    }

    #[test]
    fn address_sets_cover_whole_networks() {
        let set = IpSet::parse(&strings(&["10.1.2.3/8", "192.0.2.1", "2001:db8::/32"])).unwrap();
        assert!(set.contains("10.255.0.1".parse().unwrap()));
        assert!(!set.contains("11.0.0.0".parse().unwrap()));
        assert!(set.contains("192.0.2.1".parse().unwrap()));
        assert!(set.contains("2001:db8:ffff::1".parse().unwrap()));
        assert!(!set.contains("2001:db9::1".parse().unwrap()));
        assert!(
            IpSet::parse(&strings(&["0.0.0.0/0"]))
                .unwrap()
                .contains("8.8.8.8".parse().unwrap())
        );
        assert!(
            IpSet::parse(&strings(&["::/0"]))
                .unwrap()
                .contains("::1".parse().unwrap())
        );
        let set = IpSet::parse(&strings(&["192.0.2.1", "192.0.2.3"])).unwrap();
        assert!(!set.contains("192.0.2.2".parse().unwrap()));
        assert!(IpSet::parse(&strings(&["10.0.0.0/33"])).is_err());
        assert!(IpSet::parse(&strings(&["example.com"])).is_err());
    }

    #[test]
    fn adjacent_ranges_merge() {
        let set = IpSet::parse(&strings(&[
            "10.0.0.0/25",
            "10.0.0.128/25",
            "255.255.255.255",
        ]))
        .unwrap();
        assert_eq!(
            set.v4,
            vec![(0x0a00_0000, 0x0a00_00ff), (u32::MAX, u32::MAX)]
        );
    }
}
