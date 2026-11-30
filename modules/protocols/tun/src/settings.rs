//! The options of a `tun` inbound checked and put in the form the device, its routing and
//! `auto_redirect` are made from.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::time::Duration;

use crate::options::TunInboundOptions;
use ours_api::dispatch::UDP_TIMEOUT;
use ours_relay::udpnat::UdpNatConfig;

pub const DEFAULT_TABLE: u32 = 2022;
pub const DEFAULT_RULE_INDEX: u32 = 9000;
pub const DEFAULT_FALLBACK_RULE_INDEX: u32 = 32768;
pub const DEFAULT_INPUT_MARK: u32 = 0x2023;
pub const DEFAULT_OUTPUT_MARK: u32 = 0x2024;
pub const DEFAULT_RESET_MARK: u32 = 0x2025;
pub const DEFAULT_NFQUEUE: u16 = 100;
/// sing-box's MTU of a TUN device outside Android and Apple's Network Extension.
pub const DEFAULT_MTU: u32 = 65535;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DnsMode {
    Disabled,
    Native,
    Hijack,
}

/// A prefix as an address and its length.
pub type Net = (IpAddr, u8);

#[derive(Clone, Debug)]
pub struct Settings {
    /// Empty: the first free `tunN`.
    pub name: String,
    pub mtu: u32,
    pub inet4: Vec<(Ipv4Addr, u8)>,
    pub inet6: Vec<(Ipv6Addr, u8)>,
    pub dns_mode: DnsMode,
    pub dns_address: Vec<IpAddr>,
    pub auto_route: bool,
    pub strict_route: bool,
    pub auto_redirect: bool,
    /// Zero without `auto_route`: a free table is chosen.
    pub table: u32,
    pub rule_index: u32,
    pub fallback_rule_index: u32,
    pub input_mark: u32,
    pub output_mark: u32,
    pub reset_mark: u32,
    pub nfqueue: u16,
    pub exclude_mptcp: bool,
    pub loopback: Vec<IpAddr>,
    pub route_address: Vec<Net>,
    pub route_exclude_address: Vec<Net>,
    pub include_interface: Vec<String>,
    pub exclude_interface: Vec<String>,
    pub include_uid: Vec<(u32, u32)>,
    pub exclude_uid: Vec<(u32, u32)>,
    pub include_mac: Vec<[u8; 6]>,
    pub exclude_mac: Vec<[u8; 6]>,
    pub udp_timeout: Duration,
    pub nat: UdpNatConfig,
}

fn next(address: IpAddr) -> IpAddr {
    match address {
        IpAddr::V4(v4) => IpAddr::V4(Ipv4Addr::from(u32::from(v4).wrapping_add(1))),
        IpAddr::V6(v6) => IpAddr::V6(Ipv6Addr::from(u128::from(v6).wrapping_add(1))),
    }
}

/// Whether the prefix holds the address after `address` (sing-tun's `HasNextAddress`).
fn has_next(address: IpAddr, prefix: u8) -> bool {
    let (value, bits) = match address {
        IpAddr::V4(v4) => (u128::from(u32::from(v4)), 32),
        IpAddr::V6(v6) => (u128::from(v6), 128),
    };
    let host_bits = bits - u32::from(prefix);
    if host_bits == 0 {
        return false;
    }
    let host_mask = if host_bits >= 128 {
        u128::MAX
    } else {
        (1u128 << host_bits) - 1
    };
    value & host_mask != host_mask
}

pub fn masked((address, prefix): Net) -> Net {
    let address = match address {
        IpAddr::V4(v4) => IpAddr::V4(Ipv4Addr::from(
            u32::from(v4) & u32::MAX.checked_shl(32 - u32::from(prefix)).unwrap_or(0),
        )),
        IpAddr::V6(v6) => IpAddr::V6(Ipv6Addr::from(
            u128::from(v6) & u128::MAX.checked_shl(128 - u32::from(prefix)).unwrap_or(0),
        )),
    };
    (address, prefix)
}

fn uid_range(text: &str) -> Result<(u32, u32), String> {
    let Some((start, end)) = text.split_once(':') else {
        return Err(format!("missing ':' in range: {text}"));
    };
    if start.is_empty() {
        return Err(format!("missing range start: {text}"));
    }
    if end.is_empty() {
        return Err(format!("missing range end: {text}"));
    }
    let number = |part: &str, what: &str| {
        let parsed = match part.strip_prefix("0x").or_else(|| part.strip_prefix("0X")) {
            Some(hex) => u32::from_str_radix(hex, 16),
            None => part.parse(),
        };
        parsed.map_err(|error| format!("parse range {what}: {error}"))
    };
    Ok((number(start, "start")?, number(end, "end")?))
}

fn mac(text: &str) -> Result<[u8; 6], String> {
    let parts: Vec<&str> = text.split([':', '-']).collect();
    let mut out = [0u8; 6];
    if parts.len() != 6 {
        return Err(format!("`{text}` is not a MAC address"));
    }
    for (slot, part) in out.iter_mut().zip(parts) {
        *slot = u8::from_str_radix(part, 16)
            .ok()
            .filter(|_| part.len() == 2)
            .ok_or_else(|| format!("`{text}` is not a MAC address"))?;
    }
    Ok(out)
}

fn net(prefix: &ours_codec::types::IpPrefix) -> Result<Net, String> {
    Ok((
        prefix
            .addr
            .to_std()
            .ok_or_else(|| format!("{prefix}: not an address"))?,
        prefix.bits,
    ))
}

impl Settings {
    pub fn new(options: &TunInboundOptions) -> Result<Settings, String> {
        if !options.netns.is_empty() {
            return Err(
                "netns: a tun inbound in another namespace is not implemented yet".to_string(),
            );
        }
        if !options.route_address_set.is_empty() || !options.route_exclude_address_set.is_empty() {
            return Err(
                "route_address_set, route_exclude_address_set: not implemented yet".to_string(),
            );
        }
        if !["", "system", "gvisor", "mixed"].contains(&options.stack.as_str()) {
            return Err(format!(
                "stack: unknown stack `{}`, expected one of: system, gvisor, mixed",
                options.stack
            ));
        }
        let mut inet4 = Vec::new();
        let mut inet6 = Vec::new();
        for prefix in options.address.iter() {
            match net(&prefix.0)? {
                (IpAddr::V4(v4), bits) => inet4.push((v4, bits)),
                (IpAddr::V6(v6), bits) => inet6.push((v6, bits)),
            }
        }
        if inet4.is_empty() && inet6.is_empty() {
            return Err("address: missing interface address".to_string());
        }
        if let Some((address, prefix)) = inet4
            .first()
            .filter(|(address, prefix)| !has_next(IpAddr::V4(*address), *prefix))
        {
            return Err(format!(
                "address: {address}/{prefix} has no address after {address} for the stack"
            ));
        }
        if let Some((address, prefix)) = inet6
            .first()
            .filter(|(address, prefix)| !has_next(IpAddr::V6(*address), *prefix))
        {
            return Err(format!(
                "address: {address}/{prefix} has no address after {address} for the stack"
            ));
        }
        let dns_mode = match options.dns_mode.as_str() {
            "" if options.auto_route => DnsMode::Hijack,
            "" | "disabled" => DnsMode::Disabled,
            "native" => DnsMode::Native,
            "hijack" => DnsMode::Hijack,
            other => {
                return Err(format!(
                    "dns_mode: unknown mode `{other}`, expected one of: disabled, native, hijack"
                ));
            }
        };
        if options.auto_redirect && !options.auto_route {
            return Err("`auto_route` is required by `auto_redirect`".to_string());
        }
        if !options.include_interface.is_empty() && !options.exclude_interface.is_empty() {
            return Err("include_interface: conflicts with exclude_interface".to_string());
        }
        if !options.include_mac_address.is_empty() && !options.exclude_mac_address.is_empty() {
            return Err("include_mac_address: conflicts with exclude_mac_address".to_string());
        }
        let ranges =
            |single: &[u32], ranges: &[String], what: &str| -> Result<Vec<(u32, u32)>, String> {
                let mut out: Vec<(u32, u32)> = single.iter().map(|uid| (*uid, *uid)).collect();
                for range in ranges {
                    out.push(uid_range(range).map_err(|error| format!("parse {what}: {error}"))?);
                }
                Ok(out)
            };
        let macs = |list: &[String], what: &str| -> Result<Vec<[u8; 6]>, String> {
            list.iter()
                .enumerate()
                .map(|(index, text)| {
                    mac(text).map_err(|error| format!("parse {what}[{index}]: {error}"))
                })
                .collect()
        };
        let or = |value: u32, default: u32| if value == 0 { default } else { value };
        let udp_timeout = u64::try_from(options.udp_timeout.0.as_nanos())
            .ok()
            .filter(|&nanos| nanos > 0)
            .map_or(UDP_TIMEOUT, Duration::from_nanos);
        Ok(Settings {
            name: options.interface_name.clone(),
            mtu: or(options.mtu, DEFAULT_MTU),
            inet4,
            inet6,
            dns_mode,
            dns_address: options
                .dns_address
                .iter()
                .filter_map(|address| address.0.to_std())
                .collect(),
            auto_route: options.auto_route,
            strict_route: options.strict_route,
            auto_redirect: options.auto_redirect,
            table: if options.auto_route {
                or(options.iproute2_table_index, DEFAULT_TABLE)
            } else {
                options.iproute2_table_index
            },
            rule_index: or(options.iproute2_rule_index, DEFAULT_RULE_INDEX),
            fallback_rule_index: or(
                options.auto_redirect_iproute2_fallback_rule_index,
                DEFAULT_FALLBACK_RULE_INDEX,
            ),
            input_mark: or(options.auto_redirect_input_mark.0, DEFAULT_INPUT_MARK),
            output_mark: or(options.auto_redirect_output_mark.0, DEFAULT_OUTPUT_MARK),
            reset_mark: or(options.auto_redirect_reset_mark.0, DEFAULT_RESET_MARK),
            nfqueue: if options.auto_redirect_nfqueue == 0 {
                DEFAULT_NFQUEUE
            } else {
                options.auto_redirect_nfqueue
            },
            exclude_mptcp: options.exclude_mptcp,
            loopback: options
                .loopback_address
                .iter()
                .filter_map(|address| address.0.to_std())
                .collect(),
            route_address: options
                .route_address
                .iter()
                .map(|prefix| net(&prefix.0))
                .collect::<Result<_, _>>()?,
            route_exclude_address: options
                .route_exclude_address
                .iter()
                .map(|prefix| net(&prefix.0))
                .collect::<Result<_, _>>()?,
            include_interface: options.include_interface.to_vec(),
            exclude_interface: options.exclude_interface.to_vec(),
            include_uid: ranges(
                &options.include_uid,
                &options.include_uid_range,
                "include_uid_range",
            )?,
            exclude_uid: ranges(
                &options.exclude_uid,
                &options.exclude_uid_range,
                "exclude_uid_range",
            )?,
            include_mac: macs(&options.include_mac_address, "include_mac_address")?,
            exclude_mac: macs(&options.exclude_mac_address, "exclude_mac_address")?,
            udp_timeout,
            nat: UdpNatConfig {
                mapping: options.udp_mapping,
                filtering: options.udp_filtering,
                max_flows: usize::try_from(options.udp_nat_max).unwrap_or(usize::MAX),
            },
        })
    }

    /// The device's own address of a family: what the listeners bind.
    pub fn server(&self, v6: bool) -> Option<IpAddr> {
        if v6 {
            self.inet6.first().map(|(address, _)| IpAddr::V6(*address))
        } else {
            self.inet4.first().map(|(address, _)| IpAddr::V4(*address))
        }
    }

    /// The address after the device's own: what connections reach the listeners from, and the
    /// default DNS server.
    pub fn next(&self, v6: bool) -> Option<IpAddr> {
        self.server(v6).map(next)
    }

    /// The DNS servers of a family `dns_mode` hijacks to (sing-tun's `Inet4DNSAddress`).
    pub fn dns_servers(&self, v6: bool) -> Vec<IpAddr> {
        if self.server(v6).is_none() {
            return Vec::new();
        }
        if !self.dns_address.is_empty() {
            return self
                .dns_address
                .iter()
                .copied()
                .filter(|address| address.is_ipv6() == v6)
                .collect();
        }
        self.next(v6).into_iter().collect()
    }

    /// The addresses whose DNS traffic is answered as `hijack-dns`: the default servers, when
    /// `dns_address` names none.
    pub fn hijacked_dns(&self) -> Vec<IpAddr> {
        if self.dns_mode == DnsMode::Disabled || !self.dns_address.is_empty() {
            return Vec::new();
        }
        [false, true]
            .into_iter()
            .filter_map(|v6| self.next(v6))
            .collect()
    }

    pub fn prefixes(&self, v6: bool) -> Vec<Net> {
        if v6 {
            self.inet6
                .iter()
                .map(|(address, prefix)| (IpAddr::V6(*address), *prefix))
                .collect()
        } else {
            self.inet4
                .iter()
                .map(|(address, prefix)| (IpAddr::V4(*address), *prefix))
                .collect()
        }
    }

    /// The uid ranges routing leaves alone (sing-tun's `ExcludedRanges`).
    pub fn excluded_uids(&self) -> Vec<(u32, u32)> {
        let ranges = if self.include_uid.is_empty() {
            self.exclude_uid.clone()
        } else {
            invert(&subtract(&self.include_uid, &self.exclude_uid))
        };
        merge(ranges)
    }
}

/// sing's `ranges.Merge`.
pub fn merge(mut ranges: Vec<(u32, u32)>) -> Vec<(u32, u32)> {
    ranges.sort();
    let mut out: Vec<(u32, u32)> = Vec::new();
    for (start, end) in ranges {
        match out.last_mut() {
            Some(last) if u64::from(start) <= u64::from(last.1) + 1 => last.1 = last.1.max(end),
            _ => out.push((start, end)),
        }
    }
    out
}

fn subtract(ranges: &[(u32, u32)], removed: &[(u32, u32)]) -> Vec<(u32, u32)> {
    let mut out = merge(ranges.to_vec());
    for &(start, end) in removed {
        out = out
            .into_iter()
            .flat_map(|(from, to)| {
                if end < from || start > to {
                    return vec![(from, to)];
                }
                let mut kept = Vec::new();
                if from < start {
                    kept.push((from, start - 1));
                }
                if to > end {
                    kept.push((end + 1, to));
                }
                kept
            })
            .collect();
    }
    out
}

/// The last uid sing-tun counts: `(uid_t)-1` is nobody's.
const USER_END: u32 = u32::MAX - 1;

/// What of `0..=USER_END` the ranges leave out (`ranges.Revert(0, userEnd, …)`).
fn invert(ranges: &[(u32, u32)]) -> Vec<(u32, u32)> {
    let mut out = Vec::new();
    let mut from: u64 = 0;
    for &(start, end) in &merge(ranges.to_vec()) {
        if u64::from(start) > from {
            out.push((from as u32, start - 1));
        }
        from = u64::from(end) + 1;
    }
    if from <= u64::from(USER_END) {
        out.push((from as u32, USER_END));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_next_address_must_be_in_the_prefix() {
        assert!(has_next("172.19.0.1".parse().unwrap(), 30));
        assert!(!has_next("172.19.0.3".parse().unwrap(), 30));
        assert!(!has_next("172.19.0.1".parse().unwrap(), 32));
        assert!(has_next("fdfe:dcba:9876::1".parse().unwrap(), 126));
    }

    #[test]
    fn uid_ranges_include_minus_exclude_are_what_routing_skips_the_rest_of() {
        let mut settings = Settings::new(&TunInboundOptions {
            address: ours_codec::types::Listable(vec![ours_codec::types::Prefix(
                ours_codec::types::IpPrefix::parse("172.19.0.1/30").unwrap(),
            )]),
            ..TunInboundOptions::default()
        })
        .unwrap();
        settings.include_uid = vec![(1000, 1000), (2000, 2010)];
        settings.exclude_uid = vec![(2005, 2005)];
        assert_eq!(
            settings.excluded_uids(),
            vec![(0, 999), (1001, 1999), (2005, 2005), (2011, USER_END)]
        );
        settings.include_uid.clear();
        settings.exclude_uid = vec![(3000, 3010), (1005, 1005)];
        assert_eq!(settings.excluded_uids(), vec![(1005, 1005), (3000, 3010)]);
        assert_eq!(uid_range("1:2"), Ok((1, 2)));
        assert!(uid_range(":2").is_err());
        assert_eq!(
            mac("00:11:22:33:44:55"),
            Ok([0, 0x11, 0x22, 0x33, 0x44, 0x55])
        );
    }
}
