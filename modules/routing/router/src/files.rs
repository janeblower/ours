//! Rule-set files as the `rule-set` command handles them (`cmd/sing-box/cmd_rule_set_*.go` in
//! sing-box 1.14.4): source to binary and back, AdGuard filters and dat categories to binary, and
//! which rules of a file match a domain or an address.

use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;

use ours_api::options::{DNSQueryType, InterfaceType};
use ours_api::{Destination, Metadata, Network};
use ours_codec::Encode;
use ours_codec::types::{IpAddr as GoIpAddr, IpPrefix, Listable, Prefixable, TypedMap};
use ours_srs::{AdGuardMatcher, DefaultRule, IpSet, LogicalRule, Matcher, Prefix, Rule};

use crate::item::{Scope, Subject};
use crate::options::{
    DefaultHeadlessRule, HeadlessRule, LogicalHeadlessRule, PlainRuleSet, PlainRuleSetCompat,
};
use crate::rule_set::{Content, Foreign, Format};

/// The formats a rule-set file comes in: `source`, `binary` and `dat`.
pub const FORMATS: &[&str] = &["source", "binary", "dat"];

/// `rule-set compile`: a source file as a binary one, in the lowest version that holds its
/// rules.
pub fn compile(source: &[u8]) -> Result<Vec<u8>, String> {
    let compat = crate::options::parse_rule_set(source).map_err(|error| error.to_string())?;
    let version = downgrade(compat.version, &compat.options.rules);
    write(&compat.options.rules, version)
}

/// `rule-set decompile`: a binary file as a source one. AdGuard rules have no source form.
pub fn decompile(binary: &[u8]) -> Result<String, String> {
    let set = ours_srs::read(binary)?;
    let rules = set
        .rules
        .into_iter()
        .map(headless)
        .collect::<Result<Vec<_>, _>>()?;
    let compat = PlainRuleSetCompat {
        version: set.version,
        options: PlainRuleSet { rules },
        ..Default::default()
    };
    Ok(ours_json::to_string_pretty(&compat.encode()) + "\n")
}

/// `rule-set convert --type adguard`: an AdGuard DNS filter as a binary rule-set, and how many of
/// its lines were left out, out of all the rules read.
pub fn convert_adguard(text: &str) -> Result<(Vec<u8>, usize, usize), String> {
    let (rules, ignored, parsed) = crate::adguard::to_options(text)?;
    Ok((write(&rules, 2)?, ignored, parsed))
}

/// `rule-set convert --type dat`: categories of a geosite or geoip file as a binary rule-set.
#[cfg(feature = "rule-set-dat")]
pub fn convert_dat(data: &[u8], categories: &[String]) -> Result<Vec<u8>, String> {
    let mut out = Vec::new();
    // The lowest version: dat rules have nothing a later one added.
    ours_srs::write(
        &mut out,
        &crate::dat::rules(std::io::Cursor::new(data), categories)?,
        2,
    )?;
    Ok(out)
}

#[cfg(not(feature = "rule-set-dat"))]
pub fn convert_dat(_: &[u8], _: &[String]) -> Result<Vec<u8>, String> {
    Err("dat rule-sets are not built in (feature `rule-set-dat`)".to_string())
}

/// `rule-set match`: the rules of a file that `target`, a domain or an address, matches, each
/// with its index and as the logs write it. `extensions` read the conditions other modules add.
pub fn matching(
    data: &[u8],
    format: &str,
    category: &[String],
    target: &str,
    extensions: Option<Arc<ours_api::Extensions>>,
) -> Result<Vec<(usize, String)>, String> {
    if !FORMATS.contains(&format) {
        return Err(format!("unknown rule-set format: {format}"));
    }
    let format = Format {
        name: format.to_string(),
        category: category.to_vec(),
    };
    let content = Content::load(data, &format, &Foreign(extensions))?;
    let destination = match target.parse::<IpAddr>() {
        Ok(ip) => Destination::Socket(SocketAddr::new(ip, 0)),
        Err(_) => Destination::Domain(Arc::from(target), 0),
    };
    let metadata = Metadata::new(
        Arc::from(""),
        "",
        Network::Tcp,
        SocketAddr::from(([0, 0, 0, 0], 0)),
        destination,
    );
    let subject = Subject::Connection(&metadata);
    Ok(content
        .rules
        .iter()
        .enumerate()
        .filter(|(_, rule)| rule.matches(&subject, Scope::default(), None))
        .map(|(index, rule)| (index, rule.describe()))
        .collect())
}

/// `downgradeRuleSetVersion`: version 5 without `package_name_regex` is 4, and so on to 2.
fn downgrade(mut version: u8, rules: &[HeadlessRule]) -> u8 {
    let checks: [(u8, Needs); 3] = [
        (5, |rule| !rule.package_name_regex.is_empty()),
        (4, |rule| {
            rule.network_interface_address
                .as_ref()
                .is_some_and(|map| !map.0.is_empty())
                || !rule.default_interface_address.is_empty()
        }),
        (3, |rule| {
            !rule.network_type.is_empty()
                || rule.network_is_expensive
                || rule.network_is_constrained
        }),
    ];
    for (from, needs) in checks {
        if version == from && !any(rules, needs) {
            version -= 1;
        }
    }
    version
}

/// Whether a rule has items only a version holds.
type Needs = fn(&DefaultHeadlessRule) -> bool;

fn any(rules: &[HeadlessRule], condition: Needs) -> bool {
    rules.iter().any(|rule| match rule.type_name.as_str() {
        "logical" => any(&rule.logical_options.rules, condition),
        _ => condition(&rule.default_options),
    })
}

fn write(rules: &[HeadlessRule], version: u8) -> Result<Vec<u8>, String> {
    let rules = rules
        .iter()
        .enumerate()
        .map(|(index, rule)| {
            binary(rule, version == 1).map_err(|error| format!("rules[{index}]: {error}"))
        })
        .collect::<Result<Vec<_>, _>>()?;
    let mut out = Vec::new();
    ours_srs::write(&mut out, &rules, version)?;
    Ok(out)
}

fn binary(rule: &HeadlessRule, legacy: bool) -> Result<Rule, String> {
    if rule.type_name == "logical" {
        let logical = &rule.logical_options;
        let and = match logical.mode.as_str() {
            "and" => true,
            "or" => false,
            mode => return Err(format!("unknown logical mode: {mode}")),
        };
        let rules = logical
            .rules
            .iter()
            .map(|rule| binary(rule, legacy))
            .collect::<Result<_, _>>()?;
        return Ok(Rule::Logical(LogicalRule {
            and,
            rules,
            invert: logical.invert,
        }));
    }
    let raw = &rule.default_options;
    let set = |values: &Listable<String>, name: &str| -> Result<Option<IpSet>, String> {
        if values.is_empty() {
            return Ok(None);
        }
        IpSet::parse(&values.0)
            .map(Some)
            .map_err(|error| format!("{name}: {error}"))
    };
    let domain = (!raw.domain.is_empty() || !raw.domain_suffix.is_empty())
        .then(|| Matcher::with_layout(&raw.domain.0, &raw.domain_suffix.0, legacy));
    Ok(Rule::Default(Box::new(DefaultRule {
        query_type: raw.query_type.iter().map(|value| value.0).collect(),
        network: raw.network.0.clone(),
        domain,
        domain_keyword: raw.domain_keyword.0.clone(),
        domain_regex: raw.domain_regex.0.clone(),
        source_ip_cidr: set(&raw.source_ip_cidr, "source_ip_cidr")?,
        ip_cidr: set(&raw.ip_cidr, "ip_cidr")?,
        source_port: raw.source_port.0.clone(),
        source_port_range: raw.source_port_range.0.clone(),
        port: raw.port.0.clone(),
        port_range: raw.port_range.0.clone(),
        process_name: raw.process_name.0.clone(),
        process_path: raw.process_path.0.clone(),
        process_path_regex: raw.process_path_regex.0.clone(),
        package_name: raw.package_name.0.clone(),
        package_name_regex: raw.package_name_regex.0.clone(),
        network_type: raw
            .network_type
            .iter()
            .map(|kind| interface_byte(*kind))
            .collect(),
        network_is_expensive: raw.network_is_expensive,
        network_is_constrained: raw.network_is_constrained,
        wifi_ssid: raw.wifi_ssid.0.clone(),
        wifi_bssid: raw.wifi_bssid.0.clone(),
        network_interface_address: raw
            .network_interface_address
            .iter()
            .flat_map(|map| map.0.iter())
            .map(|(kind, prefixes)| (interface_byte(*kind), srs_prefixes(prefixes)))
            .collect(),
        default_interface_address: srs_prefixes(&raw.default_interface_address),
        adguard_domain: (!raw.adguard_domain.is_empty())
            .then(|| AdGuardMatcher::new(&raw.adguard_domain.0)),
        invert: raw.invert,
    })))
}

/// The byte the binary format writes an interface type as: its place in `InterfaceType`.
fn interface_byte(kind: InterfaceType) -> u8 {
    match kind {
        InterfaceType::WIFI => 0,
        InterfaceType::Cellular => 1,
        InterfaceType::Ethernet => 2,
        InterfaceType::Other => 3,
    }
}

fn interface_kind(byte: u8) -> Result<InterfaceType, String> {
    [
        InterfaceType::WIFI,
        InterfaceType::Cellular,
        InterfaceType::Ethernet,
        InterfaceType::Other,
    ]
    .get(usize::from(byte))
    .copied()
    .ok_or_else(|| format!("unknown interface type: {byte}"))
}

fn srs_prefixes(prefixes: &Listable<Option<Prefixable>>) -> Vec<Prefix> {
    prefixes
        .iter()
        .flatten()
        .filter_map(|prefix| {
            Some(Prefix {
                address: prefix.0.addr.to_std()?,
                bits: prefix.0.bits,
            })
        })
        .collect()
}

fn go_prefixes(prefixes: Vec<Prefix>) -> Listable<Option<Prefixable>> {
    Listable(
        prefixes
            .into_iter()
            .map(|prefix| {
                Some(Prefixable(IpPrefix::from_addr(
                    &go_address(prefix.address),
                    prefix.bits,
                )))
            })
            .collect(),
    )
}

fn go_address(address: IpAddr) -> GoIpAddr {
    match address {
        IpAddr::V4(v4) => GoIpAddr::V4(v4),
        IpAddr::V6(v6) => GoIpAddr::V6(v6, None),
    }
}

/// A binary rule in source form, as `srs.Read` recovers one.
fn headless(rule: Rule) -> Result<HeadlessRule, String> {
    match rule {
        Rule::Logical(logical) => Ok(HeadlessRule {
            type_name: "logical".to_string(),
            logical_options: LogicalHeadlessRule {
                mode: if logical.and { "and" } else { "or" }.to_string(),
                rules: logical
                    .rules
                    .into_iter()
                    .map(headless)
                    .collect::<Result<_, _>>()?,
                invert: logical.invert,
            },
            ..Default::default()
        }),
        Rule::Default(raw) => {
            let raw = *raw;
            if raw.adguard_domain.is_some() {
                return Err("unable to decompile binary AdGuard rules to rule-set.".to_string());
            }
            let (domain, domain_suffix) =
                raw.domain.map(|matcher| matcher.dump()).unwrap_or_default();
            let prefixes =
                |set: Option<IpSet>| Listable(set.map(|set| cidrs(&set)).unwrap_or_default());
            let network_interface_address = if raw.network_interface_address.is_empty() {
                None
            } else {
                let entries = raw
                    .network_interface_address
                    .into_iter()
                    .map(|(kind, prefixes)| Ok((interface_kind(kind)?, go_prefixes(prefixes))));
                Some(TypedMap(entries.collect::<Result<_, String>>()?))
            };
            let options = DefaultHeadlessRule {
                query_type: Listable(raw.query_type.into_iter().map(DNSQueryType).collect()),
                network: Listable(raw.network),
                domain: Listable(domain),
                domain_suffix: Listable(domain_suffix),
                domain_keyword: Listable(raw.domain_keyword),
                domain_regex: Listable(raw.domain_regex),
                source_ip_cidr: prefixes(raw.source_ip_cidr),
                ip_cidr: prefixes(raw.ip_cidr),
                source_port: Listable(raw.source_port),
                source_port_range: Listable(raw.source_port_range),
                port: Listable(raw.port),
                port_range: Listable(raw.port_range),
                process_name: Listable(raw.process_name),
                process_path: Listable(raw.process_path),
                process_path_regex: Listable(raw.process_path_regex),
                package_name: Listable(raw.package_name),
                package_name_regex: Listable(raw.package_name_regex),
                network_type: Listable(
                    raw.network_type
                        .into_iter()
                        .map(interface_kind)
                        .collect::<Result<_, _>>()?,
                ),
                network_is_expensive: raw.network_is_expensive,
                network_is_constrained: raw.network_is_constrained,
                wifi_ssid: Listable(raw.wifi_ssid),
                wifi_bssid: Listable(raw.wifi_bssid),
                network_interface_address,
                default_interface_address: go_prefixes(raw.default_interface_address),
                invert: raw.invert,
                adguard_domain: Listable::default(),
            };
            Ok(HeadlessRule {
                type_name: "default".to_string(),
                default_options: options,
                ..Default::default()
            })
        }
    }
}

/// netipx's `IPSet.Prefixes`: each range as the fewest prefixes that cover it.
fn cidrs(set: &IpSet) -> Vec<String> {
    let mut out = Vec::new();
    for (from, to) in set.ranges() {
        let (width, from, to) = match (from, to) {
            (IpAddr::V4(from), IpAddr::V4(to)) => {
                (32, u128::from(u32::from(from)), u128::from(u32::from(to)))
            }
            (IpAddr::V6(from), IpAddr::V6(to)) => (128, u128::from(from), u128::from(to)),
            _ => continue,
        };
        // The last address of the block of `bits` host bits at an aligned `start`.
        let end = |start: u128, bits: u32| {
            if bits >= 128 {
                u128::MAX
            } else {
                start + ((1u128 << bits) - 1)
            }
        };
        let mut start = from;
        loop {
            let mut bits = if start == 0 {
                width
            } else {
                start.trailing_zeros().min(width)
            };
            while bits > 0 && end(start, bits) > to {
                bits -= 1;
            }
            let address = if width == 32 {
                IpAddr::from(std::net::Ipv4Addr::from(start as u32))
            } else {
                IpAddr::from(std::net::Ipv6Addr::from(start))
            };
            out.push(format!("{address}/{}", width - bits));
            if end(start, bits) >= to {
                break;
            }
            start = end(start, bits) + 1;
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn set(entries: &[&str]) -> IpSet {
        IpSet::parse(&entries.iter().map(ToString::to_string).collect::<Vec<_>>()).unwrap()
    }

    #[test]
    fn ranges_split_into_the_fewest_prefixes() {
        assert_eq!(
            cidrs(&set(&["10.0.0.0/8", "192.0.2.1", "2001:db8::/32"])),
            ["10.0.0.0/8", "192.0.2.1/32", "2001:db8::/32"]
        );
        assert_eq!(cidrs(&set(&["0.0.0.0/0", "::/0"])), ["0.0.0.0/0", "::/0"]);
        let range =
            IpSet::from_ranges([("10.0.0.1".parse().unwrap(), "10.0.0.6".parse().unwrap())])
                .unwrap();
        assert_eq!(
            cidrs(&range),
            ["10.0.0.1/32", "10.0.0.2/31", "10.0.0.4/31", "10.0.0.6/32"]
        );
        let range = IpSet::from_ranges([(
            "255.255.255.254".parse().unwrap(),
            "255.255.255.255".parse().unwrap(),
        )])
        .unwrap();
        assert_eq!(cidrs(&range), ["255.255.255.254/31"]);
    }
}
