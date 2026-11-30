//! Binary SRS encoder: `srs.Write` of sing-box 1.14.4, item by item in its order.
use super::*;
use std::io::Write;

use flate2::Compression;
use flate2::write::ZlibEncoder;

use crate::binary::*;
use crate::succinct::uvarint;

/// Writes `rules` as a rule-set of `version`; items the version cannot hold are refused, as
/// sing-box refuses them. A domain matcher for version 1 should be built with the legacy layout.
pub fn write(mut out: impl Write, rules: &[Rule], version: u8) -> Result<(), String> {
    if !(1..=VERSION_CURRENT).contains(&version) {
        return Err(format!("unsupported version: {version}"));
    }
    let mut body = Vec::new();
    uvarint(&mut body, rules.len() as u64).map_err(io)?;
    for rule in rules {
        write_rule(&mut body, rule, version)?;
    }
    out.write_all(b"SRS").map_err(io)?;
    out.write_all(&[version]).map_err(io)?;
    let mut encoder = ZlibEncoder::new(out, Compression::best());
    encoder.write_all(&body).map_err(io)?;
    encoder.finish().map_err(io)?;
    Ok(())
}

fn io(error: std::io::Error) -> String {
    error.to_string()
}

fn write_rule(out: &mut Vec<u8>, rule: &Rule, version: u8) -> Result<(), String> {
    match rule {
        Rule::Default(rule) => write_default(out, rule, version).map_err(io)?,
        Rule::Logical(rule) => {
            out.extend_from_slice(&[1, if rule.and { 0 } else { 1 }]);
            uvarint(out, rule.rules.len() as u64).map_err(io)?;
            for inner in &rule.rules {
                write_rule(out, inner, version)?;
            }
            out.push(u8::from(rule.invert));
        }
    }
    Ok(())
}

/// Refuses items the version cannot hold.
fn check(rule: &DefaultRule, version: u8) -> Result<(), String> {
    let checks = [
        (!rule.package_name_regex.is_empty(), 5, "package_name_regex"),
        (!rule.network_type.is_empty(), 3, "network_type"),
        (rule.network_is_expensive, 3, "network_is_expensive"),
        (rule.network_is_constrained, 3, "network_is_constrained"),
        (
            !rule.network_interface_address.is_empty(),
            4,
            "network_interface_address",
        ),
        (
            !rule.default_interface_address.is_empty(),
            4,
            "default_interface_address",
        ),
        (rule.adguard_domain.is_some(), 2, "adguard_domain"),
    ];
    match checks
        .into_iter()
        .find(|(present, needed, _)| *present && version < *needed)
    {
        Some((_, needed, name)) => Err(format!(
            "`{name}` rule item is only supported in version {needed} or later"
        )),
        None => Ok(()),
    }
}

fn write_default(out: &mut Vec<u8>, rule: &DefaultRule, version: u8) -> std::io::Result<()> {
    check(rule, version).map_err(std::io::Error::other)?;
    out.write_all(&[0])?;
    if !rule.query_type.is_empty() {
        u16s(out, ITEM_QUERY_TYPE, &rule.query_type)?;
    }
    strings(out, ITEM_NETWORK, &rule.network)?;
    if let Some(domain) = &rule.domain {
        out.write_all(&[ITEM_DOMAIN])?;
        domain.write(out)?;
    }
    strings(out, ITEM_DOMAIN_KEYWORD, &rule.domain_keyword)?;
    strings(out, ITEM_DOMAIN_REGEX, &rule.domain_regex)?;
    if let Some(set) = &rule.source_ip_cidr {
        ip_set(out, ITEM_SOURCE_IP_CIDR, set)?;
    }
    if let Some(set) = &rule.ip_cidr {
        ip_set(out, ITEM_IP_CIDR, set)?;
    }
    if !rule.source_port.is_empty() {
        u16s(out, ITEM_SOURCE_PORT, &rule.source_port)?;
    }
    strings(out, ITEM_SOURCE_PORT_RANGE, &rule.source_port_range)?;
    if !rule.port.is_empty() {
        u16s(out, ITEM_PORT, &rule.port)?;
    }
    strings(out, ITEM_PORT_RANGE, &rule.port_range)?;
    strings(out, ITEM_PROCESS_NAME, &rule.process_name)?;
    strings(out, ITEM_PROCESS_PATH, &rule.process_path)?;
    strings(out, ITEM_PROCESS_PATH_REGEX, &rule.process_path_regex)?;
    strings(out, ITEM_PACKAGE_NAME, &rule.package_name)?;
    strings(out, ITEM_PACKAGE_NAME_REGEX, &rule.package_name_regex)?;
    if !rule.network_type.is_empty() {
        out.write_all(&[ITEM_NETWORK_TYPE])?;
        uvarint(out, rule.network_type.len() as u64)?;
        out.write_all(&rule.network_type)?;
    }
    if rule.network_is_expensive {
        out.write_all(&[ITEM_NETWORK_IS_EXPENSIVE])?;
    }
    if rule.network_is_constrained {
        out.write_all(&[ITEM_NETWORK_IS_CONSTRAINED])?;
    }
    if !rule.network_interface_address.is_empty() {
        out.write_all(&[ITEM_NETWORK_INTERFACE_ADDRESS])?;
        uvarint(out, rule.network_interface_address.len() as u64)?;
        for (interface, prefixes) in &rule.network_interface_address {
            out.write_all(&[*interface])?;
            write_prefixes(out, prefixes)?;
        }
    }
    if !rule.default_interface_address.is_empty() {
        out.write_all(&[ITEM_DEFAULT_INTERFACE_ADDRESS])?;
        write_prefixes(out, &rule.default_interface_address)?;
    }
    strings(out, ITEM_WIFI_SSID, &rule.wifi_ssid)?;
    strings(out, ITEM_WIFI_BSSID, &rule.wifi_bssid)?;
    if let Some(adguard) = &rule.adguard_domain {
        out.write_all(&[ITEM_ADGUARD_DOMAIN])?;
        adguard.write(out)?;
    }
    out.write_all(&[ITEM_FINAL, u8::from(rule.invert)])
}

fn strings(out: &mut Vec<u8>, item: u8, values: &[String]) -> std::io::Result<()> {
    if values.is_empty() {
        return Ok(());
    }
    out.write_all(&[item])?;
    uvarint(out, values.len() as u64)?;
    for value in values {
        uvarint(out, value.len() as u64)?;
        out.write_all(value.as_bytes())?;
    }
    Ok(())
}

fn u16s(out: &mut Vec<u8>, item: u8, values: &[u16]) -> std::io::Result<()> {
    out.write_all(&[item])?;
    uvarint(out, values.len() as u64)?;
    for value in values {
        out.write_all(&value.to_be_bytes())?;
    }
    Ok(())
}

fn address(out: &mut Vec<u8>, address: IpAddr) -> std::io::Result<()> {
    match address {
        IpAddr::V4(v4) => {
            uvarint(out, 4)?;
            out.write_all(&v4.octets())
        }
        IpAddr::V6(v6) => {
            uvarint(out, 16)?;
            out.write_all(&v6.octets())
        }
    }
}

fn write_prefixes(out: &mut Vec<u8>, prefixes: &[Prefix]) -> std::io::Result<()> {
    uvarint(out, prefixes.len() as u64)?;
    for prefix in prefixes {
        address(out, prefix.address)?;
        out.write_all(&[prefix.bits])?;
    }
    Ok(())
}

/// netipx's `IPSet`: IPv4 ranges sort before IPv6 ones there too.
fn ip_set(out: &mut Vec<u8>, item: u8, set: &IpSet) -> std::io::Result<()> {
    out.write_all(&[item, 1])?;
    out.write_all(&((set.v4.len() + set.v6.len()) as u64).to_be_bytes())?;
    for (from, to) in set.ranges() {
        address(out, from)?;
        address(out, to)?;
    }
    Ok(())
}
