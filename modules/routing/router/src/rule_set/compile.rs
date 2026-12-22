//! Rule-set rules compiled to the router's conditions: from the text and binary forms.

use super::*;

/// The conditions headless rules may have that this build cannot match on yet.
fn unsupported(rule: &DefaultHeadlessRule) -> Option<String> {
    let set = [
        (
            !rule.package_name.is_empty(),
            "package_name",
            "only supported on Android",
        ),
        (
            !rule.package_name_regex.is_empty(),
            "package_name_regex",
            "only supported on Android",
        ),
        (
            rule.network_is_expensive,
            "network_is_expensive",
            "the host does not report metered networks",
        ),
        (
            rule.network_is_constrained,
            "network_is_constrained",
            "the host does not report constrained networks",
        ),
        (
            !rule.wifi_ssid.is_empty(),
            "wifi_ssid",
            "Wi-Fi state is only supported on Android, Apple platforms and Windows",
        ),
        (
            !rule.wifi_bssid.is_empty(),
            "wifi_bssid",
            "Wi-Fi state is only supported on Android, Apple platforms and Windows",
        ),
        (
            rule.network_interface_address.is_some(),
            "network_interface_address",
            "not implemented yet",
        ),
        (
            !rule.default_interface_address.is_empty(),
            "default_interface_address",
            "not implemented yet",
        ),
    ];
    set.into_iter()
        .find(|(present, _, _)| *present)
        .map(|(_, name, reason)| format!("{name}: {reason}"))
}

fn valid_headless(rule: &HeadlessRule) -> bool {
    match rule.type_name.as_str() {
        "logical" => valid_logical(&rule.logical_options),
        _ => {
            DefaultHeadlessRule {
                invert: false,
                ..rule.default_options.clone()
            } != DefaultHeadlessRule::default()
        }
    }
}

fn valid_logical(rule: &LogicalHeadlessRule) -> bool {
    !rule.rules.is_empty() && rule.rules.iter().all(valid_headless)
}

/// `NewHeadlessRule`.
pub(super) fn headless(rule: &HeadlessRule, foreign: &Foreign) -> Result<Condition, String> {
    if !valid_headless(rule) {
        return Err("missing conditions".to_string());
    }
    match rule.type_name.as_str() {
        "logical" => {
            let raw = &rule.logical_options;
            let and = match raw.mode.as_str() {
                "and" => true,
                "or" => false,
                mode => return Err(format!("unknown logical mode: {mode}")),
            };
            let rules = raw
                .rules
                .iter()
                .enumerate()
                .map(|(index, rule)| {
                    headless(rule, foreign).map_err(|error| format!("sub rule[{index}]: {error}"))
                })
                .collect::<Result<_, _>>()?;
            Ok(Condition::Logical {
                and,
                rules,
                invert: raw.invert,
            })
        }
        _ => headless_default(&rule.default_options, foreign),
    }
}

/// `NewDefaultHeadlessRule`, in its order.
fn headless_default(raw: &DefaultHeadlessRule, foreign: &Foreign) -> Result<Condition, String> {
    if let Some(reason) = unsupported(raw) {
        return Err(reason);
    }
    let mut groups = Groups::new(raw.invert);
    if !raw.query_type.is_empty() {
        groups.push(Group::Each, Item::query_type(&raw.query_type)?);
    }
    if !raw.network.is_empty() {
        groups.push(Group::Each, Item::network(&raw.network)?);
    }
    if !raw.domain.is_empty() || !raw.domain_suffix.is_empty() {
        groups.push(
            Group::DestinationAddress,
            Item::domain(&raw.domain, &raw.domain_suffix)?,
        );
    }
    if !raw.domain_keyword.is_empty() {
        groups.push(
            Group::DestinationAddress,
            Item::domain_keyword(&raw.domain_keyword)?,
        );
    }
    if !raw.domain_regex.is_empty() {
        let item = Item::domain_regex(&raw.domain_regex)
            .map_err(|error| format!("domain_regex: {error}"))?;
        groups.push(Group::DestinationAddress, item);
    }
    if !raw.source_ip_cidr.is_empty() {
        let item = Item::cidr(true, &raw.source_ip_cidr)
            .map_err(|error| format!("source_ip_cidr: {error}"))?;
        groups.push(Group::SourceAddress, item);
    }
    if !raw.ip_cidr.is_empty() {
        groups.push(
            Group::DestinationIp,
            Item::cidr(false, &raw.ip_cidr).map_err(|error| format!("ip_cidr: {error}"))?,
        );
    }
    ports(
        &mut groups,
        &raw.source_port,
        &raw.source_port_range,
        &raw.port,
        &raw.port_range,
    )?;
    foreign.push(&mut groups, "process_name", &raw.process_name)?;
    foreign.push(&mut groups, "process_path", &raw.process_path)?;
    foreign.push(&mut groups, "process_path_regex", &raw.process_path_regex)?;
    if !raw.network_type.is_empty() {
        groups.push(Group::Each, Item::network_type(&raw.network_type)?);
    }
    Ok(Condition::Default(groups))
}

fn ports(
    groups: &mut Groups,
    source: &[u16],
    source_ranges: &[String],
    port: &[u16],
    ranges: &[String],
) -> Result<(), String> {
    if !source.is_empty() {
        groups.push(Group::SourcePort, Item::ports(true, source)?);
    }
    if !source_ranges.is_empty() {
        let item = Item::port_ranges(true, source_ranges)
            .map_err(|error| format!("source_port_range: {error}"))?;
        groups.push(Group::SourcePort, item);
    }
    if !port.is_empty() {
        groups.push(Group::DestinationPort, Item::ports(false, port)?);
    }
    if !ranges.is_empty() {
        groups.push(
            Group::DestinationPort,
            Item::port_ranges(false, ranges).map_err(|error| format!("port_range: {error}"))?,
        );
    }
    Ok(())
}

/// A rule read from a binary rule-set, compiled as `NewHeadlessRule` compiles it.
#[cfg(all(
    feature = "rule-set-binary",
    any(feature = "rule-set-local", feature = "rule-set-remote")
))]
pub(super) fn binary(rule: ours_srs::Rule, foreign: &Foreign) -> Result<Condition, String> {
    match rule {
        ours_srs::Rule::Logical(logical) => {
            if logical.rules.is_empty() {
                return Err("missing conditions".to_string());
            }
            let rules = logical
                .rules
                .into_iter()
                .enumerate()
                .map(|(index, rule)| {
                    binary(rule, foreign).map_err(|error| format!("sub rule[{index}]: {error}"))
                })
                .collect::<Result<_, _>>()?;
            Ok(Condition::Logical {
                and: logical.and,
                rules,
                invert: logical.invert,
            })
        }
        ours_srs::Rule::Default(raw) => binary_default(*raw, foreign),
    }
}

#[cfg(all(
    feature = "rule-set-binary",
    any(feature = "rule-set-local", feature = "rule-set-remote")
))]
pub(super) fn binary_default(raw: ours_srs::DefaultRule, foreign: &Foreign) -> Result<Condition, String> {
    let unsupported = [
        (
            !raw.package_name.is_empty(),
            "package_name",
            "only supported on Android",
        ),
        (
            !raw.package_name_regex.is_empty(),
            "package_name_regex",
            "only supported on Android",
        ),
        (
            raw.network_is_expensive,
            "network_is_expensive",
            "the host does not report metered networks",
        ),
        (
            raw.network_is_constrained,
            "network_is_constrained",
            "the host does not report constrained networks",
        ),
        (
            !raw.wifi_ssid.is_empty(),
            "wifi_ssid",
            "Wi-Fi state is only supported on Android, Apple platforms and Windows",
        ),
        (
            !raw.wifi_bssid.is_empty(),
            "wifi_bssid",
            "Wi-Fi state is only supported on Android, Apple platforms and Windows",
        ),
        (
            !raw.network_interface_address.is_empty(),
            "network_interface_address",
            "not implemented yet",
        ),
        (
            !raw.default_interface_address.is_empty(),
            "default_interface_address",
            "not implemented yet",
        ),
    ];
    if let Some((_, name, reason)) = unsupported.iter().find(|(present, _, _)| *present) {
        return Err(format!("{name}: {reason}"));
    }
    let mut groups = Groups::new(raw.invert);
    if !raw.query_type.is_empty() {
        let types: Vec<_> = raw
            .query_type
            .iter()
            .map(|&value| ours_api::options::DNSQueryType(value))
            .collect();
        groups.push(Group::Each, Item::query_type(&types)?);
    }
    if !raw.network.is_empty() {
        groups.push(Group::Each, Item::network(&raw.network)?);
    }
    if let Some(matcher) = raw.domain {
        groups.push(Group::DestinationAddress, Item::domain_matcher(matcher)?);
    }
    if !raw.domain_keyword.is_empty() {
        groups.push(
            Group::DestinationAddress,
            Item::domain_keyword(&raw.domain_keyword)?,
        );
    }
    if !raw.domain_regex.is_empty() {
        let item = Item::domain_regex(&raw.domain_regex)
            .map_err(|error| format!("domain_regex: {error}"))?;
        groups.push(Group::DestinationAddress, item);
    }
    if let Some(set) = raw.source_ip_cidr {
        groups.push(Group::SourceAddress, Item::cidr_set(true, set)?);
    }
    if let Some(set) = raw.ip_cidr {
        groups.push(Group::DestinationIp, Item::cidr_set(false, set)?);
    }
    ports(
        &mut groups,
        &raw.source_port,
        &raw.source_port_range,
        &raw.port,
        &raw.port_range,
    )?;
    foreign.push(&mut groups, "process_name", &raw.process_name)?;
    foreign.push(&mut groups, "process_path", &raw.process_path)?;
    foreign.push(&mut groups, "process_path_regex", &raw.process_path_regex)?;
    if !raw.network_type.is_empty() {
        // The binary format writes interface types as bytes, in the order `InterfaceType` names
        // them.
        let kinds = raw
            .network_type
            .iter()
            .map(|&byte| match byte {
                0 => Ok(ours_api::options::InterfaceType::WIFI),
                1 => Ok(ours_api::options::InterfaceType::Cellular),
                2 => Ok(ours_api::options::InterfaceType::Ethernet),
                3 => Ok(ours_api::options::InterfaceType::Other),
                byte => Err(format!("network_type: unknown interface type {byte}")),
            })
            .collect::<Result<Vec<_>, _>>()?;
        groups.push(Group::Each, Item::network_type(&kinds)?);
    }
    if let Some(matcher) = raw.adguard_domain {
        groups.push(Group::DestinationAddress, Item::adguard(matcher)?);
    }
    if groups.items.is_empty() {
        return Err("missing conditions".to_string());
    }
    Ok(Condition::Default(groups))
}
