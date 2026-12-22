//! Binary SRS decoder, omitted independently of the domain and IP matchers.
use super::*;
use flate2::bufread::ZlibDecoder;
use std::io::{BufRead, BufReader, Read};
use std::net::{Ipv4Addr, Ipv6Addr};

const MAGIC: [u8; 3] = *b"SRS";

/// How deep logical rules may nest, as sing-box allows.
const MAX_DEPTH: usize = 100;

pub(crate) const ITEM_QUERY_TYPE: u8 = 0;
pub(crate) const ITEM_NETWORK: u8 = 1;
pub(crate) const ITEM_DOMAIN: u8 = 2;
pub(crate) const ITEM_DOMAIN_KEYWORD: u8 = 3;
pub(crate) const ITEM_DOMAIN_REGEX: u8 = 4;
pub(crate) const ITEM_SOURCE_IP_CIDR: u8 = 5;
pub(crate) const ITEM_IP_CIDR: u8 = 6;
pub(crate) const ITEM_SOURCE_PORT: u8 = 7;
pub(crate) const ITEM_SOURCE_PORT_RANGE: u8 = 8;
pub(crate) const ITEM_PORT: u8 = 9;
pub(crate) const ITEM_PORT_RANGE: u8 = 10;
pub(crate) const ITEM_PROCESS_NAME: u8 = 11;
pub(crate) const ITEM_PROCESS_PATH: u8 = 12;
pub(crate) const ITEM_PACKAGE_NAME: u8 = 13;
pub(crate) const ITEM_WIFI_SSID: u8 = 14;
pub(crate) const ITEM_WIFI_BSSID: u8 = 15;
pub(crate) const ITEM_ADGUARD_DOMAIN: u8 = 16;
pub(crate) const ITEM_PROCESS_PATH_REGEX: u8 = 17;
pub(crate) const ITEM_NETWORK_TYPE: u8 = 18;
pub(crate) const ITEM_NETWORK_IS_EXPENSIVE: u8 = 19;
pub(crate) const ITEM_NETWORK_IS_CONSTRAINED: u8 = 20;
pub(crate) const ITEM_NETWORK_INTERFACE_ADDRESS: u8 = 21;
pub(crate) const ITEM_DEFAULT_INTERFACE_ADDRESS: u8 = 22;
pub(crate) const ITEM_PACKAGE_NAME_REGEX: u8 = 23;
pub(crate) const ITEM_FINAL: u8 = 0xff;

/// How many bytes a rule-set may unpack to: a file within the download limit could otherwise
/// unpack to gigabytes, an empty string of a few bits growing to 24 bytes in memory.
const MAX_UNPACKED: u64 = 64 << 20;

/// Reads a binary rule-set.
pub fn read(reader: impl Read) -> Result<RuleSet, String> {
    read_within(reader, MAX_UNPACKED)
}

fn read_within(reader: impl Read, limit: u64) -> Result<RuleSet, String> {
    let mut reader = BufReader::new(reader);
    let mut magic = [0; 3];
    reader
        .read_exact(&mut magic)
        .map_err(|error| match error.kind() {
            std::io::ErrorKind::UnexpectedEof => "unexpected EOF".to_string(),
            _ => error.to_string(),
        })?;
    if magic != MAGIC {
        return Err("invalid binary rule-set file".to_string());
    }
    let version = varbin::byte(&mut reader)?;
    if version > VERSION_CURRENT {
        return Err(format!("unsupported version: {version}"));
    }
    let mut reader = BufReader::new(ZlibDecoder::new(reader).take(limit));
    let rules = read_rules(&mut reader);
    if rules.is_err() && reader.get_ref().limit() == 0 {
        return Err(format!("rule-set unpacks past {limit} bytes"));
    }
    Ok(RuleSet {
        version,
        rules: rules?,
    })
}

fn read_rules(reader: &mut impl BufRead) -> Result<Vec<Rule>, String> {
    let count = varbin::uvarint(reader)?;
    let mut rules = Vec::new();
    for index in 0..count {
        rules.push(read_rule(reader, 0).map_err(|error| format!("read rule[{index}]: {error}"))?);
    }
    Ok(rules)
}

fn read_rule(reader: &mut impl BufRead, depth: usize) -> Result<Rule, String> {
    if depth > MAX_DEPTH {
        return Err("logical rule nested too deep".to_string());
    }
    match varbin::byte(reader)? {
        0 => read_default(reader).map(|rule| Rule::Default(Box::new(rule))),
        1 => read_logical(reader, depth),
        other => Err(format!("unknown rule type: {other}")),
    }
}

fn read_logical(reader: &mut impl BufRead, depth: usize) -> Result<Rule, String> {
    let and = match varbin::byte(reader)? {
        0 => true,
        1 => false,
        mode => return Err(format!("unknown logical mode: {mode}")),
    };
    let count = varbin::uvarint(reader)?;
    let mut rules = Vec::new();
    for index in 0..count {
        rules.push(
            read_rule(reader, depth + 1)
                .map_err(|error| format!("read logical rule [{index}]: {error}"))?,
        );
    }
    let invert = varbin::boolean(reader)?;
    Ok(Rule::Logical(LogicalRule { and, rules, invert }))
}

fn read_default(reader: &mut impl BufRead) -> Result<DefaultRule, String> {
    let mut rule = DefaultRule::default();
    let mut last = 0;
    loop {
        let item = varbin::byte(reader)?;
        match item {
            ITEM_QUERY_TYPE => rule.query_type = varbin::u16_slice(reader)?,
            ITEM_NETWORK => rule.network = varbin::strings(reader)?,
            ITEM_DOMAIN => rule.domain = Some(Matcher::read(reader)?),
            ITEM_DOMAIN_KEYWORD => rule.domain_keyword = varbin::strings(reader)?,
            ITEM_DOMAIN_REGEX => rule.domain_regex = varbin::strings(reader)?,
            ITEM_SOURCE_IP_CIDR => rule.source_ip_cidr = Some(read_ip_set(reader)?),
            ITEM_IP_CIDR => rule.ip_cidr = Some(read_ip_set(reader)?),
            ITEM_SOURCE_PORT => rule.source_port = varbin::u16_slice(reader)?,
            ITEM_SOURCE_PORT_RANGE => rule.source_port_range = varbin::strings(reader)?,
            ITEM_PORT => rule.port = varbin::u16_slice(reader)?,
            ITEM_PORT_RANGE => rule.port_range = varbin::strings(reader)?,
            ITEM_PROCESS_NAME => rule.process_name = varbin::strings(reader)?,
            ITEM_PROCESS_PATH => rule.process_path = varbin::strings(reader)?,
            ITEM_PROCESS_PATH_REGEX => rule.process_path_regex = varbin::strings(reader)?,
            ITEM_PACKAGE_NAME => rule.package_name = varbin::strings(reader)?,
            ITEM_PACKAGE_NAME_REGEX => rule.package_name_regex = varbin::strings(reader)?,
            ITEM_WIFI_SSID => rule.wifi_ssid = varbin::strings(reader)?,
            ITEM_WIFI_BSSID => rule.wifi_bssid = varbin::strings(reader)?,
            ITEM_ADGUARD_DOMAIN => rule.adguard_domain = Some(AdGuardMatcher::read(reader)?),
            ITEM_NETWORK_TYPE => rule.network_type = varbin::bytes(reader)?,
            ITEM_NETWORK_IS_EXPENSIVE => rule.network_is_expensive = true,
            ITEM_NETWORK_IS_CONSTRAINED => rule.network_is_constrained = true,
            ITEM_NETWORK_INTERFACE_ADDRESS => {
                let count = varbin::uvarint(reader)?;
                let mut entries = Vec::new();
                for _ in 0..count {
                    let interface = varbin::byte(reader)?;
                    entries.push((interface, read_prefixes(reader)?));
                }
                rule.network_interface_address = entries;
            }
            ITEM_DEFAULT_INTERFACE_ADDRESS => {
                rule.default_interface_address = read_prefixes(reader)?
            }
            ITEM_FINAL => {
                rule.invert = varbin::boolean(reader)?;
                return Ok(rule);
            }
            other => {
                return Err(format!(
                    "unknown rule item type: {other}, last type: {last}"
                ));
            }
        }
        last = item;
    }
}

fn read_address(reader: &mut impl BufRead) -> Result<IpAddr, String> {
    match varbin::uvarint(reader)? {
        4 => {
            let mut octets = [0; 4];
            reader
                .read_exact(&mut octets)
                .map_err(|_| "unexpected EOF")?;
            Ok(IpAddr::V4(Ipv4Addr::from(octets)))
        }
        16 => {
            let mut octets = [0; 16];
            reader
                .read_exact(&mut octets)
                .map_err(|_| "unexpected EOF")?;
            Ok(IpAddr::V6(Ipv6Addr::from(octets)))
        }
        _ => Err("invalid argument".to_string()),
    }
}

fn read_prefixes(reader: &mut impl BufRead) -> Result<Vec<Prefix>, String> {
    let count = varbin::uvarint(reader)?;
    let mut prefixes = Vec::new();
    for _ in 0..count {
        let address = read_address(reader)?;
        prefixes.push(Prefix {
            address,
            bits: varbin::byte(reader)?,
        });
    }
    Ok(prefixes)
}

/// netipx's `IPSet` as written: its version, the number of ranges as eight bytes, then each
/// range's first and last address.
fn read_ip_set(reader: &mut impl BufRead) -> Result<IpSet, String> {
    if varbin::byte(reader)? != 1 {
        return Err("invalid argument".to_string());
    }
    let count = varbin::u64_be(reader)?;
    let mut ranges = Vec::new();
    for _ in 0..count {
        ranges.push((read_address(reader)?, read_address(reader)?));
    }
    IpSet::from_ranges(ranges)
}

#[cfg(test)]
mod tests {
    use std::io::Write;

    use super::*;

    /// A file that unpacks past the limit is refused once it has, not read to its end.
    #[test]
    fn a_rule_set_that_unpacks_too_far_is_refused() {
        let mut file = b"SRS\x01".to_vec();
        let mut encoder = flate2::write::ZlibEncoder::new(&mut file, flate2::Compression::fast());
        // One rule whose items never end: item 0 with no values, again and again.
        encoder.write_all(&[1]).unwrap();
        encoder.write_all(&[0; 64 * 1024]).unwrap();
        encoder.finish().unwrap();
        let error = read_within(&file[..], 1024).err();
        assert!(
            error
                .as_ref()
                .is_some_and(|error| error.contains("unpacks past")),
            "{error:?}"
        );
    }
}
