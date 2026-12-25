//! `config_file`: a configuration as `wg`, `wg-quick`, `awg` and `awg-quick` read it, mapped onto
//! the endpoint's options. The file is the source of whatever it can say; what only the endpoint
//! can say (`mode`, `listen`, `udp_*`, ...) stays the endpoint's.
//!
//! Keys are matched as `wg` matches them, ignoring case, and also ignoring `_` so that the
//! UAPI spelling of AmneziaWG 3.x keys (`header_protection_key`) reads as `HeaderProtectionKey`.
//! A peer's name is the comment `# Name = <name>` inside its section, as wg-easy writes it; a
//! disabled one has `# Enabled = false` there.

use ours_codec::Cx;
use ours_codec::types::{Listable, Prefix, Prefixable};
use ours_json::{Node, Value};

use crate::options::{AwgOptions, Range, WireGuardEndpointOptions, WireGuardPeer};

/// One `Key = Value` line.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Entry {
    key: String,
    name: String,
    value: String,
    line: usize,
}

#[derive(Debug, Default)]
struct Section {
    line: usize,
    name: String,
    disabled: bool,
    entries: Vec<Entry>,
}

fn normalize(key: &str) -> String {
    key.chars()
        .filter(|c| *c != '_')
        .flat_map(char::to_lowercase)
        .collect()
}

/// The value of the comment `# <key> = <value>`, if the line is one.
fn comment<'a>(line: &'a str, key: &str) -> Option<&'a str> {
    let rest = line.trim_start().strip_prefix('#')?;
    let (written, value) = rest.split_once('=')?;
    written
        .trim()
        .eq_ignore_ascii_case(key)
        .then(|| value.trim())
}

/// The value of `# Enabled = `, if the line is that comment and says a boolean.
fn enabled_comment(line: &str) -> Option<bool> {
    match comment(line, "enabled")?.to_ascii_lowercase().as_str() {
        "true" => Some(true),
        "false" => Some(false),
        _ => None,
    }
}

/// The sections of `text`: the interface, then the peers. Errors are `(line, message)`.
fn sections(text: &str) -> Result<(Section, Vec<Section>), (usize, String)> {
    let mut interface: Option<Section> = None;
    let mut peers: Vec<Section> = Vec::new();
    let mut current: Option<bool> = None;
    for (index, raw) in text.lines().enumerate() {
        let line = index + 1;
        if current == Some(true)
            && let Some(peer) = peers.last_mut()
        {
            if let Some(name) = comment(raw, "name") {
                peer.name = name.to_string();
            }
            if let Some(enabled) = enabled_comment(raw) {
                peer.disabled = !enabled;
            }
        }
        let content = raw.split('#').next().unwrap_or_default().trim();
        if content.is_empty() {
            continue;
        }
        if let Some(header) = content
            .strip_prefix('[')
            .and_then(|rest| rest.strip_suffix(']'))
        {
            if header.eq_ignore_ascii_case("interface") {
                if interface.is_some() {
                    return Err((line, "a second [Interface]".to_string()));
                }
                interface = Some(Section {
                    line,
                    ..Section::default()
                });
                current = Some(false);
            } else if header.eq_ignore_ascii_case("peer") {
                peers.push(Section {
                    line,
                    ..Section::default()
                });
                current = Some(true);
            } else {
                return Err((line, format!("unknown section [{header}]")));
            }
            continue;
        }
        let Some((key, value)) = content.split_once('=') else {
            return Err((line, format!("`{content}`: not `Key = Value`")));
        };
        let entry = Entry {
            key: normalize(key.trim()),
            name: key.trim().to_string(),
            value: value.trim().to_string(),
            line,
        };
        match current {
            Some(false) => interface
                .as_mut()
                .expect("the section is open")
                .entries
                .push(entry),
            Some(true) => peers
                .last_mut()
                .expect("the section is open")
                .entries
                .push(entry),
            None => return Err((line, format!("`{}` outside a section", entry.name))),
        }
    }
    let interface = interface.ok_or((1, "no [Interface] section".to_string()))?;
    Ok((interface, peers))
}

fn list(value: &str) -> Vec<String> {
    value
        .split(',')
        .map(str::trim)
        .filter(|item| !item.is_empty())
        .map(str::to_string)
        .collect()
}

fn decode<T: Default + ours_codec::Decode>(value: Value) -> Result<T, String> {
    ours_codec::decode_new(&Node::new(value), &mut Cx::new()).map_err(|error| error.message)
}

fn strings(items: Vec<String>) -> Value {
    Value::Array(
        items
            .into_iter()
            .map(|item| Node::new(Value::String(item)))
            .collect(),
    )
}

fn number<T: std::str::FromStr>(entry: &Entry) -> Result<T, String> {
    entry
        .value
        .parse()
        .map_err(|_| format!("{}: not a number: `{}`", entry.name, entry.value))
}

fn key(entry: &Entry) -> Result<String, String> {
    ours_wireguard::keys::decode(&entry.value)
        .map_err(|error| format!("{}: {error}", entry.name))?;
    Ok(entry.value.clone())
}

fn flag(entry: &Entry) -> Result<bool, String> {
    match entry.value.to_ascii_lowercase().as_str() {
        "1" | "true" | "on" | "yes" => Ok(true),
        "0" | "false" | "off" | "no" => Ok(false),
        _ => Err(format!("{}: 0 or 1, not `{}`", entry.name, entry.value)),
    }
}

/// wg-quick's keys that ask the host for something this process does not do.
const SKIPPED: &[(&str, &str)] = &[
    ("preup", "commands are never run"),
    ("postup", "commands are never run"),
    ("predown", "commands are never run"),
    ("postdown", "commands are never run"),
    (
        "dns",
        "the endpoint sets no resolver; use the `dns` section",
    ),
    ("table", "routes are the endpoint's own"),
    ("saveconfig", "the file is not written back on exit"),
    ("fwmark", "use the endpoint's `dial.routing_mark`"),
];

/// The AmneziaWG key a normalized name is, if it is one.
fn awg_field<'a>(awg: &'a mut AwgOptions, key: &str) -> Option<AwgField<'a>> {
    Some(match key {
        "jc" => AwgField::Short(&mut awg.jc),
        "jmin" => AwgField::Short(&mut awg.jmin),
        "jmax" => AwgField::Short(&mut awg.jmax),
        "s1" => AwgField::Short(&mut awg.s1),
        "s2" => AwgField::Short(&mut awg.s2),
        "s3" => AwgField::Short(&mut awg.s3),
        "s4" => AwgField::Short(&mut awg.s4),
        "h1" => AwgField::Range(&mut awg.h1),
        "h2" => AwgField::Range(&mut awg.h2),
        "h3" => AwgField::Range(&mut awg.h3),
        "h4" => AwgField::Range(&mut awg.h4),
        "i1" => AwgField::Text(&mut awg.i1),
        "i2" => AwgField::Text(&mut awg.i2),
        "i3" => AwgField::Text(&mut awg.i3),
        "i4" => AwgField::Text(&mut awg.i4),
        "i5" => AwgField::Text(&mut awg.i5),
        "headerprotectionkey" => AwgField::Text(&mut awg.header_protection_key),
        "contentpaddingaddition" => AwgField::Range(&mut awg.content_padding_addition),
        "rekeyaftertime" => AwgField::Range(&mut awg.rekey_after_time),
        "rekeytimeout" => AwgField::Range(&mut awg.rekey_timeout),
        "rejectaftertime" => AwgField::Range(&mut awg.reject_after_time),
        "keepalivetimeout" => AwgField::Range(&mut awg.keepalive_timeout),
        "maxhandshakeattempts" => AwgField::Range(&mut awg.max_handshake_attempts),
        "randomtrailers" => AwgField::Flag(&mut awg.random_trailers),
        "disablecookies" => AwgField::Flag(&mut awg.disable_cookies),
        _ => return None,
    })
}

enum AwgField<'a> {
    Short(&'a mut u16),
    Range(&'a mut Range),
    Text(&'a mut String),
    Flag(&'a mut bool),
}

/// The options `text` sets, and what was skipped in it.
#[derive(Debug, Default, PartialEq)]
pub struct FromFile {
    pub private_key: String,
    pub listen_port: u16,
    pub address: Listable<Prefix>,
    pub mtu: u32,
    pub ciphers: Listable<String>,
    pub awg: Option<AwgOptions>,
    pub peers: Vec<WireGuardPeer>,
    pub warnings: Vec<String>,
}

/// Reads a configuration; errors and warnings are `<path>:<line>: ...`.
pub fn parse(path: &str, text: &str) -> Result<FromFile, String> {
    let at = |line: usize, message: String| format!("{path}:{line}: {message}");
    let (interface, peers) = sections(text).map_err(|(line, message)| at(line, message))?;
    let mut file = FromFile::default();
    let mut awg = AwgOptions::default();
    let mut awg_lines: Vec<(String, usize)> = Vec::new();
    let mut address = Vec::new();
    for entry in &interface.entries {
        let result: Result<(), String> = (|| {
            match entry.key.as_str() {
                "privatekey" => file.private_key = key(entry)?,
                "listenport" => file.listen_port = number(entry)?,
                "address" => address.extend(list(&entry.value)),
                "mtu" => file.mtu = number(entry)?,
                "ciphers" => file.ciphers = Listable(list(&entry.value)),
                other => {
                    if let Some((_, why)) = SKIPPED.iter().find(|(skipped, _)| *skipped == other) {
                        file.warnings
                            .push(at(entry.line, format!("{} is skipped: {why}", entry.name)));
                        return Ok(());
                    }
                    let field = awg_field(&mut awg, other)
                        .ok_or_else(|| format!("unknown key `{}` in [Interface]", entry.name))?;
                    match field {
                        AwgField::Short(slot) => *slot = number(entry)?,
                        AwgField::Range(slot) => *slot = Range(entry.value.clone()),
                        AwgField::Text(slot) => *slot = entry.value.clone(),
                        AwgField::Flag(slot) => *slot = flag(entry)?,
                    }
                    awg_lines.push((other.to_string(), entry.line));
                }
            }
            Ok(())
        })();
        result.map_err(|message| at(entry.line, message))?;
    }
    let first = interface
        .entries
        .iter()
        .find(|entry| entry.key == "address")
        .map_or(interface.line, |entry| entry.line);
    file.address =
        decode(strings(address)).map_err(|error| at(first, format!("Address: {error}")))?;
    if awg != AwgOptions::default() {
        // The block's own checks name the field, `awg.h2: ...`: that is the line to blame.
        if let Err(error) = crate::awg::parse(Some(&awg)) {
            let named = error
                .strip_prefix("awg.")
                .and_then(|rest| rest.split(':').next())
                .map(normalize);
            let line = awg_lines
                .iter()
                .find(|(key, _)| Some(key) == named.as_ref())
                .or(awg_lines.first())
                .map_or(interface.line, |(_, line)| *line);
            return Err(at(line, error));
        }
        file.awg = Some(awg);
    }
    for section in &peers {
        file.peers.push(
            peer(section, &mut file.warnings, &at).map_err(|(line, message)| at(line, message))?,
        );
    }
    Ok(file)
}

fn peer(
    section: &Section,
    warnings: &mut Vec<String>,
    at: &dyn Fn(usize, String) -> String,
) -> Result<WireGuardPeer, (usize, String)> {
    let mut peer = WireGuardPeer {
        name: section.name.clone(),
        enabled: section.disabled.then_some(false),
        ..WireGuardPeer::default()
    };
    let mut allowed = Vec::new();
    for entry in &section.entries {
        let result: Result<(), String> = (|| {
            match entry.key.as_str() {
                "publickey" => peer.public_key = key(entry)?,
                "presharedkey" => peer.pre_shared_key = key(entry)?,
                "allowedips" => allowed.extend(list(&entry.value)),
                "endpoint" => {
                    let (host, port) = entry
                        .value
                        .rsplit_once(':')
                        .ok_or_else(|| format!("Endpoint: `{}` is not host:port", entry.value))?;
                    let bracketed = host.strip_prefix('[').map(|host| host.strip_suffix(']'));
                    let host = match bracketed {
                        Some(Some(host)) => host,
                        Some(None) => "",
                        None => host,
                    };
                    if host.is_empty()
                        || host.contains(|c: char| c.is_whitespace() || "[]".contains(c))
                    {
                        return Err(format!("Endpoint: `{}` is not host:port", entry.value));
                    }
                    peer.address = host.to_string();
                    peer.port = port
                        .parse()
                        .ok()
                        .filter(|&port| port != 0)
                        .ok_or_else(|| format!("Endpoint: `{port}` is not a port"))?;
                }
                "persistentkeepalive" => {
                    let value = if entry.value.eq_ignore_ascii_case("off") {
                        "0"
                    } else {
                        entry.value.as_str()
                    };
                    let range = Range(value.to_string());
                    crate::awg::range("PersistentKeepalive", &range)?;
                    peer.persistent_keepalive_interval = range;
                }
                // amneziawg-tools' per-peer switch of AmneziaWG 1.5, which 2.0 dropped.
                "advancedsecurity" => warnings.push(at(
                    entry.line,
                    format!(
                        "{} is skipped: AmneziaWG 1.5's, not taken by 2.0 and later",
                        entry.name
                    ),
                )),
                _ => return Err(format!("unknown key `{}` in [Peer]", entry.name)),
            }
            Ok(())
        })();
        result.map_err(|message| (entry.line, message))?;
    }
    if peer.public_key.is_empty() {
        return Err((section.line, "[Peer] without PublicKey".to_string()));
    }
    let first = section
        .entries
        .iter()
        .find(|entry| entry.key == "allowedips")
        .map_or(section.line, |entry| entry.line);
    peer.allowed_ips = decode::<Listable<Prefixable>>(strings(allowed))
        .map_err(|error| (first, format!("AllowedIPs: {error}")))?;
    Ok(peer)
}

/// Reads `options.config_file` into `options`: what the file can say replaces what the endpoint
/// says, each such field the endpoint sets is named in a warning.
pub fn load(options: &mut WireGuardEndpointOptions) -> Result<(), String> {
    let path = options.config_file.clone();
    let text = std::fs::read_to_string(&path)
        .map_err(|error| format!("config_file: read {path}: {error}"))?;
    take(options, &text)
}

/// Takes what `text`, the `config_file` of `options`, can say.
pub fn take(options: &mut WireGuardEndpointOptions, text: &str) -> Result<(), String> {
    let path = options.config_file.clone();
    let file = parse(&path, text)?;
    let ignored = [
        ("private_key", !options.private_key.is_empty()),
        ("listen_port", options.listen_port != 0),
        ("address", !options.address.0.is_empty()),
        ("mtu", options.mtu != 0),
        ("ciphers", !options.ciphers.0.is_empty()),
        ("awg", options.awg.is_some()),
        ("peers", !options.peers.is_empty()),
    ];
    for (field, _) in ignored.iter().filter(|(_, set)| *set) {
        options.warnings.push(format!(
            "`{field}` is ignored: config_file {path} is the source of it"
        ));
    }
    options.warnings.extend(file.warnings);
    options.private_key = file.private_key;
    options.listen_port = file.listen_port;
    options.address = file.address;
    options.mtu = file.mtu;
    options.ciphers = file.ciphers;
    options.awg = file.awg;
    options.peers = file.peers;
    Ok(())
}

/// The AmneziaWG keys of `awg` as a configuration file writes them, zero ones left out.
pub fn awg_lines(awg: &AwgOptions) -> Vec<(&'static str, String)> {
    let mut lines = Vec::new();
    let shorts = [
        ("Jc", awg.jc),
        ("Jmin", awg.jmin),
        ("Jmax", awg.jmax),
        ("S1", awg.s1),
        ("S2", awg.s2),
        ("S3", awg.s3),
        ("S4", awg.s4),
    ];
    lines.extend(
        shorts
            .into_iter()
            .filter(|(_, value)| *value != 0)
            .map(|(key, value)| (key, value.to_string())),
    );
    let texts = [
        ("H1", &awg.h1.0),
        ("H2", &awg.h2.0),
        ("H3", &awg.h3.0),
        ("H4", &awg.h4.0),
        ("I1", &awg.i1),
        ("I2", &awg.i2),
        ("I3", &awg.i3),
        ("I4", &awg.i4),
        ("I5", &awg.i5),
        ("HeaderProtectionKey", &awg.header_protection_key),
        ("ContentPaddingAddition", &awg.content_padding_addition.0),
        ("RekeyAfterTime", &awg.rekey_after_time.0),
        ("RekeyTimeout", &awg.rekey_timeout.0),
        ("RejectAfterTime", &awg.reject_after_time.0),
        ("KeepaliveTimeout", &awg.keepalive_timeout.0),
        ("MaxHandshakeAttempts", &awg.max_handshake_attempts.0),
    ];
    lines.extend(
        texts
            .into_iter()
            .filter(|(_, value)| !value.is_empty() && *value != "0")
            .map(|(key, value)| (key, value.clone())),
    );
    for (key, value) in [
        ("RandomTrailers", awg.random_trailers),
        ("DisableCookies", awg.disable_cookies),
    ] {
        if value {
            lines.push((key, "1".to_string()));
        }
    }
    lines
}

/// A `[Peer]` section for `peer`, as `wg showconf` writes one.
pub fn peer_section(peer: &WireGuardPeer) -> String {
    let mut text = String::from("[Peer]\n");
    if !peer.name.is_empty() {
        text.push_str(&format!("# Name = {}\n", peer.name));
    }
    if !peer.enabled() {
        text.push_str("# Enabled = false\n");
    }
    text.push_str(&format!("PublicKey = {}\n", peer.public_key));
    if !peer.pre_shared_key.is_empty() {
        text.push_str(&format!("PresharedKey = {}\n", peer.pre_shared_key));
    }
    if !peer.allowed_ips.0.is_empty() {
        text.push_str(&format!(
            "AllowedIPs = {}\n",
            peer.allowed_ips
                .0
                .iter()
                .map(|prefix| prefix.0.to_string())
                .collect::<Vec<_>>()
                .join(", ")
        ));
    }
    if !peer.address.is_empty() {
        let host = if peer.address.contains(':') {
            format!("[{}]", peer.address)
        } else {
            peer.address.clone()
        };
        text.push_str(&format!(
            "Endpoint = {host}:{}\n",
            if peer.port == 0 { 51820 } else { peer.port }
        ));
    }
    if !peer.persistent_keepalive_interval.0.is_empty()
        && peer.persistent_keepalive_interval.0 != "0"
    {
        text.push_str(&format!(
            "PersistentKeepalive = {}\n",
            peer.persistent_keepalive_interval.0
        ));
    }
    text
}

/// `text` with `peer` appended as a section of its own; the rest is left byte for byte.
pub fn append_peer(text: &str, peer: &WireGuardPeer) -> String {
    let mut out = text.to_string();
    if !out.is_empty() && !out.ends_with('\n') {
        out.push('\n');
    }
    if !out.is_empty() && !out.ends_with("\n\n") {
        out.push('\n');
    }
    out.push_str(&peer_section(peer));
    out
}

/// The interface and the peers of `text`, and which of them has `public_key`.
fn find(
    path: &str,
    text: &str,
    public_key: &str,
) -> Result<(Section, Vec<Section>, usize), String> {
    let (interface, peers) =
        sections(text).map_err(|(line, message)| format!("{path}:{line}: {message}"))?;
    let index = peers
        .iter()
        .position(|section| {
            // Of a repeated key the last one counts, as in `parse`.
            section
                .entries
                .iter()
                .rfind(|entry| entry.key == "publickey")
                .is_some_and(|entry| entry.value == public_key)
        })
        .ok_or_else(|| format!("{path}: no peer with public key {public_key}"))?;
    Ok((interface, peers, index))
}

/// `text` with the keys of the peer `public_key` replaced; its preshared key only if it has one.
pub fn rekey_peer(
    path: &str,
    text: &str,
    public_key: &str,
    new: &WireGuardPeer,
) -> Result<String, String> {
    let (_, peers, index) = find(path, text, public_key)?;
    let mut lines: Vec<String> = text.split_inclusive('\n').map(str::to_string).collect();
    for entry in &peers[index].entries {
        let value = match entry.key.as_str() {
            "publickey" => &new.public_key,
            "presharedkey" => &new.pre_shared_key,
            _ => continue,
        };
        let line = &mut lines[entry.line - 1];
        *line = line.replacen(&entry.value, value, 1);
    }
    Ok(lines.concat())
}

/// `text` with the peer `public_key` enabled, or disabled by the comment `# Enabled = false`.
pub fn enable_peer(
    path: &str,
    text: &str,
    public_key: &str,
    enabled: bool,
) -> Result<String, String> {
    let (interface, peers, index) = find(path, text, public_key)?;
    let start = peers[index].line;
    let end = peers
        .iter()
        .chain([&interface])
        .map(|section| section.line - 1)
        .filter(|line| *line >= start)
        .min();
    let mut lines: Vec<&str> = text.split_inclusive('\n').collect();
    let end = end.unwrap_or(lines.len());
    let mut section = lines[start..end].to_vec();
    section.retain(|line| enabled_comment(line).is_none());
    if !enabled {
        let crlf = lines[start - 1].ends_with("\r\n");
        let comment = if crlf {
            "# Enabled = false\r\n"
        } else {
            "# Enabled = false\n"
        };
        section.insert(0, comment);
    }
    lines.splice(start..end, section);
    Ok(lines.concat())
}

/// `text` without the `[Peer]` section of `public_key`. The comments right above the next
/// section are that section's and stay.
pub fn remove_peer(path: &str, text: &str, public_key: &str) -> Result<String, String> {
    let (interface, peers, index) = find(path, text, public_key)?;
    let lines: Vec<&str> = text.split_inclusive('\n').collect();
    let is_comment = |line: &str| {
        line.trim().starts_with('#')
            && comment(line, "name").is_none()
            && enabled_comment(line).is_none()
    };
    let start = peers[index].line - 1;
    // `[Interface]` may stand anywhere, after a peer too.
    let next = peers
        .get(index + 1)
        .into_iter()
        .chain([&interface])
        .map(|section| section.line - 1)
        .filter(|line| *line > start)
        .min();
    let mut end = next.unwrap_or(lines.len());
    if next.is_some() {
        while end > start + 1 && {
            let line = lines[end - 1].trim();
            line.is_empty() || is_comment(line)
        } {
            end -= 1;
        }
    }
    let mut start = start;
    while start > 0 && is_comment(lines[start - 1]) {
        start -= 1;
    }
    // A blank line that separated the section from the one before goes with it.
    if start > 0 && lines[start - 1].trim().is_empty() {
        start -= 1;
    }
    Ok(lines[..start].concat() + &lines[end..].concat())
}

#[cfg(test)]
mod tests {
    use super::*;

    const KEY: &str = "YFsKGxxS1VBXFikmJUj5Mfq8BALT2DfVqqvlaB9yp34=";
    const PEER: &str = "xTIBA5rboUvnH4htodjb6e697QjLERt1NAB4mZqp8Dg=";

    fn text(interface: &str, peers: &str) -> String {
        format!("[Interface]\nPrivateKey = {KEY}\n{interface}\n{peers}")
    }

    #[test]
    fn a_plain_configuration_maps_onto_the_options() {
        let text = text(
            "ListenPort = 51820\nAddress = 10.8.0.1/24, fd00::1/64\nMTU = 1420 # comment\n",
            &format!(
                "[Peer]\n# Name = phone\nPublicKey = {PEER}\nPresharedKey = {KEY}\nAllowedIPs = 10.8.0.2/32\nallowedips = fd00::2/128\nEndpoint = [2001:db8::1]:51821\nPersistentKeepalive = 25\n"
            ),
        );
        let file = parse("wg0.conf", &text).unwrap();
        assert_eq!(
            (file.listen_port, file.mtu, file.address.0.len()),
            (51820, 1420, 2)
        );
        assert_eq!(file.awg, None);
        let peer = &file.peers[0];
        assert_eq!(
            (
                peer.name.as_str(),
                peer.address.as_str(),
                peer.port,
                peer.allowed_ips.0.len()
            ),
            ("phone", "2001:db8::1", 51821, 2)
        );
        assert_eq!(peer.persistent_keepalive_interval, Range("25".into()));
        assert!(file.warnings.is_empty());
    }

    /// Found by fuzzing: the section of the last peer ran to the end of the file.
    #[test]
    fn removing_a_peer_keeps_an_interface_below_it() {
        let interface = format!("[Interface]\nPrivateKey = {KEY}\n");
        let text = format!("[Peer]\nPublicKey = {PEER}\n\n# mine\n{interface}");
        assert_eq!(
            remove_peer("wg0.conf", &text, PEER).unwrap(),
            format!("\n# mine\n{interface}")
        );
    }

    #[test]
    fn a_peer_is_removed_by_the_key_it_is_read_with() {
        let first = format!("[Peer]\nPublicKey = {PEER}\nPublicKey = {KEY}\n");
        let text = text("", &format!("{first}\n[Peer]\nPublicKey = {PEER}\n"));
        let left = parse("wg0.conf", &remove_peer("wg0.conf", &text, PEER).unwrap()).unwrap();
        let keys: Vec<&str> = left
            .peers
            .iter()
            .map(|peer| peer.public_key.as_str())
            .collect();
        assert_eq!(keys, [KEY]);
    }

    #[cfg(feature = "awg")]
    /// Found by fuzzing: `[ host:port` read as the host ` host`, port 0 written back as 51820.
    #[test]
    fn an_endpoint_with_unbalanced_brackets_spaces_or_port_0_is_refused() {
        for endpoint in [
            "[ vpn.example.com:51820",
            "[vpn.example.com:1",
            "vpn.example.com]:1",
            "a b:1",
            ":1",
            "[]:1",
        ] {
            let text = text(
                "",
                &format!("[Peer]\nPublicKey = {PEER}\nEndpoint = {endpoint}\n"),
            );
            let error = parse("wg0.conf", &text).unwrap_err();
            assert!(error.contains("is not host:port"), "{endpoint}: {error}");
        }
        let zero = text(
            "",
            &format!("[Peer]\nPublicKey = {PEER}\nEndpoint = vpn.example.com:0\n"),
        );
        assert!(
            parse("wg0.conf", &zero)
                .unwrap_err()
                .contains("is not a port")
        );
        let bracketed = text(
            "",
            &format!("[Peer]\nPublicKey = {PEER}\nEndpoint = [2001:db8::1]:51820\n"),
        );
        assert_eq!(
            parse("wg0.conf", &bracketed).unwrap().peers[0].address,
            "2001:db8::1"
        );
    }

    #[test]
    fn awg_and_cipher_keys_are_taken_in_either_spelling() {
        let text = text(
            "Jc = 4\nJmin = 40\nJmax = 70\nS1 = 15\nH1 = 100-200\nI1 = <b 0x01><r 8>\nheader_protection_key = 0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20\nS2 = 12\nS3 = 12\nS4 = 12\nRandomTrailers = 1\nRekeyAfterTime = 100-130\nCiphers = aes-gcm-256, chacha20-poly1305",
            "",
        );
        let file = parse("awg0.conf", &text).unwrap();
        let awg = file.awg.unwrap();
        assert_eq!(
            (awg.jc, awg.s1, awg.h1.0.as_str(), awg.i1.as_str()),
            (4, 15, "100-200", "<b 0x01><r 8>")
        );
        assert!(awg.random_trailers);
        assert_eq!(awg.rekey_after_time, Range("100-130".into()));
        assert_eq!(file.ciphers.0, ["aes-gcm-256", "chacha20-poly1305"]);
        let lines = awg_lines(&awg);
        assert!(lines.contains(&("HeaderProtectionKey", awg.header_protection_key.clone())));
        assert!(lines.contains(&("RandomTrailers", "1".to_string())));
    }

    #[test]
    fn errors_name_the_file_and_line() {
        let bad = |text: &str| parse("x.conf", text).unwrap_err();
        assert_eq!(
            bad(&text("ListenPort = many", "")),
            "x.conf:3: ListenPort: not a number: `many`"
        );
        assert_eq!(
            bad(&text("Frobnicate = 1", "")),
            "x.conf:3: unknown key `Frobnicate` in [Interface]"
        );
        assert_eq!(
            bad(&text("", "[Peer]\nPublicKey = short\n")),
            "x.conf:5: PublicKey: invalid base64: Invalid input length: 5"
        );
        assert_eq!(
            bad(&text(
                "",
                &format!("[Peer]\nPublicKey = {PEER}\nAllowedIPs = 10.0.0.300/32\n")
            ))
            .split(':')
            .take(2)
            .collect::<Vec<_>>(),
            ["x.conf", "6"]
        );
        assert_eq!(
            bad(&text("", "[Peer]\nAllowedIPs = 10.0.0.0/8\n")),
            "x.conf:4: [Peer] without PublicKey"
        );
        assert_eq!(
            bad("PrivateKey = x\n"),
            "x.conf:1: `PrivateKey` outside a section"
        );
        assert_eq!(
            bad("[Interface]\n[Interface]\n"),
            "x.conf:2: a second [Interface]"
        );
        #[cfg(feature = "awg")]
        assert!(bad(&text("Jc = 1\nH2 = 9-3", "")).starts_with("x.conf:4: awg.h2:"));
    }

    #[test]
    fn host_keys_are_skipped_with_a_warning() {
        let file = parse(
            "x.conf",
            &text(
                "PostUp = iptables -A FORWARD\nDNS = 1.1.1.1\nTable = off\nFwMark = 0x1",
                &format!("[Peer]\nPublicKey = {PEER}\nAdvancedSecurity = on\n"),
            ),
        )
        .unwrap();
        assert_eq!(file.warnings.len(), 5);
        assert_eq!(
            file.warnings[0],
            "x.conf:3: PostUp is skipped: commands are never run"
        );
    }

    #[test]
    fn duplicated_endpoint_fields_are_named_once_each() {
        let path = std::env::temp_dir().join(format!("ours-wg-conf-{}.conf", std::process::id()));
        std::fs::write(&path, text("ListenPort = 1000\nAddress = 10.0.0.1/24", "")).unwrap();
        let mut options = WireGuardEndpointOptions {
            config_file: path.to_string_lossy().into_owned(),
            private_key: "other".into(),
            listen_port: 2000,
            mode: "userspace".into(),
            ..WireGuardEndpointOptions::default()
        };
        load(&mut options).unwrap();
        std::fs::remove_file(&path).unwrap();
        assert_eq!(
            (
                options.listen_port,
                options.private_key.as_str(),
                options.mode.as_str()
            ),
            (1000, KEY, "userspace")
        );
        assert_eq!(options.warnings.len(), 2, "{:?}", options.warnings);
        assert!(options.warnings[0].starts_with("`private_key` is ignored"));
    }

    #[test]
    fn peers_are_appended_and_removed_leaving_the_rest_as_written() {
        let original = format!(
            "# server\n[Interface]\nPrivateKey = {KEY} # key\n\n# first\n[Peer]\nPublicKey = {PEER}\nAllowedIPs = 10.8.0.2/32\n\n# keep me\n[Peer]\nPublicKey = {KEY}\nAllowedIPs = 10.8.0.3/32"
        );
        let added = WireGuardPeer {
            name: "laptop".into(),
            public_key: KEY.into(),
            allowed_ips: decode(strings(vec!["10.8.0.4/32".into()])).unwrap(),
            ..WireGuardPeer::default()
        };
        let appended = append_peer(&original, &added);
        assert_eq!(
            appended,
            format!(
                "{original}\n\n[Peer]\n# Name = laptop\nPublicKey = {KEY}\nAllowedIPs = 10.8.0.4/32\n"
            )
        );
        assert_eq!(parse("x", &appended).unwrap().peers[2].name, "laptop");
        let removed = remove_peer("x", &original, PEER).unwrap();
        assert_eq!(
            removed,
            format!(
                "# server\n[Interface]\nPrivateKey = {KEY} # key\n\n# keep me\n[Peer]\nPublicKey = {KEY}\nAllowedIPs = 10.8.0.3/32"
            )
        );
        assert!(remove_peer("x", &original, "missing").is_err());
    }

    #[test]
    fn a_peer_is_disabled_and_enabled_again_by_a_comment() {
        for original in [
            format!(
                "[Interface]\nPrivateKey = {KEY}\n\n[Peer]\nPublicKey = {KEY}\n\n# the phone\n[Peer]\n# Name = phone\nPublicKey = {PEER}\nAllowedIPs = 10.8.0.2/32\n"
            ),
            format!("[Peer]\nPublicKey = {PEER}\n\n[Interface]\nPrivateKey = {KEY}"),
        ] {
            for original in [original.clone(), original.replace('\n', "\r\n")] {
                let off = enable_peer("x", &original, PEER, false).unwrap();
                let states = |text: &str| -> Vec<(String, bool)> {
                    let peers = parse("x", text).unwrap().peers;
                    peers
                        .iter()
                        .map(|peer| (peer.public_key.clone(), peer.enabled()))
                        .collect()
                };
                let expected: Vec<(String, bool)> = states(&original)
                    .into_iter()
                    .map(|(key, _)| (key.clone(), key != PEER))
                    .collect();
                assert_eq!(states(&off), expected, "{off}");
                assert_eq!(off.matches("Enabled").count(), 1, "{off}");
                assert_eq!(enable_peer("x", &off, PEER, false).unwrap(), off);
                assert_eq!(enable_peer("x", &off, PEER, true).unwrap(), original);
                assert!(
                    !remove_peer("x", &off, PEER).unwrap().contains("Enabled"),
                    "the comment goes with its peer"
                );
            }
        }
    }

    #[test]
    fn a_peer_gets_new_keys_in_place() {
        let original = format!(
            "[Interface]\nPrivateKey = {KEY}\n\n[Peer]\nPublicKey = {PEER} # mine\nPresharedKey = {PEER}\nAllowedIPs = 10.8.0.2/32\n"
        );
        let new = WireGuardPeer {
            public_key: KEY.into(),
            pre_shared_key: "next".into(),
            ..WireGuardPeer::default()
        };
        assert_eq!(
            rekey_peer("x", &original, PEER, &new).unwrap(),
            format!(
                "[Interface]\nPrivateKey = {KEY}\n\n[Peer]\nPublicKey = {KEY} # mine\nPresharedKey = next\nAllowedIPs = 10.8.0.2/32\n"
            )
        );
    }
}
