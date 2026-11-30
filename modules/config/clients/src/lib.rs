//! The `clients` module: what clients of this host are given. WireGuard clients are made here
//! (keys, a tunnel address, a peer of the endpoint) and exported as `wg`/`awg` configurations,
//! QR codes and sing-box and Xray outbounds; the users of `vless`, `hysteria2` and `tuic`
//! inbounds get share links and a subscription.
//!
//! A new peer is kept where the endpoint's peers are: appended to its `config_file`, or else
//! written into the YAML configuration as the dashboard writes an edit. Nothing here runs with
//! the instance; the Admin API and `ours client` call it with the configuration they hold.

mod links;
mod qr;
mod wg;

use std::io::Write;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};

use ours_api::config::Config;
use ours_json::{Member, Node, Value};
use ours_mod_wireguard::conf;
use ours_mod_wireguard::options::{WireGuardEndpointOptions, WireGuardPeer};
use ours_native_config::Segment;
use ours_net_info::wan::Wan;

pub use wg::{Client, Server};

pub const MODULE: ours_api::Module = ours_api::Module {
    name: "clients",
    requires: &["wireguard"],
    provides: &[],
};

/// The host's WANs now, for `auto` addresses; none when they cannot be read.
pub fn wans() -> Vec<Wan> {
    ours_net_info::wan::read().unwrap_or_default()
}

/// Where a change to the peers goes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Change {
    /// The endpoint's `config_file` as it is to be written.
    File { path: PathBuf, text: String },
    /// The YAML configuration as it is to be written.
    Source(String),
}

/// An answer: what to show, what to write, what to warn about.
#[derive(Debug)]
pub struct Reply {
    pub value: Value,
    pub change: Option<Change>,
    pub warnings: Vec<String>,
}

fn object(members: Vec<(&str, Value)>) -> Value {
    Value::Object(
        members
            .into_iter()
            .map(|(key, value)| Member::new(key, value))
            .collect(),
    )
}

fn string(text: impl Into<String>) -> Value {
    Value::String(text.into())
}

fn array(items: impl IntoIterator<Item = Value>) -> Value {
    Value::Array(items.into_iter().map(Node::new).collect())
}

fn endpoint<'a>(config: &'a Config, tag: &str) -> Result<&'a WireGuardEndpointOptions, String> {
    let (_, blocks) = config
        .endpoints
        .iter()
        .find(|(name, _)| name == tag)
        .ok_or_else(|| format!("no endpoint `{tag}`"))?;
    if blocks.kind() != Some("wireguard") {
        return Err(format!("endpoint `{tag}` is not a wireguard endpoint"));
    }
    blocks.protocol::<WireGuardEndpointOptions>()
}

/// The inbounds that have share links, in their runtime view.
fn inbounds(config: &Config) -> Vec<(String, Value)> {
    let Value::Object(view) = ours_native_config::runtime(config) else {
        return Vec::new();
    };
    let Some(Value::Object(inbounds)) = view
        .into_iter()
        .find(|member| member.key == "inbounds")
        .map(|member| member.value.value)
    else {
        return Vec::new();
    };
    inbounds
        .into_iter()
        .filter(|member| matches!(&member.value.value, Value::Object(fields) if fields.iter().any(|field| field.key == "type" && matches!(&field.value.value, Value::String(kind) if links::PROTOCOLS.contains(&kind.as_str())))))
        .map(|member| (member.key, member.value.value))
        .collect()
}

/// Why the endpoint's `config_file` cannot take a new peer, if it cannot.
pub fn check_writable(path: &Path) -> Result<(), String> {
    let refuse = |error: std::io::Error| {
        format!(
            "config_file {}: not writable ({error}): adding and removing clients is disabled",
            path.display()
        )
    };
    std::fs::OpenOptions::new()
        .append(true)
        .open(path)
        .map_err(refuse)?;
    let directory = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let probe = directory.join(format!(".ours-clients-{}.probe", std::process::id()));
    std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&probe)
        .map_err(refuse)?;
    let _ = std::fs::remove_file(&probe);
    Ok(())
}

/// Writes `text` to `path` by a temporary file renamed over it, keeping its permissions.
pub fn write_atomic(path: &Path, text: &str) -> Result<(), String> {
    let directory = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let name = path
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or("config");
    let temp = directory.join(format!(".{name}.ours-{}.tmp", std::process::id()));
    let mode = std::fs::metadata(path)
        .map(|metadata| std::os::unix::fs::PermissionsExt::mode(&metadata.permissions()))
        .unwrap_or(0o600);
    let result = (|| {
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(mode & 0o7777)
            .open(&temp)?;
        file.write_all(text.as_bytes())?;
        file.sync_all()?;
        std::fs::rename(&temp, path)
    })();
    result.map_err(|error| {
        let _ = std::fs::remove_file(&temp);
        format!("write {}: {error}", path.display())
    })
}

/// Writes a change that is a file; a `Source` is written to `config`, the YAML file, if given.
pub fn persist(change: &Change, config: Option<&Path>) -> Result<(), String> {
    match change {
        Change::File { path, text } => write_atomic(path, text),
        Change::Source(text) => match config {
            Some(path) => write_atomic(path, text),
            None => Err("the configuration is not one file: the change cannot be saved".into()),
        },
    }
}

fn peers_path(tag: &str) -> Vec<Segment> {
    ["endpoints", tag, "wireguard", "peers"]
        .into_iter()
        .map(Segment::key)
        .collect()
}

fn peer_yaml(peer: &WireGuardPeer) -> String {
    let addresses = peer
        .allowed_ips
        .0
        .iter()
        .map(|prefix| prefix.0.to_string())
        .collect::<Vec<_>>()
        .join(", ");
    let mut text = String::new();
    if !peer.name.is_empty() {
        text.push_str(&format!("- name: {}\n  ", yaml_scalar(&peer.name)));
    } else {
        text.push_str("- ");
    }
    text.push_str(&format!(
        "public_key: {}\n  pre_shared_key: {}\n  allowed_ips: [{addresses}]",
        peer.public_key, peer.pre_shared_key
    ));
    text
}

/// A name as a YAML scalar: quoted unless it is plain letters, digits, `-`, `_` and `.`.
fn yaml_scalar(text: &str) -> String {
    if !text.is_empty()
        && text
            .chars()
            .all(|c| c.is_alphanumeric() || matches!(c, '-' | '_' | '.'))
        && text.parse::<f64>().is_err()
    {
        text.to_string()
    } else {
        format!("\"{}\"", text.replace('\\', "\\\\").replace('"', "\\\""))
    }
}

fn edit_error(tag: &str) -> impl Fn(ours_native_config::Error) -> String + '_ {
    move |error| {
        format!(
            "endpoint `{tag}`: the peers cannot be edited in the YAML ({error}); write them as a block list, or use config_file"
        )
    }
}

/// The YAML source with `peer` added to the endpoint's `peers`.
fn add_to_source(source: &str, tag: &str, peer: &WireGuardPeer) -> Result<String, String> {
    let item = peer_yaml(peer);
    let path = peers_path(tag);
    match ours_native_config::fragment(source, &path) {
        Ok(list) => {
            let list = list.trim_end();
            let text = match list {
                "" | "[]" => item,
                list if list.starts_with("- ") || list.starts_with("-\n") => {
                    format!("{list}\n{item}")
                }
                _ => {
                    return Err(format!(
                        "endpoint `{tag}`: its peers are written inline; write them as a block list to add clients"
                    ));
                }
            };
            ours_native_config::replace(source, &path, &text).map_err(edit_error(tag))
        }
        Err(_) => {
            let block = &path[..3];
            let current = ours_native_config::fragment(source, block).map_err(edit_error(tag))?;
            if current.trim_start().starts_with('{') {
                return Err(format!(
                    "endpoint `{tag}`: the wireguard block is written inline; write it as a block to add clients"
                ));
            }
            let indented = item.replace('\n', "\n  ");
            ours_native_config::replace(
                source,
                block,
                &format!("{}\npeers:\n  {indented}", current.trim_end()),
            )
            .map_err(edit_error(tag))
        }
    }
}

fn remove_from_source(
    source: &str,
    tag: &str,
    index: usize,
    count: usize,
) -> Result<String, String> {
    let path = peers_path(tag);
    let mut items = Vec::new();
    for other in (0..count).filter(|other| *other != index) {
        let mut item = path.clone();
        item.push(Segment::Index(other));
        let text = ours_native_config::fragment(source, &item).map_err(edit_error(tag))?;
        items.push(format!("- {}", text.replace('\n', "\n  ")));
    }
    let text = if items.is_empty() {
        "[]".to_string()
    } else {
        items.join("\n")
    };
    ours_native_config::replace(source, &path, &text).map_err(edit_error(tag))
}

/// Every client: the peers of each wireguard endpoint, the users of each inbound with links.
pub fn list(config: &Config) -> Value {
    let mut entries = Vec::new();
    for (tag, blocks) in &config.endpoints {
        let Ok(options) = blocks.protocol::<WireGuardEndpointOptions>() else {
            continue;
        };
        let clients = options.peers.iter().map(|peer| {
            object(vec![
                ("name", string(&peer.name)),
                ("public_key", string(&peer.public_key)),
                (
                    "addresses",
                    array(
                        peer.allowed_ips
                            .0
                            .iter()
                            .map(|prefix| string(prefix.0.to_string())),
                    ),
                ),
            ])
        });
        let file = if options.config_file.is_empty() {
            Value::Null
        } else {
            string(&options.config_file)
        };
        let writable = match options.config_file.as_str() {
            "" => Value::Null,
            path => match check_writable(Path::new(path)) {
                Ok(()) => Value::Bool(true),
                Err(error) => string(error),
            },
        };
        entries.push(object(vec![
            ("tag", string(tag)),
            ("type", string("wireguard")),
            ("config_file", file),
            ("writable", writable),
            ("clients", array(clients)),
        ]));
    }
    for (tag, inbound) in inbounds(config) {
        let kind = match &inbound {
            Value::Object(fields) => fields
                .iter()
                .find(|field| field.key == "type")
                .map(|field| field.value.value.clone())
                .unwrap_or(Value::Null),
            _ => Value::Null,
        };
        let clients = links::users(&inbound)
            .into_iter()
            .map(|name| object(vec![("name", string(name))]));
        entries.push(object(vec![
            ("tag", string(tag)),
            ("type", kind),
            ("clients", array(clients)),
        ]));
    }
    array(entries)
}

/// Every format of a WireGuard client: `wg`, `awg`, `qr` (of the `.conf` a client takes),
/// `sing-box`, `xray`; what a format cannot express is under `unavailable`.
fn formats(server: &Server, client: &Client) -> Value {
    let mut available = Vec::new();
    let mut unavailable = Vec::new();
    let mut put = |name: &str, result: Result<String, String>| match result {
        Ok(text) => available.push(Member::new(name, string(text))),
        Err(error) => unavailable.push(Member::new(name, string(error))),
    };
    let plain = wg::conf(server, client, false);
    put("wg", plain.clone());
    let awg = wg::conf(server, client, true);
    put("awg", awg.clone());
    put("qr", plain.or(awg).and_then(|text| qr::svg(&text)));
    put(
        "sing-box",
        wg::sing_box(server, client).map(|value| ours_json::to_string_pretty(&value)),
    );
    put(
        "xray",
        wg::xray(server, client).map(|value| ours_json::to_string_pretty(&value)),
    );
    object(vec![
        ("formats", Value::Object(available)),
        ("unavailable", Value::Object(unavailable)),
    ])
}

fn with(value: Value, more: Vec<(&str, Value)>) -> Value {
    let Value::Object(mut members) = value else {
        return value;
    };
    members.splice(
        0..0,
        more.into_iter().map(|(key, value)| Member::new(key, value)),
    );
    Value::Object(members)
}

/// Adds a client to the wireguard endpoint `tag`: fresh keys, the next free addresses, a peer
/// where the endpoint keeps them. The private key is in the answer only.
pub fn add(
    config: &Config,
    source: &str,
    tag: &str,
    name: &str,
    wans: &[Wan],
) -> Result<Reply, String> {
    let options = endpoint(config, tag)?;
    if !options.config_file.is_empty() {
        check_writable(Path::new(&options.config_file))?;
    }
    let mut warnings = Vec::new();
    let server = wg::server(options, wg::public_endpoint(options, wans, &mut warnings)?)?;
    let (client, peer) = wg::new_client(name, options)?;
    let change = if options.config_file.is_empty() {
        Change::Source(add_to_source(source, tag, &peer)?)
    } else {
        let path = PathBuf::from(&options.config_file);
        let text = std::fs::read_to_string(&path)
            .map_err(|error| format!("config_file: read {}: {error}", path.display()))?;
        Change::File {
            path,
            text: conf::append_peer(&text, &peer),
        }
    };
    let value = with(
        formats(&server, &client),
        vec![
            ("name", string(&client.name)),
            ("public_key", string(&client.public_key)),
            ("addresses", array(client.addresses.iter().map(string))),
        ],
    );
    Ok(Reply {
        value,
        change: Some(change),
        warnings,
    })
}

fn find_peer(options: &WireGuardEndpointOptions, who: &str) -> Result<usize, String> {
    options
        .peers
        .iter()
        .position(|peer| (!peer.name.is_empty() && peer.name == who) || peer.public_key == who)
        .ok_or_else(|| format!("no client `{who}` (a name or a public key)"))
}

/// Removes the client `who` (a name or a public key) from the endpoint `tag`.
pub fn remove(config: &Config, source: &str, tag: &str, who: &str) -> Result<Reply, String> {
    let options = endpoint(config, tag)?;
    let index = find_peer(options, who)?;
    let public_key = &options.peers[index].public_key;
    let change = if options.config_file.is_empty() {
        Change::Source(remove_from_source(source, tag, index, options.peers.len())?)
    } else {
        let path = PathBuf::from(&options.config_file);
        check_writable(&path)?;
        let text = std::fs::read_to_string(&path)
            .map_err(|error| format!("config_file: read {}: {error}", path.display()))?;
        Change::File {
            text: conf::remove_peer(&options.config_file, &text, public_key)?,
            path,
        }
    };
    Ok(Reply {
        value: object(vec![("removed", string(public_key))]),
        change: Some(change),
        warnings: Vec::new(),
    })
}

/// What a client of `tag` is given: for a wireguard endpoint the formats of the peer `name`
/// (its private key is not kept, the configuration has a placeholder for it); for an inbound
/// the links of its users, or of `name`, with their QR codes and the subscription. `host` is
/// what the links name; without it, the certificate's name or the WAN's address. An empty
/// `tag` is the subscription of every inbound.
pub fn export(
    config: &Config,
    tag: &str,
    name: Option<&str>,
    host: Option<&str>,
    wans: &[Wan],
) -> Result<Reply, String> {
    let mut warnings = Vec::new();
    if let Ok(options) = endpoint(config, tag) {
        let who = name.ok_or("name: which client of the endpoint")?;
        let client = wg::client_of(&options.peers[find_peer(options, who)?]);
        let server = wg::server(options, wg::public_endpoint(options, wans, &mut warnings)?)?;
        let value = with(
            formats(&server, &client),
            vec![
                ("name", string(&client.name)),
                ("public_key", string(&client.public_key)),
            ],
        );
        return Ok(Reply {
            value,
            change: None,
            warnings,
        });
    }
    let all = inbounds(config);
    let chosen: Vec<&(String, Value)> = all
        .iter()
        .filter(|(inbound, _)| tag.is_empty() || inbound == tag)
        .collect();
    if chosen.is_empty() {
        return Err(format!(
            "no wireguard endpoint or inbound with links ({}) `{tag}`",
            links::PROTOCOLS.join(", ")
        ));
    }
    let mut entries = Vec::new();
    let mut every = Vec::new();
    for (_, inbound) in chosen {
        let host = match host
            .map(str::to_string)
            .or_else(|| links::default_host(inbound))
        {
            Some(host) => host,
            None => wan_host(wans, &mut warnings)?,
        };
        for (user, link) in links::links(inbound, &host, name)? {
            entries.push(object(vec![
                ("name", string(user)),
                ("link", string(&link)),
                ("qr", string(qr::svg(&link)?)),
            ]));
            every.push(link);
        }
    }
    let value = object(vec![
        ("links", array(entries)),
        ("subscription", string(links::subscription(&every))),
    ]);
    Ok(Reply {
        value,
        change: None,
        warnings,
    })
}

fn wan_host(wans: &[Wan], warnings: &mut Vec<String>) -> Result<String, String> {
    let options = WireGuardEndpointOptions {
        listen_port: 1,
        ..WireGuardEndpointOptions::default()
    };
    let mut found = Vec::new();
    let endpoint = wg::public_endpoint(&options, wans, &mut found).map_err(|_| {
        "host: the host has no WAN address; give the host clients reach".to_string()
    })?;
    warnings.extend(found.into_iter().map(|warning| {
        warning
            .replace("public_endpoint: auto", "host")
            .replace("set public_endpoint", "give the host")
    }));
    let host = endpoint
        .rsplit_once(':')
        .map_or(endpoint.as_str(), |(host, _)| host);
    Ok(host
        .trim_start_matches('[')
        .trim_end_matches(']')
        .to_string())
}

#[cfg(test)]
mod tests;
