//! The `clients` module: what clients of this host are given. WireGuard clients are made here
//! (keys, a tunnel address, a peer of the endpoint) and exported as `wg`/`awg` configurations,
//! QR codes and sing-box and Xray outbounds; the users of `vless`, `hysteria2` and `tuic`
//! inbounds get share links and a subscription.
//!
//! A client is kept where the configuration has the others: a peer in the endpoint's
//! `config_file` if it has one, else in the YAML, which is edited as the dashboard edits it.
//! Nothing here runs with the instance; the Admin API and `ours client` call it with the
//! configuration they hold.

mod edit;
mod links;
mod qr;
mod wg;

use std::net::IpAddr;
use std::path::{Path, PathBuf};

use ours_api::config::Config;
use ours_json::{Member, Node, Value};
use ours_mod_wireguard::conf;
use ours_mod_wireguard::options::{WireGuardEndpointOptions, WireGuardPeer};
use ours_net_info::wan::{self, Wan};

use links::User;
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
    /// The endpoint's `config_file` as it is to be written, and as it was read.
    File {
        path: PathBuf,
        text: String,
        previous: String,
    },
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

/// What `clients` of the configuration belong to.
enum Place<'a> {
    Endpoint(&'a WireGuardEndpointOptions),
    /// The runtime view of the inbound.
    Inbound(Value),
}

fn place<'a>(config: &'a Config, tag: &str) -> Result<Place<'a>, String> {
    if config.endpoints.iter().any(|(name, _)| name == tag) {
        return endpoint(config, tag).map(Place::Endpoint);
    }
    inbounds(config)
        .into_iter()
        .find(|(name, _)| name == tag)
        .map(|(_, inbound)| Place::Inbound(inbound))
        .ok_or_else(|| {
            format!(
                "no wireguard endpoint or inbound with links ({}) `{tag}`",
                links::PROTOCOLS.join(", ")
            )
        })
}

fn directory(path: &Path) -> &Path {
    path.parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or(Path::new("."))
}

fn not_writable(path: &Path, error: std::io::Error) -> String {
    format!(
        "config_file {}: not writable ({error}): adding and removing clients is disabled",
        path.display()
    )
}

/// Why the endpoint's `config_file` cannot take a change, if its permissions say so. Nothing is
/// written: this is asked every time the clients are listed.
fn permitted(path: &Path) -> Result<(), String> {
    use rustix::fs::{Access, access};
    access(path, Access::WRITE_OK)
        .and_then(|()| access(directory(path), Access::WRITE_OK | Access::EXEC_OK))
        .map_err(|error| not_writable(path, error.into()))
}

/// Why the endpoint's `config_file` cannot take a change, if it cannot: tried by writing.
pub fn check_writable(path: &Path) -> Result<(), String> {
    let refuse = |error| not_writable(path, error);
    std::fs::OpenOptions::new()
        .append(true)
        .open(path)
        .map_err(refuse)?;
    let probe = directory(path).join(format!(".ours-clients-{}.probe", std::process::id()));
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
    ours_journal::journal::replace(path, text.as_bytes())
        .map(drop)
        .map_err(|error| format!("write {}: {error}", path.display()))
}

/// Writes a change that is a file; a `Source` is written to `config`, the YAML file, if given.
pub fn persist(change: &Change, config: Option<&Path>) -> Result<(), String> {
    match change {
        Change::File { path, text, .. } => {
            conf::parse(&path.display().to_string(), text)
                .map_err(|error| format!("the change is not saved: {error}"))?;
            write_atomic(path, text)
        }
        Change::Source(text) => match config {
            Some(path) => write_atomic(path, text),
            None => Err("the configuration is not one file: the change cannot be saved".into()),
        },
    }
}

fn check_name(name: &str) -> Result<&str, String> {
    let name = name.trim();
    if name.chars().count() > 64 {
        return Err("name: at most 64 characters".into());
    }
    // A line break would end the `# Name =` comment of a config_file and start a section.
    if name.chars().any(char::is_control) {
        return Err("name: control characters are not allowed".into());
    }
    if !ours_native_config::variables(&edit::scalar(name)).is_empty() {
        return Err(format!("name: `{name}` is read as a variable"));
    }
    Ok(name)
}

/// Refuses a `host` that is more than one: it is written into configurations and links as it is.
fn check_host(host: Option<&str>) -> Result<(), String> {
    let Some(host) = host else { return Ok(()) };
    let label = |label: &str| {
        !label.is_empty()
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label
                .chars()
                .all(|c| c.is_alphanumeric() || matches!(c, '-' | '_'))
    };
    let numeric = |label: &str| label.chars().all(|c| c.is_ascii_digit());
    let domain = host.chars().count() <= 253
        && host.split('.').all(label)
        && !host.rsplit('.').next().is_some_and(numeric);
    match domain || host.parse::<IpAddr>().is_ok() {
        true => Ok(()),
        false => Err("host: expected a domain or an IP address".into()),
    }
}

fn warn_private(host: &str, warnings: &mut Vec<String>) {
    let warning = format!(
        "host took {host}, a private or CGNAT address: clients outside its network cannot reach it; give the host clients reach"
    );
    if host.parse().is_ok_and(wan::is_private) && !warnings.contains(&warning) {
        warnings.push(warning);
    }
}

/// The only one of `matches` that is `who`.
fn only(matches: impl Iterator<Item = bool>, who: &str) -> Result<usize, String> {
    let found: Vec<usize> = matches
        .enumerate()
        .filter_map(|(index, matched)| matched.then_some(index))
        .collect();
    match found[..] {
        [index] => Ok(index),
        [] => Err(format!("no client `{who}`")),
        _ => Err(format!("several clients are named `{who}`: edit the YAML")),
    }
}

fn find_peer(options: &WireGuardEndpointOptions, who: &str) -> Result<usize, String> {
    let matches = options
        .peers
        .iter()
        .map(|peer| (!peer.name.is_empty() && peer.name == who) || peer.public_key == who);
    only(matches, who)
}

fn find_user(users: &[User], who: &str) -> Result<usize, String> {
    only(users.iter().map(|user| user.name == who), who)
}

/// The endpoint to change, and the text of its `config_file` if it has one: read now, as the file
/// may hold peers the running configuration does not know.
fn current(
    options: &WireGuardEndpointOptions,
) -> Result<(WireGuardEndpointOptions, String), String> {
    let mut options = options.clone();
    if options.config_file.is_empty() {
        return Ok((options, String::new()));
    }
    let path = PathBuf::from(&options.config_file);
    check_writable(&path)?;
    let text = std::fs::read_to_string(&path)
        .map_err(|error| format!("config_file: read {}: {error}", path.display()))?;
    conf::take(&mut options, &text)?;
    Ok((options, text))
}

/// A change of the endpoint's peers where they are kept: by `file` in the text of its
/// `config_file`, given its path, or by `yaml`.
fn change(
    options: &WireGuardEndpointOptions,
    previous: String,
    file: impl FnOnce(&str, &str) -> Result<String, String>,
    yaml: impl FnOnce() -> Result<String, String>,
) -> Result<Option<Change>, String> {
    Ok(Some(match options.config_file.as_str() {
        "" => Change::Source(yaml()?),
        path => Change::File {
            path: path.into(),
            text: file(path, &previous)?,
            previous,
        },
    }))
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
        text.push_str(&format!("- name: {}\n  ", edit::scalar(&peer.name)));
    } else {
        text.push_str("- ");
    }
    text.push_str(&format!(
        "public_key: {}\n  pre_shared_key: {}\n  allowed_ips: [{addresses}]",
        peer.public_key, peer.pre_shared_key
    ));
    text
}

fn credential_yaml(key: &str, value: &str) -> String {
    match key {
        "password" => edit::scalar(value),
        _ => value.to_string(),
    }
}

fn writable(options: &WireGuardEndpointOptions) -> Value {
    match options.config_file.as_str() {
        "" => Value::Null,
        path => match permitted(Path::new(path)) {
            Ok(()) => Value::Bool(true),
            Err(error) => string(error),
        },
    }
}

fn dns(options: &WireGuardEndpointOptions) -> Value {
    let addresses: Vec<String> = options.dns.0.iter().map(ToString::to_string).collect();
    match addresses.is_empty() {
        true => Value::Null,
        false => string(addresses.join(", ")),
    }
}

/// Whether the `config_file` of the endpoint `tag` can be written now, as [`list`] says it.
pub fn list_writable(config: &Config, tag: &str) -> Result<Value, String> {
    endpoint(config, tag).map(writable)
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
                ("enabled", Value::Bool(peer.enabled())),
            ])
        });
        let file = if options.config_file.is_empty() {
            Value::Null
        } else {
            string(&options.config_file)
        };
        entries.push(object(vec![
            ("tag", string(tag)),
            ("type", string("wireguard")),
            ("config_file", file),
            ("writable", writable(options)),
            ("dns", dns(options)),
            ("clients", array(clients)),
        ]));
    }
    for (tag, inbound) in inbounds(config) {
        let clients = links::users(&inbound).into_iter().map(|user| {
            object(vec![
                ("name", string(user.name)),
                ("enabled", Value::Bool(user.enabled)),
            ])
        });
        entries.push(object(vec![
            ("tag", string(tag)),
            ("type", string(links::kind(&inbound))),
            ("config_file", Value::Null),
            ("writable", Value::Null),
            ("clients", array(clients)),
        ]));
    }
    array(entries)
}

/// A WireGuard client in every format: `wg`, `awg`, `sing-box`, `xray` and, when its private key
/// is known, `qr` (of the `.conf` a client takes); what a format cannot express is under
/// `unavailable`.
fn peer_value(server: &Server, client: &Client) -> Value {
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
    if client.private_key.is_some() {
        put("qr", plain.or(awg).and_then(|text| qr::svg(&text)));
    }
    put(
        "sing-box",
        wg::sing_box(server, client).map(|value| ours_json::to_string_pretty(&value)),
    );
    put(
        "xray",
        wg::xray(server, client).map(|value| ours_json::to_string_pretty(&value)),
    );
    let mut members = vec![
        ("name", string(&client.name)),
        ("public_key", string(&client.public_key)),
        ("addresses", array(client.addresses.iter().map(string))),
        ("has_key", Value::Bool(client.private_key.is_some())),
        ("host", string(wg::host_of(&server.endpoint))),
        ("formats", Value::Object(available)),
        ("unavailable", Value::Object(unavailable)),
    ];
    if let Some(key) = &client.private_key {
        members.push(("private_key", string(key)));
    }
    object(members)
}

/// What clients of the endpoint are given to reach it.
fn server(
    options: &WireGuardEndpointOptions,
    host: Option<&str>,
    wans: &[Wan],
    warnings: &mut Vec<String>,
) -> Result<Server, String> {
    let server = wg::server(options, wg::reached_at(options, host, wans)?)?;
    warn_private(wg::host_of(&server.endpoint), warnings);
    Ok(server)
}

/// The links of users, of one inbound or of several.
#[derive(Default)]
struct Links {
    entries: Vec<Value>,
    links: Vec<String>,
    hosts: Vec<String>,
}

impl Links {
    fn add(&mut self, tag: &str, inbound: &Value, user: &User, host: &str) -> Result<(), String> {
        let link = links::link(inbound, user, host)?;
        self.entries.push(object(vec![
            ("tag", string(tag)),
            ("type", string(links::kind(inbound))),
            ("name", string(&user.name)),
            ("enabled", Value::Bool(user.enabled)),
            ("host", string(host)),
            ("link", string(&link)),
            ("qr", string(qr::svg(&link)?)),
        ]));
        self.links.push(link);
        self.hosts.push(host.to_string());
        Ok(())
    }

    fn members(self) -> Vec<(&'static str, Value)> {
        vec![
            ("host", self.hosts.first().map_or(Value::Null, string)),
            ("subscription", string(links::subscription(&self.links))),
            ("links", array(self.entries)),
        ]
    }
}

/// The host links of `inbound` name: the one given, the certificate's name, the WAN's address.
fn link_host(
    inbound: &Value,
    host: Option<&str>,
    wans: &[Wan],
    warnings: &mut Vec<String>,
) -> Result<String, String> {
    let host = match host
        .map(str::to_string)
        .or_else(|| links::default_host(inbound))
    {
        Some(host) => host,
        None => wan_host(wans)?,
    };
    warn_private(&host, warnings);
    Ok(host)
}

/// The answer to a user made or given new credentials: its name and its link.
fn user_value(
    tag: &str,
    inbound: &Value,
    user: &User,
    host: Option<&str>,
    wans: &[Wan],
    warnings: &mut Vec<String>,
) -> Result<Value, String> {
    let mut links = Links::default();
    let host = link_host(inbound, host, wans, warnings)?;
    links.add(tag, inbound, user, &host)?;
    let mut members = vec![("name", string(&user.name))];
    members.extend(links.members());
    Ok(object(members))
}

/// Adds a client to `tag`. A wireguard endpoint gets a peer with fresh keys and the next free
/// addresses, and its private key is in the answer only; an inbound gets a user, and the answer
/// has its link.
pub fn add(
    config: &Config,
    source: &str,
    tag: &str,
    name: &str,
    host: Option<&str>,
    wans: &[Wan],
) -> Result<Reply, String> {
    let name = check_name(name)?;
    check_host(host)?;
    let mut warnings = Vec::new();
    let (value, change) = match place(config, tag)? {
        Place::Endpoint(options) => {
            let (options, text) = current(options)?;
            let server = server(&options, host, wans, &mut warnings)?;
            let (client, peer) = wg::new_client(name, &options)?;
            let change = change(
                &options,
                text,
                |_, text| Ok(conf::append_peer(text, &peer)),
                || edit::Clients::peers(tag).add(source, &peer_yaml(&peer)),
            )?;
            (peer_value(&server, &client), change)
        }
        Place::Inbound(inbound) => {
            if name.is_empty() {
                return Err("name: expected a name".into());
            }
            if links::users(&inbound).iter().any(|user| user.name == name) {
                return Err(format!("a client named `{name}` exists"));
            }
            let credentials = links::new_credentials(&inbound);
            let mut item = format!("- name: {}", edit::scalar(name));
            for (key, value) in &credentials {
                item.push_str(&format!("\n  {key}: {}", credential_yaml(key, value)));
            }
            let user = User {
                name: name.to_string(),
                enabled: true,
                value: object(
                    credentials
                        .iter()
                        .map(|(key, value)| (*key, string(value)))
                        .collect(),
                ),
            };
            let value = user_value(tag, &inbound, &user, host, wans, &mut warnings)?;
            let edited = edit::Clients::users(tag, links::kind(&inbound)).add(source, &item)?;
            (value, Some(Change::Source(edited)))
        }
    };
    Ok(Reply {
        value,
        change,
        warnings,
    })
}

/// Removes the client `who` of `tag`: a name, or the public key of a peer.
pub fn remove(config: &Config, source: &str, tag: &str, who: &str) -> Result<Reply, String> {
    let (removed, change) = match place(config, tag)? {
        Place::Endpoint(options) => {
            let (options, text) = current(options)?;
            let index = find_peer(&options, who)?;
            let public_key = &options.peers[index].public_key;
            let change = change(
                &options,
                text,
                |path, text| conf::remove_peer(path, text, public_key),
                || edit::Clients::peers(tag).remove(source, index, options.peers.len()),
            )?;
            (public_key.clone(), change)
        }
        Place::Inbound(inbound) => {
            let users = links::users(&inbound);
            let index = find_user(&users, who)?;
            let edited = edit::Clients::users(tag, links::kind(&inbound)).remove(
                source,
                index,
                users.len(),
            )?;
            (users[index].name.clone(), Some(Change::Source(edited)))
        }
    };
    Ok(Reply {
        value: object(vec![("removed", string(removed))]),
        change,
        warnings: Vec::new(),
    })
}

/// Lets the client `who` of `tag` in, or keeps it in the configuration and refuses it.
pub fn enable(
    config: &Config,
    source: &str,
    tag: &str,
    who: &str,
    enabled: bool,
) -> Result<Reply, String> {
    let written = (!enabled).then_some("false");
    let change = match place(config, tag)? {
        Place::Endpoint(running) => {
            let (options, text) = current(running)?;
            let index = find_peer(&options, who)?;
            let peer = &options.peers[index];
            // A file changed by hand may say it already while the endpoint does otherwise.
            let served = running
                .peers
                .iter()
                .any(|known| known.public_key == peer.public_key && known.enabled());
            match peer.enabled() == enabled && served == enabled {
                true => None,
                false => change(
                    &options,
                    text,
                    |path, text| conf::enable_peer(path, text, &peer.public_key, enabled),
                    || edit::Clients::peers(tag).set(source, index, "enabled", written),
                )?,
            }
        }
        Place::Inbound(inbound) => {
            let users = links::users(&inbound);
            let index = find_user(&users, who)?;
            let list = edit::Clients::users(tag, links::kind(&inbound));
            match users[index].enabled == enabled {
                true => None,
                false => Some(Change::Source(list.set(source, index, "enabled", written)?)),
            }
        }
    };
    Ok(Reply {
        value: object(vec![("enabled", Value::Bool(enabled))]),
        change,
        warnings: Vec::new(),
    })
}

/// Gives the client `who` of `tag` new keys, or a new UUID and password, in place of the old ones.
/// The answer is that of [`add`].
pub fn rekey(
    config: &Config,
    source: &str,
    tag: &str,
    who: &str,
    host: Option<&str>,
    wans: &[Wan],
) -> Result<Reply, String> {
    check_host(host)?;
    let mut warnings = Vec::new();
    let (value, change) = match place(config, tag)? {
        Place::Endpoint(options) => {
            let (options, text) = current(options)?;
            let index = find_peer(&options, who)?;
            let old = &options.peers[index];
            let server = server(&options, host, wans, &mut warnings)?;
            let (client, peer) = wg::with_new_keys(old);
            let change = change(
                &options,
                text,
                |path, text| conf::rekey_peer(path, text, &old.public_key, &peer),
                || {
                    let list = edit::Clients::peers(tag);
                    let source = list.set(source, index, "public_key", Some(&peer.public_key))?;
                    match peer.pre_shared_key.as_str() {
                        "" => Ok(source),
                        key => list.set(&source, index, "pre_shared_key", Some(key)),
                    }
                },
            )?;
            (peer_value(&server, &client), change)
        }
        Place::Inbound(inbound) => {
            let users = links::users(&inbound);
            let index = find_user(&users, who)?;
            let mut user = users[index].clone();
            let list = edit::Clients::users(tag, links::kind(&inbound));
            let mut source = source.to_string();
            for (key, value) in links::new_credentials(&inbound) {
                // The flow is not a secret: it stays the user's own.
                if key == "flow" {
                    continue;
                }
                let written = credential_yaml(key, &value);
                source = list.set(&source, index, key, Some(&written))?;
                if let Value::Object(members) = &mut user.value {
                    members.retain(|member| member.key != key);
                    members.push(Member::new(key, string(value)));
                }
            }
            let value = user_value(tag, &inbound, &user, host, wans, &mut warnings)?;
            (value, Some(Change::Source(source)))
        }
    };
    Ok(Reply {
        value,
        change,
        warnings,
    })
}

/// Sets the resolvers the endpoint `tag` tells its clients to use: addresses separated by commas,
/// none to leave the client its own.
pub fn set_dns(config: &Config, source: &str, tag: &str, dns: &str) -> Result<Reply, String> {
    let options = endpoint(config, tag)?;
    let addresses = dns
        .split([',', ' '])
        .filter(|address| !address.is_empty())
        .map(|address| {
            address
                .parse::<IpAddr>()
                .map(|address| address.to_string())
                .map_err(|_| format!("dns: `{address}` is not an IP address"))
        })
        .collect::<Result<Vec<_>, _>>()?;
    let running: Vec<String> = options.dns.0.iter().map(ToString::to_string).collect();
    let quoted: Vec<String> = addresses
        .iter()
        .map(|address| match address.contains(':') {
            true => edit::scalar(address),
            false => address.clone(),
        })
        .collect();
    let written = match &quoted[..] {
        [] => None,
        [address] => Some(address.clone()),
        addresses => Some(format!("[{}]", addresses.join(", "))),
    };
    let change = match addresses == running {
        true => None,
        false => {
            let block = edit::path(&["endpoints", tag, "wireguard"]);
            let edited = edit::set(source, &block, "dns", written.as_deref()).map_err(|error| {
                format!(
                    "endpoint `{tag}`: `dns` cannot be edited in the YAML ({}); write the wireguard block as a block",
                    error.message
                )
            })?;
            Some(Change::Source(edited))
        }
    };
    let value = match addresses.is_empty() {
        true => Value::Null,
        false => string(addresses.join(", ")),
    };
    Ok(Reply {
        value: object(vec![("dns", value)]),
        change,
        warnings: Vec::new(),
    })
}

/// What a client of `tag` is given: for a wireguard endpoint the formats of the peer `name`, whose
/// private key is not kept: without `private_key` a placeholder stands for it. For an inbound,
/// the links of its users, or of `name`, with their QR codes and the subscription. `host` is
/// where clients reach the server; without it, `public_endpoint`, the certificate's name or the
/// WAN's address. An empty `tag` is every inbound with links, for everybody or for `name`.
pub fn export(
    config: &Config,
    tag: &str,
    name: Option<&str>,
    host: Option<&str>,
    private_key: Option<&str>,
    wans: &[Wan],
) -> Result<Reply, String> {
    check_host(host)?;
    let mut warnings = Vec::new();
    let mut found = Links::default();
    if !tag.is_empty() {
        let inbound = match place(config, tag)? {
            Place::Inbound(inbound) => inbound,
            Place::Endpoint(options) => {
                let who = name.ok_or("name: which client of the endpoint")?;
                let mut client = wg::client_of(&options.peers[find_peer(options, who)?]);
                if let Some(key) = private_key {
                    let public = ours_wireguard::keys::decode(key).map(|key| {
                        ours_wireguard::keys::encode(&ours_wireguard::keys::public(&key))
                    });
                    if public.as_ref() != Ok(&client.public_key) {
                        return Err("private_key: not the key of this client".into());
                    }
                    client.private_key = Some(key.to_string());
                }
                return Ok(Reply {
                    value: peer_value(&server(options, host, wans, &mut warnings)?, &client),
                    change: None,
                    warnings,
                });
            }
        };
        let mut users = links::users(&inbound);
        if let Some(name) = name {
            users = vec![users[find_user(&users, name)?].clone()];
        }
        if users.is_empty() {
            return Err(format!("{}: no users", links::kind(&inbound)));
        }
        let host = link_host(&inbound, host, wans, &mut warnings)?;
        for user in &users {
            found.add(tag, &inbound, user, &host)?;
        }
        return Ok(Reply {
            value: object(found.members()),
            change: None,
            warnings,
        });
    }
    let mut known = false;
    for (tag, inbound) in inbounds(config) {
        let users: Vec<User> = links::users(&inbound)
            .into_iter()
            .filter(|user| name.is_none_or(|name| user.name == name))
            .collect();
        if users.is_empty() {
            continue;
        }
        known = true;
        let host = link_host(&inbound, host, wans, &mut warnings)?;
        for user in &users {
            // An inbound that has no links does not cost a person those of the others.
            if let Err(error) = found.add(&tag, &inbound, user, &host) {
                warnings.push(format!("inbound `{tag}`: {error}"));
                break;
            }
        }
    }
    if found.links.is_empty() {
        return Err(match (known, name) {
            (true, _) => warnings.join("; "),
            (false, Some(name)) => format!("no client `{name}`"),
            (false, None) => format!("no inbound with links ({})", links::PROTOCOLS.join(", ")),
        });
    }
    let text = found.links.join("\n");
    let mut members = found.members();
    if let Some(name) = name {
        members.insert(0, ("name", string(name)));
    }
    // Many links are too long for one code, and each has its own.
    if let Ok(code) = qr::svg(&text) {
        members.push(("qr", string(code)));
    }
    members.push(("text", string(text)));
    Ok(Reply {
        value: object(members),
        change: None,
        warnings,
    })
}

fn wan_host(wans: &[Wan]) -> Result<String, String> {
    let options = WireGuardEndpointOptions {
        listen_port: 1,
        ..WireGuardEndpointOptions::default()
    };
    let endpoint = wg::public_endpoint(&options, wans).map_err(|_| {
        "host: the host has no WAN address; give the host clients reach".to_string()
    })?;
    Ok(wg::host_of(&endpoint).to_string())
}

/// What a REALITY inbound with one user starts from: a key pair, a short id, a UUID.
pub fn reality() -> Result<Value, String> {
    let mut members = links::reality_keys()?
        .map(|(key, value)| (key, string(value)))
        .to_vec();
    members.push(("uuid", string(links::uuid())));
    Ok(object(members))
}

#[cfg(test)]
mod tests;
