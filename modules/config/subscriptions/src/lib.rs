//! Reads the servers of a proxy subscription: share links, Xray JSON and Clash YAML, each in
//! base64 or not.
//!
//! Every format is read into outbounds as the native schema writes them; the module of the
//! protocol decodes them when the configuration loads. A server a reader cannot express is left
//! out with the reason, and so is a server that dials through it; the rest of the subscription
//! is imported.

mod base64;
mod collector;
pub mod config;
mod json;
#[cfg(feature = "runtime")]
pub mod runtime;
#[cfg(feature = "runtime")]
mod saved;
#[cfg(feature = "runtime")]
pub mod store;

#[cfg(feature = "clash")]
mod clash;
#[cfg(any(feature = "links", feature = "xray", feature = "clash"))]
mod common;
#[cfg(feature = "links")]
mod links;
#[cfg(feature = "links")]
mod url;
#[cfg(any(feature = "links", feature = "xray", feature = "clash"))]
mod xhttp;
#[cfg(feature = "xray")]
mod xray;

use std::collections::{HashMap, HashSet};
use std::fmt;

/// The `subscriptions` section and the servers it stands for.
pub const MODULE: ours_api::Module = ours_api::Module {
    name: "subscriptions",
    requires: &["tls", "cache", "dial"],
    provides: &[
        ours_api::Provide::Section {
            key: "subscriptions",
            kind: None,
            decode: config::section,
        },
        ours_api::Provide::Source {
            section: "subscriptions",
            expand: config::expand,
        },
        #[cfg(feature = "runtime")]
        ours_api::Provide::Unit(|| Box::<runtime::Follow>::default()),
    ],
};

use ours_json::Value;

pub use crate::base64::decode_base64;
use crate::collector::Collected;
pub use crate::collector::Collector;

/// The outbound protocols this implementation has; a server of another one is left out.
pub const PROTOCOLS: &[&str] = &[
    "direct",
    "socks",
    "http",
    "shadowsocks",
    "vless",
    "trojan",
    "anytls",
    "shadowtls",
    "hysteria",
    "hysteria2",
    "tuic",
];

/// One server of a subscription, as the native schema writes an outbound.
#[derive(Clone, Debug, PartialEq)]
pub struct Server {
    /// The name the subscription gave it; may be empty or repeat another's.
    pub name: String,
    /// The protocol block and the other blocks, without `dial.detour`.
    pub outbound: Value,
    /// The server of this subscription it dials through, by index into the servers.
    pub detour: Option<usize>,
}

impl Server {
    /// The protocol, the key of its protocol block.
    pub fn protocol(&self) -> &str {
        match &self.outbound {
            Value::Object(members) => members.first().map_or("", |member| member.key.as_str()),
            _ => "",
        }
    }
}

/// A group a subscription describes beside its servers.
#[derive(Clone, Debug, PartialEq)]
pub struct Group {
    pub name: String,
    pub members: Vec<Grouped>,
    /// The `rank` of a native group; null for one a person chooses in.
    pub rank: Value,
}

/// A member of a [`Group`], by index into the servers or into the groups.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Grouped {
    Server(usize),
    Group(usize),
}

/// An entry the subscription described that was left out. `label` names it by position and name,
/// never by address or credentials.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Skipped {
    pub label: String,
    pub reason: String,
}

impl fmt::Display for Skipped {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.label, self.reason)
    }
}

/// What a subscription turned out to hold.
#[derive(Clone, Debug, PartialEq)]
pub struct Parsed {
    /// The format, as `share links` or `Clash`.
    pub format: &'static str,
    pub servers: Vec<Server>,
    /// Groups in the order described; one may have lost every member.
    pub groups: Vec<Group>,
    pub skipped: Vec<Skipped>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Error {
    /// The content is in no format this build reads.
    Unrecognized,
    /// It names no server at all: what a panel answers for an account with nothing on it.
    Empty { format: &'static str },
    /// It names servers, and none of them could be imported.
    NoneImported {
        format: &'static str,
        skipped: Vec<Skipped>,
    },
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::Unrecognized => f.write_str("unrecognized subscription format: expected share links, plain or in base64, a Clash YAML or an Xray JSON with `outbounds`"),
            Error::Empty { format: "" } => f.write_str("the subscription lists no server"),
            Error::Empty { format } => write!(f, "the {format} subscription lists no server"),
            Error::NoneImported { format, skipped } => {
                write!(
                    f,
                    "no server of the {format} subscription could be imported"
                )?;
                if let Some(first) = skipped.first() {
                    write!(f, " ({first})")?;
                }
                Ok(())
            }
        }
    }
}

impl std::error::Error for Error {}

/// A format reader: `None` when the content is not in its format.
type Reader = fn(&str) -> Option<Collected>;

/// Xray JSON tells itself apart by its members, Clash by `proxies`, and links come last as the
/// loosest.
const READERS: &[Reader] = &[
    #[cfg(feature = "xray")]
    xray::read,
    #[cfg(feature = "clash")]
    clash::read,
    #[cfg(feature = "links")]
    links::read,
];

/// Reads a subscription. `supported` says whether this build has an outbound protocol; a server
/// of one it lacks is left out like one of a protocol this implementation does not have.
pub fn parse(content: &[u8], supported: &dyn Fn(&str) -> bool) -> Result<Parsed, Error> {
    let mut content = String::from_utf8_lossy(content).into_owned();
    // A provider is free to wrap any format in base64, not only a list of links.
    if let Some(decoded) = decode_base64(&content) {
        content = String::from_utf8_lossy(&decoded).into_owned();
    }
    if is_empty(&content) {
        return Err(Error::Empty { format: "" });
    }
    for read in READERS {
        if let Some(collected) = read(&content) {
            return finish(collected, supported);
        }
    }
    Err(Error::Unrecognized)
}

/// Content that names no server at all rather than a format nobody recognizes: nothing, `[]` or
/// `{}`.
fn is_empty(content: &str) -> bool {
    let trimmed = content.trim();
    if trimmed.is_empty() {
        return true;
    }
    if !trimmed.starts_with(['[', '{']) {
        return false;
    }
    match ours_json::parse(trimmed.as_bytes()).map(|node| node.value) {
        Ok(Value::Array(items)) => items.is_empty(),
        Ok(Value::Object(members)) => members.is_empty(),
        _ => false,
    }
}

/// Writes out what a reader collected, leaving out what this build lacks and what dials through
/// what is left out.
fn finish(collected: Collected, supported: &dyn Fn(&str) -> bool) -> Result<Parsed, Error> {
    let Collected {
        format,
        entries,
        groups,
        mut skipped,
        mut refused,
        direct,
    } = collected;
    let mut kept: Vec<(String, String, Option<String>, Value)> = Vec::new();
    for entry in entries {
        let outbound = entry.outbound;
        let detour = Some(outbound.detour.clone())
            .filter(|detour| !detour.is_empty() && !direct.contains(detour));
        let kind = outbound.kind();
        let converted = if let Some(reason) = outbound.address_error() {
            Err(reason.to_string())
        } else if !PROTOCOLS.contains(&kind) {
            Err(format!("protocol {kind} is not supported"))
        } else if !supported(kind) {
            Err(format!("protocol {kind} is not built in"))
        } else {
            Ok(outbound.into_value())
        };
        match converted {
            Ok(outbound) => kept.push((entry.tag, entry.name, detour, outbound)),
            Err(reason) => {
                refused.insert(entry.tag.clone());
                skipped.push(Skipped {
                    label: entry.label,
                    reason,
                });
            }
        }
    }
    // A chain that comes back to itself never reaches the network.
    loop {
        let detours: HashMap<&str, &str> = kept
            .iter()
            .filter_map(|(tag, _, detour, _)| Some((tag.as_str(), detour.as_deref()?)))
            .collect();
        let looped = kept.iter().position(|(tag, ..)| {
            let mut at = tag.as_str();
            (0..=kept.len()).all(|_| match detours.get(at) {
                Some(next) => {
                    at = next;
                    true
                }
                None => false,
            })
        });
        let Some(index) = looped else { break };
        let (tag, name, ..) = kept.remove(index);
        skipped.push(Skipped {
            label: format!("server {}", if name.is_empty() { &tag } else { &name }),
            reason: "dials through a loop of servers".to_string(),
        });
        refused.insert(tag);
    }
    // A chain whose base is gone would dial somewhere the subscription did not say.
    loop {
        let present: HashSet<&str> = kept.iter().map(|(tag, ..)| tag.as_str()).collect();
        let broken = kept.iter().position(|(_, _, detour, _)| {
            detour
                .as_deref()
                .is_some_and(|detour| refused.contains(detour) || !present.contains(detour))
        });
        let Some(index) = broken else { break };
        let (tag, name, ..) = kept.remove(index);
        skipped.push(Skipped {
            label: format!("server {}", if name.is_empty() { &tag } else { &name }),
            reason: "dials through a server that could not be imported".to_string(),
        });
        refused.insert(tag);
    }
    if kept.is_empty() {
        return Err(if skipped.is_empty() {
            Error::Empty { format }
        } else {
            Error::NoneImported { format, skipped }
        });
    }
    let index: HashMap<String, usize> = kept
        .iter()
        .enumerate()
        .map(|(index, (tag, ..))| (tag.clone(), index))
        .collect();
    let names: Vec<String> = groups.iter().map(|group| group.name.clone()).collect();
    let groups = groups
        .into_iter()
        .enumerate()
        .map(|(own, group)| {
            let members = group
                .members
                .iter()
                .filter_map(|member| match index.get(member) {
                    Some(server) => Some(Grouped::Server(*server)),
                    None => names
                        .iter()
                        .position(|name| name == member)
                        .filter(|other| *other != own)
                        .map(Grouped::Group),
                })
                .collect();
            Group {
                name: group.name,
                members,
                rank: group.rank,
            }
        })
        .collect();
    let servers = kept
        .into_iter()
        .map(|(_, name, detour, outbound)| Server {
            name,
            outbound,
            detour: detour.and_then(|detour| index.get(&detour).copied()),
        })
        .collect();
    Ok(Parsed {
        format,
        servers,
        groups,
        skipped,
    })
}
