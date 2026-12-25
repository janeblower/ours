//! The `adblock` section. All of it applies in place: a reload that changes it rebuilds no other
//! part of the configuration.

use std::net::IpAddr;
use std::path::PathBuf;
use std::time::Duration;

use ours_api::config::Scope;
use ours_codec::Result;
use ours_config::{self as config, error};
use ours_json::{Node, Value};

const UPDATE: Duration = Duration::from_secs(24 * 60 * 60);
const RETENTION: Duration = Duration::from_secs(24 * 60 * 60);
const RETENTION_MAX: Duration = Duration::from_secs(90 * 24 * 60 * 60);
const LOG_SIZE: usize = 1000;
const LOG_SIZE_MAX: usize = 100_000;

#[derive(Clone, Debug, PartialEq)]
pub enum BlockResponse {
    /// `0.0.0.0` and `::`, no records for other types.
    NullIp,
    NxDomain,
    Refused,
    Addresses(Vec<IpAddr>),
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum Source {
    Url {
        url: String,
        update: Duration,
        via: Option<String>,
    },
    Path(PathBuf),
}

impl Source {
    /// What a compiled list is kept by, whichever list names it.
    pub fn key(&self) -> String {
        match self {
            Source::Url { url, .. } => format!("url {url}"),
            Source::Path(path) => format!("path {}", path.display()),
        }
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct List {
    pub name: String,
    pub source: Source,
    /// Off, the list keeps loading and stays compiled but filters nothing.
    pub enabled: bool,
}

#[derive(Clone, Debug, PartialEq)]
pub struct ClientOptions {
    pub name: String,
    pub sources: Vec<(IpAddr, u8)>,
    pub inbounds: Vec<String>,
    pub users: Vec<String>,
    /// The block lists that apply to it, by name; all when absent.
    pub lists: Option<Vec<String>>,
    pub enabled: bool,
}

#[derive(Clone, Debug, PartialEq)]
pub struct Options {
    pub enabled: bool,
    pub block_response: BlockResponse,
    pub blocked_ttl: u32,
    pub check_answers: bool,
    pub enforce_on_route: bool,
    pub lists: Vec<List>,
    pub allow_lists: Vec<List>,
    pub rules: Vec<String>,
    pub clients: Vec<ClientOptions>,
    pub retention: Duration,
    /// Where statistics and compiled lists are kept.
    pub path: Option<PathBuf>,
    pub log_size: usize,
    pub log_file: Option<PathBuf>,
    pub anonymize_client: bool,
    written: Value,
}

impl Options {
    /// The block lists, then the allow lists, each with whether it allows.
    pub fn every_list(&self) -> impl Iterator<Item = (&List, bool)> {
        self.lists
            .iter()
            .map(|list| (list, false))
            .chain(self.allow_lists.iter().map(|list| (list, true)))
    }
}

impl Default for Options {
    fn default() -> Options {
        Options {
            enabled: true,
            block_response: BlockResponse::NullIp,
            blocked_ttl: 10,
            check_answers: true,
            enforce_on_route: false,
            lists: Vec::new(),
            allow_lists: Vec::new(),
            rules: Vec::new(),
            clients: Vec::new(),
            retention: RETENTION,
            path: None,
            log_size: LOG_SIZE,
            log_file: None,
            anonymize_client: false,
            written: Value::Null,
        }
    }
}

impl ours_codec::Encode for Options {
    fn encode(&self) -> Value {
        self.written.clone()
    }
}

impl ours_codec::References for Options {}

/// `30s`, `10m`, `12h`, `7d`, or seconds.
pub fn duration(node: &Node, what: &str) -> Result<Duration> {
    let text = match &node.value {
        Value::Number(number) => number.as_str().to_string(),
        _ => config::string(node, what)?,
    };
    let bad = || {
        error(
            node.span,
            format!("{what}: expected a duration such as 30s, 10m, 12h or 7d"),
        )
    };
    let (digits, unit) = text.trim().split_at(
        text.trim()
            .find(|c: char| !c.is_ascii_digit())
            .unwrap_or(text.trim().len()),
    );
    let value: u64 = digits.parse().map_err(|_| bad())?;
    let seconds = match unit {
        "" | "s" => value,
        "m" => value * 60,
        "h" => value * 3600,
        "d" => value * 86400,
        _ => return Err(bad()),
    };
    Ok(Duration::from_secs(seconds))
}

fn boolean(node: &Node, what: &str) -> Result<bool> {
    match node.value {
        Value::Bool(value) => Ok(value),
        _ => Err(error(node.span, format!("{what}: expected true or false"))),
    }
}

fn names(node: &Node, what: &str) -> Result<Vec<String>> {
    Ok(config::strings(node, what)?
        .into_iter()
        .map(|(name, _)| name)
        .collect())
}

pub fn network(text: &str) -> Option<(IpAddr, u8)> {
    match text.split_once('/') {
        Some((base, bits)) => {
            let base: IpAddr = base.parse().ok()?;
            let bits: u8 = bits.parse().ok()?;
            (bits <= if base.is_ipv4() { 32 } else { 128 }).then_some((base, bits))
        }
        None => text
            .parse::<IpAddr>()
            .ok()
            .map(|address| (address, if address.is_ipv4() { 32 } else { 128 })),
    }
}

/// Decodes the section.
pub fn section(node: &Node, scope: &dyn Scope) -> Result<ours_api::config::Decoded> {
    let mut options = Options {
        written: node.value.clone(),
        ..Options::default()
    };
    let mut members = match node.value {
        Value::Null => Vec::new(),
        _ => config::members(node, "adblock")?,
    };
    if let Some(member) = config::take(&mut members, "enabled") {
        options.enabled = boolean(&member.value, "enabled")?;
    }
    if let Some(member) = config::take(&mut members, "block_response") {
        options.block_response = block_response(&member.value)?;
    }
    if let Some(member) = config::take(&mut members, "blocked_ttl") {
        options.blocked_ttl =
            u32::try_from(duration(&member.value, "blocked_ttl")?.as_secs()).unwrap_or(u32::MAX);
    }
    if let Some(member) = config::take(&mut members, "check_answers") {
        options.check_answers = boolean(&member.value, "check_answers")?;
    }
    if let Some(member) = config::take(&mut members, "enforce_on_route") {
        options.enforce_on_route = boolean(&member.value, "enforce_on_route")?;
    }
    if let Some(member) = config::take(&mut members, "lists") {
        options.lists = lists(&member.value, "lists", scope)?;
    }
    if let Some(member) = config::take(&mut members, "allow_lists") {
        options.allow_lists = lists(&member.value, "allow_lists", scope)?;
    }
    for list in &options.allow_lists {
        if options.lists.iter().any(|other| other.name == list.name) || list.name == crate::RULES {
            return Err(error(
                node.span,
                format!("list `{}` is named twice", list.name),
            ));
        }
    }
    if let Some(member) = config::take(&mut members, "rules") {
        options.rules = names(&member.value, "rules")?;
    }
    if let Some(member) = config::take(&mut members, "clients") {
        for entry in config::members(&member.value, "clients")? {
            options
                .clients
                .push(client(&entry.key, &entry.value, &options.lists)?);
        }
    }
    if let Some(member) = config::take(&mut members, "stats") {
        let mut stats = config::members(&member.value, "stats")?;
        if let Some(retention) = config::take(&mut stats, "retention") {
            options.retention = duration(&retention.value, "retention")?;
            if options.retention < Duration::from_secs(3600) || options.retention > RETENTION_MAX {
                return Err(error(retention.value.span, "retention: from 1h to 90d"));
            }
        }
        if let Some(path) = config::take(&mut stats, "path") {
            options.path = Some(PathBuf::from(config::string(&path.value, "path")?));
        }
        config::finish(&stats, "stats", &["retention", "path"])?;
    }
    if let Some(member) = config::take(&mut members, "log") {
        let mut log = config::members(&member.value, "log")?;
        if let Some(size) = config::take(&mut log, "size") {
            options.log_size = match &size.value.value {
                Value::Number(number) => number
                    .as_str()
                    .to_string()
                    .parse()
                    .ok()
                    .filter(|size| *size <= LOG_SIZE_MAX),
                _ => None,
            }
            .ok_or_else(|| {
                error(
                    size.value.span,
                    format!("size: a number of queries up to {LOG_SIZE_MAX}"),
                )
            })?;
        }
        if let Some(file) = config::take(&mut log, "file") {
            options.log_file = match &file.value.value {
                Value::Bool(false) => None,
                Value::Bool(true) => match &options.path {
                    Some(path) => Some(path.join("querylog.jsonl")),
                    None => {
                        return Err(error(
                            file.value.span,
                            "file: true keeps the log next to the statistics: set `stats.path`, or give a path",
                        ));
                    }
                },
                _ => Some(PathBuf::from(config::string(&file.value, "file")?)),
            };
        }
        if let Some(anonymize) = config::take(&mut log, "anonymize_client") {
            options.anonymize_client = boolean(&anonymize.value, "anonymize_client")?;
        }
        config::finish(&log, "log", &["size", "file", "anonymize_client"])?;
    }
    config::finish(
        &members,
        "adblock",
        &[
            "enabled",
            "block_response",
            "blocked_ttl",
            "check_answers",
            "enforce_on_route",
            "lists",
            "allow_lists",
            "rules",
            "clients",
            "stats",
            "log",
        ],
    )?;
    Ok(ours_api::config::Decoded::new(options).hot())
}

fn block_response(node: &Node) -> Result<BlockResponse> {
    if let Value::Object(_) = node.value {
        let mut members = config::members(node, "block_response")?;
        let Some(ip) = config::take(&mut members, "ip") else {
            return Err(error(node.span, "block_response: `ip: [addresses]`"));
        };
        config::finish(&members, "block_response", &["ip"])?;
        let mut addresses = Vec::new();
        for (text, span) in config::strings(&ip.value, "ip")? {
            addresses.push(
                text.parse()
                    .map_err(|_| error(span, format!("ip: `{text}` is not an address")))?,
            );
        }
        return Ok(BlockResponse::Addresses(addresses));
    }
    match config::string(node, "block_response")?.as_str() {
        "null_ip" => Ok(BlockResponse::NullIp),
        "nxdomain" => Ok(BlockResponse::NxDomain),
        "refused" => Ok(BlockResponse::Refused),
        other => Err(error(
            node.span,
            format!(
                "block_response: `{other}` is not one of null_ip, nxdomain, refused, {{ip: [...]}}"
            ),
        )),
    }
}

fn lists(node: &Node, what: &str, scope: &dyn Scope) -> Result<Vec<List>> {
    let mut lists = Vec::new();
    for entry in config::members(node, what)? {
        if entry.key == crate::RULES {
            return Err(error(
                entry.key_span,
                format!("{what}: `{}` names the rules of the section", crate::RULES),
            ));
        }
        let mut enabled = true;
        let source = match &entry.value.value {
            Value::String(url) => Source::Url {
                url: url.clone(),
                update: UPDATE,
                via: None,
            },
            _ => {
                let mut members = config::members(&entry.value, &entry.key)?;
                if let Some(member) = config::take(&mut members, "enabled") {
                    enabled = boolean(&member.value, "enabled")?;
                }
                let url = config::take(&mut members, "url");
                let path = config::take(&mut members, "path");
                let source = match (url, path) {
                    (Some(url), None) => {
                        let update = match config::take(&mut members, "update") {
                            Some(update) => {
                                duration(&update.value, "update")?.max(Duration::from_secs(60))
                            }
                            None => UPDATE,
                        };
                        let via = match config::take(&mut members, "via") {
                            Some(via) => Some(scope.any(&via.value, "via")?),
                            None => None,
                        };
                        Source::Url {
                            url: config::string(&url.value, "url")?,
                            update,
                            via,
                        }
                    }
                    (None, Some(path)) => {
                        Source::Path(PathBuf::from(config::string(&path.value, "path")?))
                    }
                    _ => {
                        return Err(error(
                            entry.key_span,
                            format!("list `{}`: either `url` or `path`", entry.key),
                        ));
                    }
                };
                config::finish(
                    &members,
                    &entry.key,
                    &["url", "update", "via", "path", "enabled"],
                )?;
                source
            }
        };
        if let Source::Url { url, .. } = &source
            && !(url.starts_with("http://") || url.starts_with("https://"))
        {
            return Err(error(
                entry.value.span,
                format!("list `{}`: `{url}` is no http(s) URL", entry.key),
            ));
        }
        lists.push(List {
            name: entry.key,
            source,
            enabled,
        });
    }
    Ok(lists)
}

fn client(name: &str, node: &Node, lists: &[List]) -> Result<ClientOptions> {
    let mut client = ClientOptions {
        name: name.to_string(),
        sources: Vec::new(),
        inbounds: Vec::new(),
        users: Vec::new(),
        lists: None,
        enabled: true,
    };
    let mut members = config::members(node, name)?;
    let Some(condition) = config::take(&mut members, "match") else {
        return Err(error(
            node.span,
            format!("client `{name}`: `match` says who it is"),
        ));
    };
    let mut conditions = config::members(&condition.value, "match")?;
    if let Some(source) = config::take(&mut conditions, "source") {
        for (text, span) in config::strings(&source.value, "source")? {
            client.sources.push(network(&text).ok_or_else(|| {
                error(span, format!("source: `{text}` is no address or network"))
            })?);
        }
    }
    if let Some(inbound) = config::take(&mut conditions, "inbound") {
        client.inbounds = names(&inbound.value, "inbound")?;
    }
    if let Some(user) = config::take(&mut conditions, "user") {
        client.users = names(&user.value, "user")?;
    }
    config::finish(&conditions, "match", &["source", "inbound", "user"])?;
    if let Some(chosen) = config::take(&mut members, "lists") {
        let mut names = Vec::new();
        for (list, span) in config::strings(&chosen.value, "lists")? {
            if !lists.iter().any(|known| known.name == list) {
                return Err(error(span, format!("lists: no block list `{list}`")));
            }
            names.push(list);
        }
        client.lists = Some(names);
    }
    if let Some(enabled) = config::take(&mut members, "enabled") {
        client.enabled = boolean(&enabled.value, "enabled")?;
    }
    config::finish(&members, name, &["match", "lists", "enabled"])?;
    Ok(client)
}
