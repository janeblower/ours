//! Subscriptions in the configuration: their settings, and their servers as outbounds named
//! `<subscription>/<server>`.
//!
//! What a subscription holds is read elsewhere and reached through [`Servers`]; here it is
//! renamed, filtered and patched, and each server is checked like any outbound.

use std::any::Any;
use std::collections::{HashMap, HashSet};
use std::sync::Arc;
use std::time::Duration;

use ours_api::config::{Decoded, Entity, Expanded, Scope};
use ours_codec::Result;
use ours_config::{self as config, error};
use ours_json::{Member, Node, Span, Value};
#[cfg(feature = "runtime")]
use regex::Regex;

const PATTERN_CHARS: &[char] = &['*', '?', '[', ']', '{', '}'];

/// Separates a subscription's name from its server's: `work/de-1`.
pub const SUBSCRIPTION_SEPARATOR: char = '/';

const FIELDS: &[&str] = &[
    "remote",
    "file",
    "group",
    "import_groups",
    "rename",
    "include",
    "exclude",
    "protocols",
    "patch",
];

/// The fields of a `remote` source: only a download has them.
const REMOTE_FIELDS: &[&str] = &["update", "via", "headers", "hwid"];

/// How often a remote subscription is downloaded again unless `update` says otherwise.
pub const UPDATE_INTERVAL: Duration = Duration::from_secs(60 * 60);
/// What `update` may ask at most: a provider is not polled in a loop.
const SHORTEST_UPDATE: Duration = Duration::from_secs(60);

/// Blocks of an outbound other than the protocol's that a patch may set.
const PATCH_BLOCKS: &[&str] = &["tls", "transport", "dial", "mux"];

/// The protocols that take a `mux` block.
const MUX_PROTOCOLS: &[&str] = &["vless", "trojan", "shadowsocks"];

/// Where a subscription is read from.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Source {
    Remote(String),
    File(String),
}

/// What a remote subscription is told this device is, in `X-HWID`: providers count devices by it.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub enum Hwid {
    /// The same for this machine and this subscription every time.
    #[default]
    Auto,
    /// Another one with every download.
    Random,
    None,
    Fixed(String),
}

/// A subscription as configured.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Subscription {
    pub name: String,
    pub source: Source,
    /// How often `remote` is downloaded again.
    pub update: Duration,
    /// The outbound or group the download goes through; directly without one.
    pub via: Option<String>,
    pub headers: Vec<(String, String)>,
    pub hwid: Hwid,
}

/// One server as a subscription holds it, already in the native schema.
#[derive(Clone, Debug, PartialEq)]
pub struct Imported {
    /// The name the subscription gave it; may be empty or repeat another's.
    pub name: String,
    /// The protocol block and the other blocks, without `dial.detour`.
    pub outbound: Value,
    /// The server of the same subscription it dials through, by index.
    pub detour: Option<usize>,
}

/// What the subscriptions hold now.
pub trait Servers: Send + Sync {
    /// The servers of `subscription`; `None` when nothing has been read yet.
    fn servers(&self, subscription: &Subscription) -> Option<Vec<Imported>>;

    /// The groups `subscription` describes, their members by index into its servers.
    fn groups(&self, _subscription: &Subscription) -> Vec<crate::Group> {
        Vec::new()
    }

    /// What a load made of the servers of `subscription`.
    fn report(&self, _subscription: &Subscription, _report: Report) {}

    /// Why the server named `name` in full is left out, when an earlier load found that the
    /// configuration does not build with it.
    fn refused(&self, _name: &str) -> Option<String> {
        None
    }
}

/// No subscription has been read.
pub struct NoServers;

impl Servers for NoServers {
    fn servers(&self, _: &Subscription) -> Option<Vec<Imported>> {
        None
    }
}

/// What became of one subscription's servers.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Report {
    pub name: String,
    /// The outbounds made of its servers, by full name.
    pub servers: Vec<String>,
    /// Servers that passed the filters and could not be used, with the reason.
    pub dropped: Vec<(String, String)>,
}

/// A subscription's settings, as the loader applies them.
pub struct Settings {
    pub subscription: Subscription,
    pub span: Span,
    rename: Vec<(Regex, String)>,
    include: Option<Regex>,
    exclude: Option<Regex>,
    protocols: Option<Vec<String>>,
    patch: Option<Node>,
    /// The members of the group the servers are gathered in, beside `members`; none for no
    /// group.
    group: Option<Vec<Member>>,
    import: Import,
}

/// Which of the groups a subscription describes become groups here.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Take {
    /// All but one that holds every server: that one is the subscription's own group.
    Auto,
    All,
    None,
}

struct Import {
    take: Take,
    /// What stands in place of how the provider said a group chooses.
    replace: Option<Vec<Member>>,
}

/// The members of a group written without its `members`.
fn group_members(node: &Node, what: &str) -> Result<Vec<Member>> {
    let members = config::members(node, what)?;
    match members.iter().find(|member| member.key == "members") {
        Some(member) => Err(error(
            member.key_span,
            format!("{what}: the members are the subscription's"),
        )),
        None => Ok(members),
    }
}

fn take(node: &Node, what: &str) -> Result<Take> {
    match config::string(node, what)?.as_str() {
        "auto" => Ok(Take::Auto),
        "all" => Ok(Take::All),
        "none" => Ok(Take::None),
        other => Err(error(
            node.span,
            format!("{what}: `{other}` is not `auto`, `all` or `none`"),
        )),
    }
}

/// The subscriptions of a configuration, as this module's value of the section.
pub struct Subscriptions(pub Vec<Subscription>);

/// The servers a load reads from: the store of the instance that runs, or a test's. Without
/// it a load has no servers of subscriptions.
pub struct Reads(pub Arc<dyn Servers>);

fn check_name(name: &str, span: Span) -> Result<()> {
    if name.contains(PATTERN_CHARS) {
        return Err(error(
            span,
            format!("`{name}`: the characters * ? [ ] {{ }} are reserved for patterns"),
        ));
    }
    if name.contains(SUBSCRIPTION_SEPARATOR) {
        return Err(error(
            span,
            format!("`{name}`: `/` is reserved for the servers of subscriptions"),
        ));
    }
    if name.is_empty() {
        return Err(error(span, "an empty name"));
    }
    Ok(())
}

/// The `subscriptions` section.
pub fn read(node: &Node) -> Result<Vec<Settings>> {
    let mut all = Vec::new();
    for entry in config::members(node, "subscriptions")? {
        check_name(&entry.key, entry.key_span)?;
        all.push(settings(entry)?);
    }
    Ok(all)
}

/// The section as this module's value: the subscriptions, for what follows them.
pub fn section(node: &Node, _: &dyn Scope) -> Result<Decoded> {
    let subscriptions = read(node)?
        .into_iter()
        .map(|settings| settings.subscription)
        .collect();
    Ok(Decoded {
        value: Arc::new(Subscriptions(subscriptions)),
        canonical: node.value.clone(),
        references: Vec::new(),
        cold: None,
        written: Vec::new(),
        gives: Vec::new(),
        parts: Vec::new(),
        defaults: Vec::new(),
    })
}

/// The servers the subscriptions hold now, as outbounds. A server that would not load is left
/// out with the reason, and so is any server dialing through it; what became of each
/// subscription's servers goes back to where they are held.
pub fn expand(
    node: &Node,
    scope: &dyn Scope,
    held: Option<&(dyn Any + Send + Sync)>,
) -> Result<Expanded> {
    let none: Arc<dyn Servers> = Arc::new(NoServers);
    let servers = held
        .and_then(|held| held.downcast_ref::<Reads>())
        .map(|held| &held.0)
        .unwrap_or(&none);
    let mut expanded = Expanded::default();
    let all = read(node)?;
    // Every namespace first: a `via` must not name a server of any subscription.
    for settings in &all {
        scope.namespace(&settings.subscription.name);
    }
    for settings in all {
        let name = settings.subscription.name.clone();
        if let Some(via) = &settings.subscription.via {
            scope.any(
                &Node {
                    value: Value::String(via.clone()),
                    span: settings.span,
                },
                "via",
            )?;
        }
        let imported = servers.servers(&settings.subscription).unwrap_or_default();
        let total = imported.len();
        let (mut candidates, mut dropped) = candidates(&settings, imported);
        let mut failed = Vec::new();
        for candidate in &candidates {
            let entity = Entity {
                section: "outbounds",
                name: candidate.name.clone(),
                node: candidate.outbound.clone(),
                namespace: Some(name.clone()),
            };
            if let Err(reason) = scope.accepts(&entity) {
                failed.push((candidate.name.clone(), reason));
            } else if let Some(reason) = servers.refused(&candidate.name) {
                failed.push((candidate.name.clone(), reason));
            }
        }
        candidates.retain(|candidate| !failed.iter().any(|(name, _)| *name == candidate.name));
        let gone = failed.iter().map(|(name, _)| name.clone()).collect();
        dropped.extend(failed);
        drop_dependents(&mut candidates, &mut dropped, gone);
        for (server, reason) in &dropped {
            scope.warn(format!(
                "subscription `{name}`: `{server}` is left out: {reason}"
            ));
        }
        let report = Report {
            name: name.clone(),
            servers: candidates
                .iter()
                .map(|candidate| candidate.name.clone())
                .collect(),
            dropped,
        };
        servers.report(&settings.subscription, report);
        let described = servers.groups(&settings.subscription);
        let (groups, cut) = groups(&settings, &candidates, &described, total);
        for (group, member) in cut {
            scope.warn(format!(
                "subscription `{name}`: group `{group}` leaves out `{member}`: they contain each other"
            ));
        }
        expanded
            .entities
            .extend(candidates.into_iter().map(|candidate| Entity {
                section: "outbounds",
                name: candidate.name,
                node: candidate.outbound,
                namespace: Some(name.clone()),
            }));
        expanded.entities.extend(groups);
    }
    Ok(expanded)
}

fn settings(entry: Member) -> Result<Settings> {
    let what = format!("subscription `{}`", entry.key);
    let mut map = config::members(&entry.value, &what)?;
    if let Some(member) = map
        .iter()
        .find(|member| REMOTE_FIELDS.contains(&member.key.as_str()))
    {
        return Err(error(
            member.key_span,
            format!("`{}` belongs inside the `remote` block", member.key),
        ));
    }
    let (source, remote) = match (
        config::take(&mut map, "remote"),
        config::take(&mut map, "file"),
    ) {
        (Some(remote), None) => {
            let (source, settings) = self::remote(remote)?;
            (source, Some(settings))
        }
        (None, Some(file)) => (Source::File(config::string(&file.value, "file")?), None),
        (Some(_), Some(file)) => {
            return Err(error(
                file.key_span,
                format!("{what}: one source, `remote` or `file`"),
            ));
        }
        (None, None) => {
            return Err(error(
                entry.key_span,
                format!("{what}: expected `remote` or `file`"),
            ));
        }
    };
    let Remote {
        update,
        via,
        headers,
        hwid,
    } = remote.unwrap_or_default();
    let group = match config::take(&mut map, "group") {
        Some(group) if matches!(group.value.value, Value::Bool(false)) => None,
        Some(group) if matches!(group.value.value, Value::Null) => Some(Vec::new()),
        Some(group) => Some(group_members(&group.value, "group")?),
        None => Some(Vec::new()),
    };
    let import = match config::take(&mut map, "import_groups") {
        None => Import {
            take: Take::Auto,
            replace: None,
        },
        Some(import) if matches!(import.value.value, Value::Object(_)) => {
            let mut fields = config::members(&import.value, "import_groups")?;
            let taken = config::take(&mut fields, "take")
                .map(|field| take(&field.value, "take"))
                .transpose()?
                .unwrap_or(Take::Auto);
            let replace = config::take(&mut fields, "as")
                .map(|field| group_members(&field.value, "as"))
                .transpose()?;
            if let Some(field) = fields.first() {
                return Err(error(
                    field.key_span,
                    ours_codec::suggest::unknown_field(
                        "import_groups",
                        &field.key,
                        &["take", "as"],
                    ),
                ));
            }
            Import {
                take: taken,
                replace,
            }
        }
        Some(import) => Import {
            take: take(&import.value, "import_groups")?,
            replace: None,
        },
    };
    let mut rename = Vec::new();
    if let Some(node) = config::take(&mut map, "rename").map(|member| member.value) {
        for item in config::list(&node, "rename")? {
            let mut rule = config::members(&item, "rename")?;
            let pattern = config::take(&mut rule, "pattern")
                .ok_or_else(|| error(item.span, "rename: expected `pattern` and `to`"))?
                .value;
            let to = config::take(&mut rule, "to")
                .ok_or_else(|| error(item.span, "rename: expected `pattern` and `to`"))?
                .value;
            let replacement = match &to.value {
                Value::Null => String::new(),
                _ => config::string(&to, "to")?,
            };
            config::finish(&rule, "rename", &["pattern", "to"])?;
            rename.push((regex(&pattern, "pattern")?, replacement));
        }
    }
    let include = config::take(&mut map, "include")
        .map(|member| regex(&member.value, "include"))
        .transpose()?;
    let exclude = config::take(&mut map, "exclude")
        .map(|member| regex(&member.value, "exclude"))
        .transpose()?;
    let protocols = config::take(&mut map, "protocols")
        .map(|member| {
            config::strings(&member.value, "protocols")
                .map(|items| items.into_iter().map(|(name, _)| name).collect())
        })
        .transpose()?;
    let patch = match config::take(&mut map, "patch").map(|member| member.value) {
        Some(node) => {
            config::members(&node, "patch")?;
            Some(node)
        }
        None => None,
    };
    config::finish(&map, &what, FIELDS)?;
    let subscription = Subscription {
        name: entry.key,
        source,
        update,
        via,
        headers,
        hwid,
    };
    Ok(Settings {
        subscription,
        span: entry.key_span,
        rename,
        include,
        exclude,
        protocols,
        patch,
        group,
        import,
    })
}

/// How a remote subscription is downloaded.
struct Remote {
    update: Duration,
    via: Option<String>,
    headers: Vec<(String, String)>,
    hwid: Hwid,
}

impl Default for Remote {
    fn default() -> Remote {
        Remote {
            update: UPDATE_INTERVAL,
            via: None,
            headers: Vec::new(),
            hwid: Hwid::Auto,
        }
    }
}

/// `remote: <url>`, or `remote:` with `url` and how it is downloaded.
fn remote(member: Member) -> Result<(Source, Remote)> {
    let (url, mut fields) = match &member.value.value {
        Value::Object(_) => {
            let mut fields = config::members(&member.value, "remote")?;
            let url = config::take(&mut fields, "url")
                .ok_or_else(|| error(member.key_span, "remote: expected `url`"))?
                .value;
            (url, fields)
        }
        _ => (member.value, Vec::new()),
    };
    let text = config::string(&url, "remote")?;
    if !(text.starts_with("http://") || text.starts_with("https://")) {
        return Err(error(url.span, "remote: an http:// or https:// URL"));
    }
    let mut remote = Remote::default();
    if let Some(update) = config::take(&mut fields, "update") {
        let text = config::string(&update.value, "update")?;
        let parsed = ours_codec::types::Duration::parse(&text)
            .map_err(|message| error(update.value.span, format!("update: {message}")))?;
        remote.update = u64::try_from(parsed.as_nanos())
            .ok()
            .map(Duration::from_nanos)
            .filter(|update| *update >= SHORTEST_UPDATE)
            .ok_or_else(|| error(update.value.span, "update: at least 1m"))?;
    }
    remote.via = config::take(&mut fields, "via")
        .map(|via| config::string(&via.value, "via"))
        .transpose()?;
    if let Some(node) = config::take(&mut fields, "headers").map(|member| member.value) {
        for header in config::members(&node, "headers")? {
            remote.headers.push((
                header.key.clone(),
                config::string(&header.value, &header.key)?,
            ));
        }
    }
    let named = remote
        .headers
        .iter()
        .any(|(name, _)| name.eq_ignore_ascii_case("x-hwid"));
    remote.hwid = match config::take(&mut fields, "hwid") {
        Some(hwid) if named => {
            return Err(error(
                hwid.key_span,
                "hwid: `X-HWID` is among the headers already",
            ));
        }
        Some(hwid) => match config::string(&hwid.value, "hwid")?.as_str() {
            "auto" => Hwid::Auto,
            "random" => Hwid::Random,
            "none" => Hwid::None,
            "" => {
                return Err(error(
                    hwid.value.span,
                    "hwid: `auto`, `random`, `none` or the value itself",
                ));
            }
            value => Hwid::Fixed(value.to_string()),
        },
        None if named => Hwid::None,
        None => Hwid::Auto,
    };
    config::finish(
        &fields,
        "remote",
        &["url", "update", "via", "headers", "hwid"],
    )?;
    Ok((Source::Remote(text), remote))
}

fn regex(node: &Node, what: &str) -> Result<Regex> {
    let text = config::string(node, what)?;
    #[cfg(feature = "runtime")]
    return Regex::new(&text).map_err(|message| error(node.span, format!("{what}: {message}")));
    #[cfg(not(feature = "runtime"))]
    Err(error(
        node.span,
        format!("{what}: `{text}` needs the feature `runtime`"),
    ))
}

/// Only a build with `runtime` loads subscriptions, so only it compiles their name patterns.
#[cfg(not(feature = "runtime"))]
enum Regex {}

#[cfg(not(feature = "runtime"))]
impl Regex {
    fn is_match(&self, _: &str) -> bool {
        match *self {}
    }

    fn replace_all<'a>(&self, _: &'a str, _: &str) -> std::borrow::Cow<'a, str> {
        match *self {}
    }
}

/// A server of a subscription, renamed, filtered and patched, before it is checked.
pub struct Candidate {
    /// Which of the subscription's servers it is.
    pub index: usize,
    /// `<subscription>/<server>`.
    pub name: String,
    /// The outbound in the native schema, with `dial.detour` naming another server in full.
    pub outbound: Node,
}

/// A provider's text fit to print: nothing that reorders it, and no control characters to forge
/// log lines or drive a terminal with.
pub fn printable(text: &str) -> String {
    config::plain_name(text).replace(char::is_control, "_")
}

/// `name` as part of a tag: printable, and no pattern characters.
fn tag_part(name: &str) -> String {
    printable(name).replace(PATTERN_CHARS, "_")
}

/// The servers `imported` turn into under `settings`, and those dropped on the way.
pub fn candidates(
    settings: &Settings,
    imported: Vec<Imported>,
) -> (Vec<Candidate>, Vec<(String, String)>) {
    let mut kept: Vec<(usize, String, Imported)> = Vec::new();
    for (index, server) in imported.into_iter().enumerate() {
        let mut name = server.name.clone();
        for (pattern, to) in &settings.rename {
            name = pattern.replace_all(&name, to.as_str()).into_owned();
        }
        let name = name.trim().to_string();
        let name = if config::plain_name(&name).is_empty() {
            address(&server.outbound)
        } else {
            name
        };
        let protocol = protocol(&server.outbound).to_string();
        let wanted = settings
            .include
            .as_ref()
            .is_none_or(|include| include.is_match(&name))
            && !settings
                .exclude
                .as_ref()
                .is_some_and(|exclude| exclude.is_match(&name))
            && settings
                .protocols
                .as_ref()
                .is_none_or(|protocols| protocols.contains(&protocol));
        if wanted {
            kept.push((index, tag_part(&name), server));
        }
    }
    let mut taken = HashSet::new();
    for (_, name, _) in &mut kept {
        if !taken.insert(name.clone()) {
            let unique = (1..)
                .map(|suffix| format!("{name}-{suffix}"))
                .find(|candidate| !taken.contains(candidate))
                .expect("unbounded");
            taken.insert(unique.clone());
            *name = unique;
        }
    }
    let prefix = format!("{}{SUBSCRIPTION_SEPARATOR}", settings.subscription.name);
    let names: HashMap<usize, String> = kept
        .iter()
        .map(|(index, name, _)| (*index, format!("{prefix}{name}")))
        .collect();
    let mut dropped = Vec::new();
    let mut candidates = Vec::new();
    for (index, name, server) in kept {
        let name = format!("{prefix}{name}");
        let detour = match server.detour {
            Some(index) => match names.get(&index) {
                Some(detour) => Some(detour.clone()),
                None => {
                    dropped.push((
                        name,
                        "dials through a server the filters left out".to_string(),
                    ));
                    continue;
                }
            },
            None => None,
        };
        let mut outbound = server.outbound;
        if let Some(patch) = &settings.patch {
            apply_patch(&mut outbound, &patch.value);
        }
        if let Some(detour) = detour {
            set_detour(&mut outbound, &detour);
        }
        candidates.push(Candidate {
            index,
            name,
            outbound: with_span(outbound, settings.span),
        });
    }
    let dropped_names: Vec<String> = dropped.iter().map(|(name, _)| name.clone()).collect();
    drop_dependents(&mut candidates, &mut dropped, dropped_names);
    (candidates, dropped)
}

/// The groups a subscription stands for: those it describes that are taken, with the members
/// that are here now, and the one its servers are gathered in.
fn groups(
    settings: &Settings,
    candidates: &[Candidate],
    described: &[crate::Group],
    total: usize,
) -> (Vec<Entity>, Vec<(String, String)>) {
    use crate::Grouped;
    // A provider's groups may contain each other: a member is cut when the members kept so far
    // lead back from it, so a loop loses one member, not each one in it.
    let mut kept: Vec<Vec<usize>> = vec![Vec::new(); described.len()];
    let reaches = |kept: &[Vec<usize>], from: usize, to: usize| {
        let mut seen = vec![false; kept.len()];
        let mut next = vec![from];
        while let Some(group) = next.pop() {
            if group == to {
                return true;
            }
            if !std::mem::replace(&mut seen[group], true) {
                next.extend(&kept[group]);
            }
        }
        false
    };
    let mut cut = Vec::new();
    let subscription = &settings.subscription.name;
    let prefix = format!("{subscription}{SUBSCRIPTION_SEPARATOR}");
    let server = |index: usize| {
        candidates
            .iter()
            .find(|candidate| candidate.index == index)
            .map(|candidate| candidate.name.clone())
    };
    let wanted = |group: &crate::Group| match settings.import.take {
        Take::None => false,
        Take::All => true,
        Take::Auto => {
            let servers: HashSet<usize> = group
                .members
                .iter()
                .filter_map(|member| {
                    if let Grouped::Server(index) = member {
                        Some(*index)
                    } else {
                        None
                    }
                })
                .collect();
            servers.len() < total
        }
    };
    // A group is here when a member of it is: a server that is left, or a group that is here.
    let mut here: Vec<bool> = described
        .iter()
        .map(|group| {
            wanted(group)
                && group.members.iter().any(
                    |member| matches!(member, Grouped::Server(index) if server(*index).is_some()),
                )
        })
        .collect();
    loop {
        let more: Vec<bool> = described
            .iter()
            .enumerate()
            .map(|(own, group)| {
                here[own]
                    || (wanted(group)
                        && group
                            .members
                            .iter()
                            .any(|member| matches!(member, Grouped::Group(other) if here[*other])))
            })
            .collect();
        if more == here {
            break;
        }
        here = more;
    }
    let mut taken: HashSet<String> = candidates
        .iter()
        .map(|candidate| candidate.name.clone())
        .collect();
    let names: Vec<Option<String>> = described
        .iter()
        .zip(&here)
        .map(|(group, here)| {
            here.then(|| {
                let base = format!(
                    "{prefix}{}",
                    tag_part(group.name.trim()).replace(SUBSCRIPTION_SEPARATOR, "_")
                );
                let name = std::iter::once(base.clone())
                    .chain((1..).map(|suffix| format!("{base}-{suffix}")))
                    .find(|name| !taken.contains(name))
                    .expect("unbounded");
                taken.insert(name.clone());
                name
            })
        })
        .collect();
    let text = |value: &str| Node::new(Value::String(value.to_string()));
    let mut entities = Vec::new();
    for (own, (group, name)) in described.iter().zip(&names).enumerate() {
        let Some(name) = name else { continue };
        let members: Vec<Node> = group
            .members
            .iter()
            .filter_map(|member| match member {
                Grouped::Server(index) => server(*index),
                Grouped::Group(other) => {
                    let member = names.get(*other)?.clone()?;
                    if reaches(&kept, *other, own) {
                        cut.push((name.clone(), member));
                        return None;
                    }
                    kept[own].push(*other);
                    Some(member)
                }
            })
            .map(|member| text(&member))
            .collect();
        let mut fields = vec![Member::new("members", Value::Array(members))];
        match &settings.import.replace {
            Some(replace) => fields.extend(replace.iter().cloned()),
            None if !matches!(group.rank, Value::Null) => {
                fields.push(Member::new("rank", group.rank.clone()))
            }
            None => {}
        }
        entities.push(Entity {
            section: "groups",
            name: name.clone(),
            node: with_span(Value::Object(fields), settings.span),
            namespace: Some(subscription.clone()),
        });
    }
    if let Some(group) = &settings.group {
        let pattern = Value::Object(vec![Member::new(
            "match",
            Value::String(format!("{prefix}*")),
        )]);
        let mut fields = vec![Member::new("members", pattern)];
        fields.extend(group.iter().cloned());
        entities.push(Entity {
            section: "groups",
            name: subscription.clone(),
            node: with_span(Value::Object(fields), settings.span),
            namespace: None,
        });
    }
    (entities, cut)
}

/// Drops the candidates that dial through one of `gone`, and in turn those that dial through
/// them.
pub fn drop_dependents(
    candidates: &mut Vec<Candidate>,
    dropped: &mut Vec<(String, String)>,
    mut gone: Vec<String>,
) {
    while let Some(name) = gone.pop() {
        let mut index = 0;
        while index < candidates.len() {
            if detour(&candidates[index].outbound.value).as_deref() == Some(name.as_str()) {
                let candidate = candidates.remove(index);
                dropped.push((
                    candidate.name.clone(),
                    format!("dials through `{name}`, which could not be used"),
                ));
                gone.push(candidate.name);
            } else {
                index += 1;
            }
        }
    }
}

/// The key of the protocol block.
pub fn protocol(outbound: &Value) -> &str {
    match outbound {
        Value::Object(members) => members
            .iter()
            .map(|member| member.key.as_str())
            .find(|key| !PATCH_BLOCKS.contains(key) && *key != "reload")
            .unwrap_or(""),
        _ => "",
    }
}

/// `host:port` of a server, the name of one the subscription left unnamed.
fn address(outbound: &Value) -> String {
    let protocol = protocol(outbound);
    member(outbound, protocol)
        .and_then(|block| member(block, "server"))
        .and_then(|server| match server {
            Value::String(text) => Some(text.clone()),
            _ => None,
        })
        .unwrap_or_else(|| "server".to_string())
}

fn member<'a>(value: &'a Value, key: &str) -> Option<&'a Value> {
    match value {
        Value::Object(members) => members
            .iter()
            .find(|member| member.key == key)
            .map(|member| &member.value.value),
        _ => None,
    }
}

fn detour(outbound: &Value) -> Option<String> {
    match member(member(outbound, "dial")?, "detour")? {
        Value::String(name) => Some(name.clone()),
        _ => None,
    }
}

fn set_detour(outbound: &mut Value, detour: &str) {
    let Value::Object(members) = outbound else {
        return;
    };
    let dial = match members.iter_mut().find(|member| member.key == "dial") {
        Some(dial) => dial,
        None => {
            members.push(Member::new("dial", Value::Object(Vec::new())));
            members.last_mut().expect("pushed")
        }
    };
    if !matches!(dial.value.value, Value::Object(_)) {
        dial.value.value = Value::Object(Vec::new());
    }
    if let Value::Object(fields) = &mut dial.value.value {
        fields.retain(|field| field.key != "detour");
        fields.push(Member::new("detour", Value::String(detour.to_string())));
    }
}

/// Merges `patch` into a server: field by field, the patch winning and `null` removing. `dial`
/// and, where the protocol takes it, `mux` are added when the server has none; `tls`,
/// `transport` and the protocol block are only changed where the server has them, so a patch
/// for TLS servers does not turn TLS on for the others.
fn apply_patch(outbound: &mut Value, patch: &Value) {
    let protocol = protocol(outbound).to_string();
    let (Value::Object(entity), Value::Object(changes)) = (outbound, patch) else {
        return;
    };
    for change in changes {
        let key = change.key.as_str();
        let applies = match key {
            "dial" => true,
            "mux" => MUX_PROTOCOLS.contains(&protocol.as_str()),
            "tls" | "transport" => protocol_members(entity, &protocol)
                .is_some_and(|members| members.iter().any(|member| member.key == key)),
            _ => key == protocol,
        };
        if !applies {
            continue;
        }
        // A patch names no protocol: its `tls`, `transport` and `mux` go inside the server's.
        let members = match key {
            "tls" | "transport" | "mux" => match protocol_members(entity, &protocol) {
                Some(members) => members,
                None => continue,
            },
            _ => &mut *entity,
        };
        let existing = members.iter().position(|member| member.key == key);
        match (&change.value.value, existing) {
            (Value::Null, Some(index)) => {
                members.remove(index);
            }
            (Value::Null, None) => {}
            (value, Some(index)) => {
                let current = &mut members[index].value.value;
                if matches!(key, "transport" | "mux") && single_key(current) != single_key(value) {
                    *current = value.clone();
                } else {
                    merge(current, value);
                }
            }
            (value, None) => members.push(Member::new(key, value.clone())),
        }
    }
}

/// The members of the server's protocol block, made an object if it was written empty.
fn protocol_members<'a>(entity: &'a mut [Member], protocol: &str) -> Option<&'a mut Vec<Member>> {
    let block = &mut entity
        .iter_mut()
        .find(|member| member.key == protocol)?
        .value
        .value;
    if matches!(block, Value::Null) {
        *block = Value::Object(Vec::new());
    }
    match block {
        Value::Object(members) => Some(members),
        _ => None,
    }
}

fn single_key(value: &Value) -> Option<&str> {
    match value {
        Value::Object(members) => members.first().map(|member| member.key.as_str()),
        _ => None,
    }
}

fn merge(base: &mut Value, patch: &Value) {
    let Value::Object(changes) = patch else {
        *base = patch.clone();
        return;
    };
    if !matches!(base, Value::Object(_)) {
        *base = Value::Object(Vec::new());
    }
    let Value::Object(members) = base else {
        unreachable!()
    };
    for change in changes {
        let existing = members.iter().position(|member| member.key == change.key);
        match (&change.value.value, existing) {
            (Value::Null, Some(index)) => {
                members.remove(index);
            }
            (Value::Null, None) => {}
            (value, Some(index)) => merge(&mut members[index].value.value, value),
            (value, None) => members.push(Member::new(change.key.clone(), value.clone())),
        }
    }
}

/// Every node of `value` at `span`: errors in a server point to its subscription.
fn with_span(value: Value, span: Span) -> Node {
    let value = match value {
        Value::Array(items) => Value::Array(
            items
                .into_iter()
                .map(|item| with_span(item.value, span))
                .collect(),
        ),
        Value::Object(members) => Value::Object(
            members
                .into_iter()
                .map(|member| Member {
                    key: member.key,
                    key_span: span,
                    value: with_span(member.value.value, span),
                })
                .collect(),
        ),
        other => other,
    };
    Node { value, span }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn value(text: &str) -> Value {
        ours_json::parse(text.as_bytes()).unwrap().value
    }

    fn text(value: &Value) -> String {
        ours_json::to_string_pretty(value)
    }

    #[test]
    fn patches_only_what_applies() {
        let patch = value(
            r#"{"tls":{"utls":{"fingerprint":"firefox"}},"mux":null,"dial":{"fwmark":1},"vless":{"flow":null}}"#,
        );
        let mut vless = value(
            r#"{"vless":{"server":"a:1","flow":"xtls-rprx-vision","tls":{"sni":"a","utls":{"fingerprint":"chrome"}},"mux":{"smux":{}}}}"#,
        );
        apply_patch(&mut vless, &patch);
        assert_eq!(
            text(&vless),
            text(&value(
                r#"{"vless":{"server":"a:1","tls":{"sni":"a","utls":{"fingerprint":"firefox"}}},"dial":{"fwmark":1}}"#
            ))
        );
        let mut ss = value(r#"{"shadowsocks":{"server":"a:1","method":"none"}}"#);
        apply_patch(&mut ss, &patch);
        assert_eq!(
            text(&ss),
            text(&value(
                r#"{"shadowsocks":{"server":"a:1","method":"none"},"dial":{"fwmark":1}}"#
            ))
        );
    }

    #[test]
    fn a_name_cannot_carry_control_characters_into_a_tag() {
        assert_eq!(tag_part("evil\nFATAL \u{1b}[31m*"), "evil_FATAL __31m_");
        assert_eq!(tag_part("\u{202e}gro.live\u{200f}"), "gro.live");
    }

    #[test]
    fn a_transport_of_another_kind_is_replaced() {
        let mut server = value(r#"{"vless":{"transport":{"grpc":{"service_name":"a"}}}}"#);
        apply_patch(&mut server, &value(r#"{"transport":{"ws":{"path":"/"}}}"#));
        assert_eq!(
            text(&server),
            text(&value(r#"{"vless":{"transport":{"ws":{"path":"/"}}}}"#))
        );
    }
}
