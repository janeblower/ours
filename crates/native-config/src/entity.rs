//! The top level, inbounds, outbounds and groups, and the blocks they share.

use std::cell::RefCell;
use std::collections::HashSet;

use ours_json::{Member, Node, Value};

use ours_api::config::{Blocks, Decoded, Decoders};

use crate::tree::{
    self, Kind, Map, Names, Origin, Segment, array, check_name, member, object, single, string,
};
use crate::{Error, Result, dns, rules};

pub(crate) const TOP_LEVEL: &[&str] = &[
    "log",
    "ntp",
    "certificate",
    "network_namespaces",
    "http_clients",
    "inbounds",
    "outbounds",
    "endpoints",
    "groups",
    "subscriptions",
    "rule_sets",
    "route",
    "dns",
    "adblock",
    "reload",
    "runtime",
    "cache",
    "admin",
];

/// Blocks of an inbound or outbound other than its protocol.
const ENTITY_BLOCKS: &[&str] = &["tls", "transport", "dial", "listener", "mux", "reload"];
/// The blocks of an entity written inside its protocol's block: not every protocol takes them.
const PROTOCOL_BLOCKS: &[&str] = &["tls", "transport", "mux"];

/// The key groups are decoded under: a group is written without it, under `groups`.
const GROUP: &str = "group";

/// The reserved outbound name whose blocks every outbound inherits.
const DEFAULTS: &str = "defaults";

/// The document decoded by the modules of `decoders`, with the servers of its subscriptions.
pub fn lower(document: Node, decoders: &Decoders) -> Result<crate::Loaded> {
    let mut root = Map::new(document, "configuration")?;
    let mut warnings = Vec::new();
    crate::version::migrate(&mut root, &mut warnings)?;
    root.known("configuration", TOP_LEVEL)?;

    let outbounds = root
        .take_value("outbounds")
        .map(|node| entities(node, "outbounds"))
        .transpose()?;
    let groups = root
        .take_value("groups")
        .map(|node| Map::new(node, "groups"))
        .transpose()?;
    let endpoints = root
        .take_value("endpoints")
        .map(|node| entities(node, "endpoints"))
        .transpose()?;
    let names = names(outbounds.as_ref(), groups.as_ref(), endpoints.as_ref())?;
    let subscriptions = root.take("subscriptions");
    let rule_sets = root
        .take_value("rule_sets")
        .map(|node| Map::new(node, "rule_sets"))
        .transpose()?;
    let rule_set_names: HashSet<String> = rule_sets
        .iter()
        .flat_map(|map| map.keys().map(str::to_string))
        .collect();
    for entry in rule_sets.iter().flat_map(|map| map.entries()) {
        if entry.key.contains(tree::SUBSCRIPTION_SEPARATOR) {
            check_name(&entry.key, entry.key_span)?;
        }
    }
    let mut cx = Context {
        decoders: decoders.clone(),
        natives: RefCell::new(Vec::new()),
        written: RefCell::new(Vec::new()),
        supplied: RefCell::new(Vec::new()),
        sections: RefCell::new(Blocks::new()),
        inbound_names: RefCell::new(HashSet::new()),
        defaults: None,
        names,
        rule_sets: rule_set_names,
        rule_set_order: RefCell::new(Vec::new()),
        origins: RefCell::new(Vec::new()),
        warnings: RefCell::new(warnings),
        open_groups: RefCell::new(HashSet::new()),
    };
    let defaults = outbounds
        .as_ref()
        .and_then(|map| map.entries().iter().find(|entry| entry.key == DEFAULTS))
        .map(|entry| Map::new(entry.value.clone(), DEFAULTS))
        .transpose()?;
    cx.defaults = defaults.clone();
    let (servers, supplied_groups) = match &subscriptions {
        Some(entry) => supplied_outbounds(&mut cx, entry, defaults.as_ref())?,
        None => (Vec::new(), Vec::new()),
    };
    // A subscription's groups are groups like the written ones, after them.
    let mut groups = groups;
    let mut suppliers: std::collections::HashMap<String, String> = std::collections::HashMap::new();
    if let (Some(entry), false) = (&subscriptions, supplied_groups.is_empty()) {
        let written =
            groups.get_or_insert(Map::new(object(Vec::new(), entry.value.span), "groups")?);
        for (group, subscription) in supplied_groups {
            suppliers.insert(group.key.clone(), subscription);
            written.push(group);
        }
    }

    for key in [
        "log",
        "certificate",
        "ntp",
        "network_namespaces",
        "http_clients",
        "adblock",
    ] {
        if let Some(entry) = root.take(key) {
            section(&cx, entry)?;
        }
    }
    let mut inbounds = Vec::new();
    if let Some(entry) = root.take("inbounds") {
        for item in entities(entry.value.clone(), "inbounds")?.drain() {
            if item.key.contains(tree::SUBSCRIPTION_SEPARATOR) {
                check_name(&item.key, item.key_span)?;
            }
            cx.inbound_names.borrow_mut().insert(item.key.clone());
            cx.origin(
                format!("inbound[{}]", item.key),
                vec![Segment::key("inbounds"), Segment::key(&item.key)],
                1,
            );
            inbounds.push(inbound(&cx, item)?);
        }
    }

    let mut lowered_endpoints = Vec::new();
    if let Some(mut endpoints) = endpoints {
        for item in endpoints.drain() {
            cx.inbound_names.borrow_mut().insert(item.key.clone());
            cx.origin(
                format!("endpoint[{}]", item.key),
                vec![Segment::key("endpoints"), Segment::key(&item.key)],
                1,
            );
            lowered_endpoints.push(endpoint(&cx, item)?);
        }
    }

    let mut lowered_outbounds = Vec::new();
    if let Some(mut outbounds) = outbounds {
        let defaults = outbounds
            .take(DEFAULTS)
            .map(|defaults| Map::new(defaults.value, DEFAULTS))
            .transpose()?;
        for item in outbounds.drain() {
            cx.origin(
                format!("outbound[{}]", item.key),
                vec![Segment::key("outbounds"), Segment::key(&item.key)],
                1,
            );
            lowered_outbounds.push(outbound(&cx, item, defaults.as_ref(), false)?);
        }
    }
    lowered_outbounds.extend(servers);
    if let Some(mut groups) = groups {
        let members = group_members(&cx, &mut groups)?;
        let mut lowered_groups = Vec::new();
        for (item, members) in groups.drain().into_iter().zip(members) {
            let origin = match suppliers.get(&item.key) {
                Some(subscription) => {
                    vec![Segment::key("subscriptions"), Segment::key(subscription)]
                }
                None => vec![Segment::key("groups"), Segment::key(&item.key)],
            };
            cx.origin(format!("outbound[{}]", item.key), origin, 1);
            lowered_groups.push(group(&cx, item, members)?);
        }
        // Groups first, as sing-box configurations usually list them; `final` is required, so
        // the order decides nothing.
        lowered_outbounds.splice(0..0, lowered_groups);
    }

    let route = root.take_value("route");
    let dns_node = root.take_value("dns");
    for (section, present) in [("route", route.is_some()), ("dns", dns_node.is_some())] {
        if present {
            cx.origin(section.to_string(), vec![Segment::key(section)], 1);
        }
    }
    let dns_written = dns_node.clone();
    let default_resolver = dns::dns(&cx, dns_node)?;
    // What the DNS module supplies for its listeners: the inbounds, and the rule that answers
    // what they take before any written rule sees it.
    let mut hijack = None;
    if let Some(written) = &dns_written {
        let listen_path = vec![Segment::key("dns"), Segment::key("listen")];
        let offset = written.span.start;
        for entity in cx
            .decoders
            .expand("dns", written, &cx)
            .map_err(|error| located(error, offset))?
            .entities
        {
            match entity.section {
                "inbounds" => {
                    cx.origin(format!("inbound[{}]", entity.name), listen_path.clone(), 1);
                    let key_span = entity.node.span;
                    cx.supplied
                        .borrow_mut()
                        .push((entity.name.clone(), "dns".to_string()));
                    inbounds.push(inbound(
                        &cx,
                        Member {
                            key: entity.name,
                            key_span,
                            value: entity.node,
                        },
                    )?);
                }
                _ => hijack = Some((entity.node, listen_path.clone())),
            }
        }
    }
    let last = route.as_ref().and_then(final_target);
    rules::route(
        &cx,
        route,
        rule_sets,
        &mut lowered_outbounds,
        hijack,
        default_resolver,
    )?;
    // A group of a subscription that is named and is not there now stands for the `final`
    // target: the provider's groups come and go, and what went to one goes on somewhere.
    for (name, span) in cx.names.gone() {
        let target: Vec<Node> = last
            .iter()
            .filter(|target| **target != name && cx.names.kind(target).is_some())
            .map(|target| tree::text(target, span))
            .collect();
        cx.warn(match target.is_empty() {
            true => format!("group `{name}` is not among those of its subscription now: it refuses new connections"),
            false => format!("group `{name}` is not among those of its subscription now: what goes to it goes where `final` says"),
        });
        cx.open_groups.borrow_mut().insert(name.clone());
        let stand_in = Member {
            key: name,
            key_span: span,
            value: object(vec![member("members", array(target.clone(), span))], span),
        };
        lowered_outbounds.push(group(&cx, stand_in, target)?);
    }
    // What modules ask of the configuration as a whole, now that every entity is decoded.
    let seen = Decodedview {
        natives: cx.natives.borrow(),
        written: cx.written.borrow(),
        supplied: cx.supplied.borrow(),
    };
    cx.decoders.check(&seen).map_err(|found| {
        let error = match found.span {
            Some(span) => Error::at_span(span, found.message),
            None => Error::new(found.message),
        };
        match found.first {
            Some(first) => error.first_at(first),
            None => error,
        }
    })?;
    drop(seen);
    shared_listen(&cx)?;
    for key in ["cache", "reload", "runtime", "admin"] {
        if let Some(entry) = root.take(key) {
            section(&cx, entry)?;
        }
    }
    root.finish("configuration", TOP_LEVEL)?;
    let mut natives = cx.natives.into_inner();
    // Each entity in the order the configuration lists it: the groups come first.
    let mut ordered = |section: &str, names: &[String]| -> Vec<(String, Blocks)> {
        names
            .iter()
            .filter_map(|name| {
                let index = natives
                    .iter()
                    .position(|(known, tag, _)| *known == section && tag == name)?;
                let (_, name, blocks) = natives.remove(index);
                Some((name, blocks))
            })
            .collect()
    };
    let config = ours_api::config::Config {
        inbounds: ordered("inbounds", &inbounds),
        outbounds: ordered("outbounds", &lowered_outbounds),
        endpoints: ordered("endpoints", &lowered_endpoints),
        rule_sets: ordered("rule_sets", &cx.rule_set_order.into_inner()),
        sections: cx.sections.into_inner(),
    };
    Ok(crate::Loaded {
        config,
        origins: cx.origins.into_inner(),
        warnings: cx.warnings.into_inner(),
    })
}

/// Where an inbound listens, as far as two of them can collide.
struct Listening<'a> {
    name: &'a str,
    ip: std::net::IpAddr,
    port: u16,
    tcp: bool,
    udp: bool,
    interface: Option<&'a str>,
    netns: Option<&'a str>,
}

impl Listening<'_> {
    fn of<'a>(name: &'a str, blocks: &'a Blocks) -> Option<Listening<'a>> {
        let kind = blocks.kind()?;
        let Value::Object(members) = blocks.canonical_of(kind)? else {
            return None;
        };
        let field = |key: &str| {
            members
                .iter()
                .find(|member| member.key == key)
                .map(|member| &member.value.value)
        };
        let text = |key: &str| match field(key) {
            Some(Value::String(text)) if !text.is_empty() => Some(text.as_str()),
            _ => None,
        };
        let port = match field("listen_port") {
            Some(Value::Number(number)) => {
                number.as_str().parse().ok().filter(|&port| port != 0)?
            }
            _ => return None,
        };
        let ip = match text("listen") {
            Some(host) => host.parse().ok()?,
            None => std::net::Ipv6Addr::UNSPECIFIED.into(),
        };
        // QUIC inbounds take UDP only; those with both take what their `network` says.
        let (tcp, udp) = match kind {
            "hysteria" | "hysteria2" | "tuic" => (false, true),
            "shadowsocks" | "direct" | "tproxy" => {
                let networks: Vec<&str> = match field("network") {
                    Some(Value::String(network)) => vec![network.as_str()],
                    Some(Value::Array(items)) => items
                        .iter()
                        .filter_map(|item| {
                            if let Value::String(network) = &item.value {
                                Some(network.as_str())
                            } else {
                                None
                            }
                        })
                        .collect(),
                    _ => Vec::new(),
                };
                (
                    networks.is_empty() || networks.contains(&"tcp"),
                    networks.is_empty() || networks.contains(&"udp"),
                )
            }
            _ => (true, false),
        };
        Some(Listening {
            name,
            ip,
            port,
            tcp,
            udp,
            interface: text("bind_interface"),
            netns: text("netns"),
        })
    }

    /// Whether the kernel would give the two sockets the same address: the same port in one
    /// namespace on addresses that overlap, `::` taking IPv4 as well.
    fn collides(&self, other: &Listening) -> bool {
        let overlap = self.ip == other.ip
            || self.ip == std::net::Ipv6Addr::UNSPECIFIED
            || other.ip == std::net::Ipv6Addr::UNSPECIFIED
            || (self.ip.is_ipv4()
                && other.ip.is_ipv4()
                && (self.ip.is_unspecified() || other.ip.is_unspecified()));
        let interfaces = match (self.interface, other.interface) {
            (Some(one), Some(another)) => one == another,
            _ => true,
        };
        self.port == other.port
            && overlap
            && interfaces
            && self.netns == other.netns
            && ((self.tcp && other.tcp) || (self.udp && other.udp))
    }
}

/// Two inbounds on one address: the shards of each share it with `SO_REUSEPORT`, so both would
/// open and split the connections between them.
fn shared_listen(cx: &Context) -> Result<()> {
    let natives = cx.natives.borrow();
    let listening: Vec<Listening> = natives
        .iter()
        .filter(|(section, _, _)| *section == "inbounds")
        .filter_map(|(_, name, blocks)| Listening::of(name, blocks))
        .collect();
    let written = cx.written.borrow();
    let span = |name: &str| {
        let (_, _, node) = written
            .iter()
            .find(|(section, known, _)| *section == "inbounds" && known == name)?;
        let Value::Object(blocks) = &node.value else {
            return Some(node.span);
        };
        let listen = blocks.iter().find_map(|block| match &block.value.value {
            Value::Object(members) => members
                .iter()
                .find(|member| member.key == "listen")
                .map(|member| member.value.span),
            _ => None,
        });
        Some(listen.unwrap_or(node.span))
    };
    for (index, later) in listening.iter().enumerate() {
        if let Some(earlier) = listening[..index]
            .iter()
            .find(|earlier| earlier.collides(later))
        {
            let network = if earlier.tcp && later.tcp {
                "tcp"
            } else {
                "udp"
            };
            let message = format!(
                "inbound `{}` listens on port {} ({network}) as inbound `{}` does",
                later.name, later.port, earlier.name
            );
            let error = match span(later.name) {
                Some(at) => Error::at_span(at, message),
                None => Error::new(message),
            };
            return Err(match span(earlier.name) {
                Some(first) => error.first_at(first),
                None => error,
            });
        }
    }
    Ok(())
}

/// What lowering one part needs to know about the others.
pub struct Context {
    pub decoders: Decoders,
    /// The blocks modules decoded, by section and name of their entity.
    pub natives: RefCell<Vec<(&'static str, String, Blocks)>>,
    /// Each inbound and outbound as it was written, by section and name: where a check that
    /// spans entities points.
    pub written: RefCell<Vec<(&'static str, String, Node)>>,
    /// The inbounds a section's module supplied, by name, with the section.
    pub supplied: RefCell<Vec<(String, String)>>,
    /// The top-level sections their modules decoded.
    pub sections: RefCell<Blocks>,
    pub inbound_names: RefCell<HashSet<String>>,
    /// `outbounds.defaults`, which the entities modules supply inherit too.
    pub defaults: Option<Map>,
    pub names: Names,
    pub rule_sets: HashSet<String>,
    /// The rule-sets in the order they were written.
    pub rule_set_order: RefCell<Vec<String>>,
    pub origins: RefCell<Vec<Origin>>,
    pub warnings: RefCell<Vec<String>>,
    pub open_groups: RefCell<HashSet<String>>,
}

impl Context {
    /// Adds a block to an entity already lowered.
    pub fn add_block(&self, section: &str, name: &str, block: &str, decoded: Decoded) {
        if let Some((_, _, blocks)) = self
            .natives
            .borrow_mut()
            .iter_mut()
            .find(|(s, n, _)| *s == section && n == name)
        {
            blocks.insert(block, decoded);
        }
    }

    pub fn origin(&self, id: String, path: Vec<Segment>, count: usize) {
        self.origins.borrow_mut().push(Origin { id, path, count });
    }

    pub fn warn(&self, warning: String) {
        self.warnings.borrow_mut().push(warning);
    }
}

/// The outbound or group `route.final` names, when it names one.
fn final_target(route: &Node) -> Option<String> {
    let Value::Object(members) = &route.value else {
        return None;
    };
    let Value::Object(choice) = &members
        .iter()
        .find(|member| member.key == "final")?
        .value
        .value
    else {
        return None;
    };
    match choice.as_slice() {
        [only] if matches!(only.key.as_str(), "outbound" | "group") => match &only.value.value {
            Value::String(name) => Some(name.clone()),
            _ => None,
        },
        _ => None,
    }
}

/// The outbounds a section supplied, by name, and its groups, each with its subscription.
type Supplied = (Vec<String>, Vec<(Member, String)>);

/// The outbounds a section stands for, which its module supplies: the servers of subscriptions.
/// Their names are in the section's namespaces, which only groups reach. With them, the groups
/// the section stands for, each with the subscription it comes from.
fn supplied_outbounds(
    cx: &mut Context,
    entry: &Member,
    defaults: Option<&Map>,
) -> Result<Supplied> {
    let offset = entry.key_span.start;
    let decoded = cx
        .decoders
        .decode_section(&entry.key, &entry.value, cx, offset)
        .map_err(|error| located(error, offset))?;
    cx.sections.borrow_mut().insert(&entry.key, decoded);
    let expanded = cx
        .decoders
        .expand(&entry.key, &entry.value, cx)
        .map_err(|error| located(error, offset))?;
    let mut lowered = Vec::new();
    let mut groups = Vec::new();
    for entity in expanded.entities {
        let span = entity.node.span;
        if entity.section == "groups" {
            let subscription = entity
                .namespace
                .clone()
                .unwrap_or_else(|| entity.name.clone());
            match &entity.namespace {
                Some(_) => cx.names.add_supplied(&entity.name, span, Kind::Group)?,
                None => cx.names.add(&entity.name, span, Kind::Group)?,
            }
            groups.push((
                Member {
                    key: entity.name,
                    key_span: span,
                    value: entity.node,
                },
                subscription,
            ));
            continue;
        }
        if let Some(namespace) = &entity.namespace {
            cx.names.add_server(&entity.name, namespace, span)?;
            cx.origin(
                format!("outbound[{}]", entity.name),
                vec![Segment::key(&entry.key), Segment::key(namespace)],
                1,
            );
        }
        lowered.push(outbound(
            cx,
            Member {
                key: entity.name,
                key_span: span,
                value: entity.node,
            },
            defaults,
            true,
        )?);
    }
    Ok((lowered, groups))
}

/// Whether an entity a module supplies would load: lowered and decoded, leaving nothing behind.
pub fn accepts(cx: &Context, entity: &ours_api::config::Entity) -> std::result::Result<(), String> {
    let (natives, written) = (cx.natives.borrow().len(), cx.written.borrow().len());
    let entry = Member {
        key: entity.name.clone(),
        key_span: entity.node.span,
        value: entity.node.clone(),
    };
    let result = match entity.section {
        "outbounds" => outbound(cx, entry, cx.defaults.as_ref(), true).map(drop),
        _ => inbound(cx, entry).map(drop),
    };
    cx.natives.borrow_mut().truncate(natives);
    cx.written.borrow_mut().truncate(written);
    result.map_err(|error| error.message)
}

/// The inbounds and outbounds of the document as a check that spans them sees them.
struct Decodedview<'a> {
    natives: std::cell::Ref<'a, Vec<(&'static str, String, Blocks)>>,
    written: std::cell::Ref<'a, Vec<(&'static str, String, Node)>>,
    supplied: std::cell::Ref<'a, Vec<(String, String)>>,
}

impl ours_api::config::View for Decodedview<'_> {
    fn entities(&self) -> Vec<ours_api::config::Seen<'_>> {
        self.natives
            .iter()
            .filter(|(section, _, _)| matches!(*section, "inbounds" | "outbounds"))
            .map(|(section, name, blocks)| ours_api::config::Seen {
                section,
                name,
                blocks,
                supplied: self
                    .supplied
                    .iter()
                    .find(|(inbound, _)| *section == "inbounds" && inbound == name)
                    .map(|(_, by)| by.as_str()),
            })
            .collect()
    }

    fn written(
        &self,
        section: &str,
        name: &str,
        path: &[&str],
    ) -> Option<(ours_json::Span, ours_json::Span)> {
        let (_, _, node) = self
            .written
            .iter()
            .find(|(s, n, _)| *s == section && n == name)?;
        let mut at = (node.span, node.span);
        let mut node = node;
        for key in path {
            let Value::Object(members) = &node.value else {
                return None;
            };
            let member = members.iter().find(|member| member.key == *key)?;
            at = (member.key_span, member.value.span);
            node = &member.value;
        }
        Some(at)
    }
}

fn names(outbounds: Option<&Map>, groups: Option<&Map>, endpoints: Option<&Map>) -> Result<Names> {
    let mut names = Names::default();
    // An endpoint is routed to as an outbound is.
    for (map, kind) in [
        (outbounds, Kind::Outbound),
        (groups, Kind::Group),
        (endpoints, Kind::Outbound),
    ] {
        let Some(map) = map else { continue };
        for entry in map.entries() {
            if entry.key == DEFAULTS {
                if kind == Kind::Group {
                    return Err(Error::at_span(
                        entry.key_span,
                        "`defaults` is reserved for outbounds",
                    ));
                }
                continue;
            }
            names.add(&entry.key, entry.key_span, kind)?;
        }
    }
    Ok(names)
}

/// A top-level section, decoded by the module that owns it.
pub fn section(cx: &Context, entry: Member) -> Result<()> {
    let offset = entry.key_span.start;
    let decoded = cx
        .decoders
        .decode_section(&entry.key, &entry.value, cx, offset)
        .map_err(|error| located(error, offset))?;
    cx.sections.borrow_mut().insert(&entry.key, decoded);
    Ok(())
}

/// A section of entities by name. Another configuration format lists them, each with its `type`
/// and `tag`: a list is told apart from a mere mistake.
fn entities(node: Node, what: &str) -> Result<Map> {
    if matches!(node.value, Value::Array(_)) {
        return Err(Error::at_span(
            node.span,
            format!(
                "{what}: expected a mapping of names, not a list: each is written under its name, as `{what}: {{proxy: {{vless: …}}}}`, not listed with `type` and `tag` as another configuration format does; see {}",
                crate::MIGRATION
            ),
        ));
    }
    Map::new(node, what)
}

/// `type` and `tag` of another configuration format, written in an entity or its protocol block.
fn foreign_entity_key(members: &[Member], entry: &Member, what: &str) -> Result<()> {
    let Some(member) = members
        .iter()
        .find(|member| member.key == "type" || member.key == "tag")
    else {
        return Ok(());
    };
    let instead = match member.key.as_str() {
        "type" => {
            let protocol = if let Value::String(protocol) = &member.value.value {
                protocol.as_str()
            } else {
                "vless"
            };
            format!(
                "the protocol is the key of its block, as `{}: {{{protocol}: …}}`",
                entry.key
            )
        }
        _ => format!(
            "the name is the key the {what} is written under, `{}`",
            entry.key
        ),
    };
    Err(Error::at_span(
        member.key_span,
        format!(
            "`{}` is a field of another configuration format: {instead}; see {}",
            member.key,
            crate::MIGRATION
        ),
    ))
}

/// The protocol block of an inbound or outbound, and its other blocks.
fn split_entity(entry: &Member, mut map: Map, what: &str) -> Result<(Member, Map)> {
    foreign_entity_key(map.entries(), entry, what)?;
    let protocols: Vec<String> = map
        .keys()
        .filter(|key| !ENTITY_BLOCKS.contains(key))
        .map(str::to_string)
        .collect();
    match protocols.as_slice() {
        [protocol] => {
            let mut protocol = map.take(protocol).expect("listed key");
            if let Value::Object(members) = &protocol.value.value
                && let Some(tag) = members.iter().find(|member| member.key == "tag")
            {
                foreign_entity_key(std::slice::from_ref(tag), entry, what)?;
            }
            if let Some(block) = map
                .entries()
                .iter()
                .find(|member| PROTOCOL_BLOCKS.contains(&member.key.as_str()))
            {
                return Err(Error::at_span(
                    block.key_span,
                    format!(
                        "`{}` belongs inside the `{}` block",
                        block.key, protocol.key
                    ),
                ));
            }
            // The blocks only some protocols take are written inside the protocol's block.
            if let Value::Object(members) = &mut protocol.value.value {
                let (blocks, own): (Vec<Member>, Vec<Member>) = std::mem::take(members)
                    .into_iter()
                    .partition(|member| PROTOCOL_BLOCKS.contains(&member.key.as_str()));
                *members = own;
                blocks.into_iter().for_each(|block| map.push(block));
            }
            Ok((protocol, map))
        }
        [] => Err(Error::at_span(
            entry.key_span,
            format!("{what} `{}`: no protocol block", entry.key),
        )),
        [first, second, ..] => Err(Error::at_span(
            entry.key_span,
            format!(
                "{what} `{}`: one protocol block expected, found `{first}` and `{second}`",
                entry.key
            ),
        )),
    }
}

/// Socket options of an inbound, the same for every protocol, are its `listener` block; they
/// reach the protocol's option type, which carries sing-box's listen options, as its members.
fn listener(protocol: &mut Member, block: Option<Member>) -> Result<()> {
    const SING_BOX: &[&str] = &[
        "bind_interface",
        "routing_mark",
        "tcp_fast_open",
        "tcp_multi_path",
        "tcp_congestion",
        "disable_tcp_keep_alive",
        "tcp_keep_alive",
        "tcp_keep_alive_interval",
        "udp_timeout",
        "udp_fragment",
        "keep_alive",
        "handshake_timeout",
        "max_handshakes",
    ];
    if let Value::Object(members) = &protocol.value.value
        && let Some(member) = members.iter().find(|member| {
            ours_config::LISTENER.contains(&member.key.as_str())
                || SING_BOX.contains(&member.key.as_str())
        })
    {
        return Err(Error::at_span(
            member.key_span,
            format!("`{}` belongs in the inbound's `listener` block", member.key),
        ));
    }
    let Some(block) = block else { return Ok(()) };
    let options = ours_config::listener_block(&block.value)
        .map_err(|error| located(error, block.key_span.start))?;
    match &mut protocol.value.value {
        Value::Object(members) => members.extend(options),
        Value::Null => protocol.value.value = Value::Object(options),
        _ => {}
    }
    Ok(())
}

/// The protocol block of an entity, decoded by its module.
fn protocol_block(cx: &Context, section: &str, protocol: &Member) -> Result<Decoded> {
    let start = protocol.key_span.start;
    cx.decoders
        .decode_protocol(section, &protocol.key, &protocol.value, start)
        .map_err(|error| located(error, start))
}

/// The `reload` block of an entity: what a reload does to its connections, read by the kernel.
fn policy(cx: &Context, side: &str, reload: Member) -> Result<Decoded> {
    let offset = reload.value.span.start;
    cx.decoders
        .decode_side("reload", side, &reload.value, offset)
        .map_err(|error| located(error, offset))
}

/// An entity the loader adds itself: an inbound for `dns.listen`, the outbound `final: block` is.
pub fn synthetic(
    cx: &Context,
    section: &'static str,
    name: &str,
    kind: &str,
    fields: Vec<Member>,
    span: ours_json::Span,
) -> Result<String> {
    let protocol = Member {
        key: kind.to_string(),
        key_span: span,
        value: object(fields, span),
    };
    let decoded = protocol_block(cx, section, &protocol)?;
    cx.natives
        .borrow_mut()
        .push((section, name.to_string(), Blocks::of(kind, decoded)));
    Ok(name.to_string())
}

fn inbound(cx: &Context, entry: Member) -> Result<String> {
    let map = Map::new(entry.value.clone(), &entry.key)?;
    let (mut protocol, mut blocks) = split_entity(&entry, map, "inbound")?;
    let kind = protocol.key.clone();
    cx.written
        .borrow_mut()
        .push(("inbounds", entry.key.clone(), entry.value.clone()));
    listener(&mut protocol, blocks.take("listener"))?;
    let decoded = protocol_block(cx, "inbounds", &protocol)?;
    let mut native = Blocks::of(&kind, decoded);
    if let Some(tls) = blocks.take("tls") {
        native.insert("tls", taken(cx, "inbounds", &entry.key, &kind, tls, false)?);
    }
    if let Some(transport) = blocks.take("transport") {
        native.insert(
            "transport",
            taken(cx, "inbounds", &entry.key, &kind, transport, true)?,
        );
    }
    if let Some(mux) = blocks.take("mux") {
        native.insert("mux", taken(cx, "inbounds", &entry.key, &kind, mux, false)?);
    }
    if let Some(reload) = blocks.take("reload") {
        native.insert("reload", policy(cx, "inbound", reload)?);
    }
    cx.natives
        .borrow_mut()
        .push(("inbounds", entry.key.clone(), native));
    if let Some(dial) = blocks.take("dial") {
        return Err(Error::at_span(
            dial.key_span,
            "inbound: no `dial` block; its socket options are the `listener` block",
        ));
    }
    blocks.finish("inbound", ENTITY_BLOCKS)?;
    Ok(entry.key)
}

/// An endpoint: an outbound and an inbound of one name. It takes the outbound's `dial` block for
/// the socket it reaches its peers with.
fn endpoint(cx: &Context, entry: Member) -> Result<String> {
    cx.written
        .borrow_mut()
        .push(("endpoints", entry.key.clone(), entry.value.clone()));
    let map = Map::new(entry.value.clone(), &entry.key)?;
    let (protocol, mut blocks) = split_entity(&entry, map, "endpoint")?;
    let kind = protocol.key.clone();
    let decoded = protocol_block(cx, "endpoints", &protocol)?;
    let mut native = Blocks::of(&kind, decoded);
    if let Some(dial) = blocks.take("dial") {
        if !cx.decoders.takes("endpoints", &kind, "dial") {
            return Err(Error::at_span(
                dial.key_span,
                format!("endpoint `{}`: `{kind}` takes no `dial` block", entry.key),
            ));
        }
        for field in Map::new(dial.value.clone(), "dial")?.drain() {
            if field.key == "detour" {
                cx.names.any(&field.value, "detour")?;
            }
        }
        let offset = dial.key_span.start;
        let value = if matches!(dial.value.value, Value::Null) {
            object(Vec::new(), dial.value.span)
        } else {
            dial.value
        };
        native.insert(
            "dial",
            cx.decoders
                .decode_side("dial", "outbound", &value, offset)
                .map_err(|error| located(error, offset))?,
        );
    }
    if let Some(reload) = blocks.take("reload") {
        native.insert("reload", policy(cx, "outbound", reload)?);
    }
    for block in ["tls", "transport", "mux", "listener"] {
        if let Some(member) = blocks.take(block) {
            return Err(Error::at_span(
                member.key_span,
                format!(
                    "endpoint `{}`: `{kind}` takes no `{block}` block",
                    entry.key
                ),
            ));
        }
    }
    cx.natives
        .borrow_mut()
        .push(("endpoints", entry.key.clone(), native));
    blocks.finish("endpoint", ENTITY_BLOCKS)?;
    Ok(entry.key)
}

/// `defaults` under an outbound's own values, field by field: `dial` reaches every outbound,
/// the other blocks only the outbounds that have them, inside their protocol block.
fn merge(own: Node, defaults: &Node, top: bool) -> Node {
    let Value::Object(inherited) = &defaults.value else {
        return own;
    };
    let span = own.span;
    let mut members = match own.value {
        Value::Object(members) => members,
        Value::Null => Vec::new(),
        value => return Node { value, span },
    };
    for default in inherited {
        if top && PROTOCOL_BLOCKS.contains(&default.key.as_str()) {
            for protocol in members
                .iter_mut()
                .filter(|member| !ENTITY_BLOCKS.contains(&member.key.as_str()))
            {
                if let Value::Object(blocks) = &mut protocol.value.value
                    && let Some(existing) = blocks.iter_mut().find(|block| block.key == default.key)
                {
                    let value = std::mem::replace(&mut existing.value, Node::new(Value::Null));
                    existing.value = merge(value, &default.value, false);
                }
            }
            continue;
        }
        match members.iter_mut().find(|member| member.key == default.key) {
            Some(existing) => {
                if matches!(existing.value.value, Value::Object(_) | Value::Null) {
                    let value = std::mem::replace(&mut existing.value, Node::new(Value::Null));
                    existing.value = merge(value, &default.value, false);
                }
            }
            None if !top || default.key == "dial" => members.push(default.clone()),
            None => {}
        }
    }
    object(members, span)
}

/// An outbound; `server` for a subscription's, whose `dial.detour` the loader wrote itself.
fn outbound(cx: &Context, entry: Member, defaults: Option<&Map>, server: bool) -> Result<String> {
    let mut value = entry.value.clone();
    if let Some(defaults) = defaults {
        if matches!(value.value, Value::Null) {
            value = object(Vec::new(), value.span);
        }
        value = merge(value, &defaults.clone().into_node(), true);
    }
    cx.written
        .borrow_mut()
        .push(("outbounds", entry.key.clone(), value.clone()));
    let map = Map::new(value, &entry.key)?;
    let (protocol, mut blocks) = split_entity(&entry, map, "outbound")?;
    let kind = protocol.key.clone();
    if kind == "block" {
        return Err(Error::at_span(
            protocol.key_span,
            "there is no `block` outbound: refuse with the route action `to: block`",
        ));
    }
    if kind == GROUP {
        return Err(Error::at_span(
            protocol.key_span,
            "there is no `group` outbound: define a group under `groups`",
        ));
    }
    let detoured = blocks.entries().iter().any(|block| {
        block.key == "dial" && matches!(&block.value.value, Value::Object(fields) if fields.iter().any(|field| field.key == "detour"))
    });
    let decoded =
        ours_config::with_detour(detoured, || protocol_block(cx, "outbounds", &protocol))?;
    let mut native = Blocks::of(&kind, decoded);
    if let Some(dial) = blocks.take("dial") {
        for field in Map::new(dial.value.clone(), "dial")?.drain() {
            if field.key == "detour" && !server {
                cx.names.any(&field.value, "detour")?;
            }
        }
        native.insert(
            "dial",
            taken(cx, "outbounds", &entry.key, &kind, dial, false)?,
        );
    }
    if let Some(tls) = blocks.take("tls") {
        native.insert(
            "tls",
            taken(cx, "outbounds", &entry.key, &kind, tls, false)?,
        );
    }
    if let Some(transport) = blocks.take("transport") {
        native.insert(
            "transport",
            taken(cx, "outbounds", &entry.key, &kind, transport, true)?,
        );
    }
    if let Some(mux) = blocks.take("mux") {
        native.insert("mux", taken(cx, "outbounds", &entry.key, &kind, mux, true)?);
    }
    if let Some(reload) = blocks.take("reload") {
        native.insert("reload", policy(cx, "outbound", reload)?);
    }
    cx.natives
        .borrow_mut()
        .push(("outbounds", entry.key.clone(), native));
    blocks.finish("outbound", ENTITY_BLOCKS)?;
    Ok(entry.key)
}

/// A block of entity `name`, a `kind` of `section`, decoded by the module of its variant if the
/// type takes it.
fn taken(
    cx: &Context,
    section: &str,
    name: &str,
    kind: &str,
    block: Member,
    variants: bool,
) -> Result<Decoded> {
    if !cx.decoders.takes(section, kind, &block.key) {
        let what = section.trim_end_matches('s');
        return Err(Error::at_span(
            block.key_span,
            format!("{what} `{name}`: `{kind}` takes no `{}` block", block.key),
        ));
    }
    if variants {
        return variant_block(cx, &block.key, block.value);
    }
    let value = if matches!(block.value.value, Value::Null) {
        object(Vec::new(), block.value.span)
    } else {
        block.value
    };
    cx.decoders
        .decode_side(
            &block.key,
            section.trim_end_matches('s'),
            &value,
            block.key_span.start,
        )
        .map_err(|error| located(error, block.key_span.start))
}

pub fn located(error: ours_codec::Error, fallback: usize) -> Error {
    let message = &error.message;
    // Placed at the block's key, the error still names the member inside it.
    let message = match (error.offset, error.path.is_empty()) {
        (None, false) => format!("{}: {message}", error.path),
        _ => message.to_string(),
    };
    let offset = error.offset.unwrap_or(fallback);
    Error::at_span(ours_json::Span::new(offset, offset), message)
}

/// A block chosen by its key, `transport: { ws: ... }`, decoded by the module of that variant.
fn variant_block(cx: &Context, block: &str, node: Node) -> Result<Decoded> {
    let (variant, _) = single(node, block)?;
    if let Value::Object(fields) = &variant.value.value
        && let Some(field) = fields.iter().find(|field| field.key == "type")
    {
        return Err(Error::at_span(
            field.key_span,
            format!("{block}: the kind is the key, no `type`"),
        ));
    }
    let value = if matches!(variant.value.value, Value::Null) {
        object(Vec::new(), variant.value.span)
    } else {
        variant.value
    };
    let mut decoded = cx
        .decoders
        .decode(block, &variant.key, &value, variant.key_span.start)
        .map_err(|error| located(error, variant.key_span.start))?;
    decoded.canonical = Value::Object(vec![Member::new(
        &variant.key,
        std::mem::replace(&mut decoded.canonical, Value::Null),
    )]);
    Ok(decoded)
}

/// Members of each group, in the order of `groups`; checks that no group contains itself.
/// `members` is a list of names and `match: <pattern>` items, or one `match` alone. A name or a
/// pattern in a subscription's namespace may select nothing now, which is a warning.
fn group_members(cx: &Context, groups: &mut Map) -> Result<Vec<Vec<Node>>> {
    let entries = groups.drain();
    let mut all = Vec::new();
    for entry in &entries {
        let mut fields = Map::new(entry.value.clone(), &entry.key)?;
        let Some(members) = fields.take("members") else {
            return Err(Error::at_span(
                entry.key_span,
                format!("group `{}`: no `members`", entry.key),
            ));
        };
        let items = match &members.value.value {
            Value::Object(_) => vec![members.value.clone()],
            _ => tree::list(members.value.clone(), "members")?,
        };
        let mut selected: Vec<Node> = Vec::new();
        for item in items {
            let names = match &item.value {
                Value::Object(_) => {
                    let mut pattern = Map::new(item.clone(), "members")?;
                    let Some(glob) = pattern.take_value("match") else {
                        return Err(Error::at_span(
                            item.span,
                            "members: names and `match: <pattern>` items",
                        ));
                    };
                    pattern.finish("members", &["match"])?;
                    let text = string(&glob, "match")?;
                    let (names, warning) = cx.names.select_soft(&text, glob.span)?;
                    if text.contains(tree::SUBSCRIPTION_SEPARATOR) {
                        cx.open_groups.borrow_mut().insert(entry.key.clone());
                    }
                    if let Some(warning) = warning {
                        cx.warn(format!("group `{}`: {warning}", entry.key));
                    }
                    names
                        .into_iter()
                        .filter(|name| *name != entry.key)
                        .map(|name| (name, glob.span))
                        .collect::<Vec<_>>()
                }
                _ => {
                    let name = string(&item, "members")?;
                    if cx.names.in_subscription(&name) {
                        cx.open_groups.borrow_mut().insert(entry.key.clone());
                        let (names, warning) = cx.names.select_soft(&name, item.span)?;
                        if let Some(warning) = warning {
                            cx.warn(format!("group `{}`: {warning}", entry.key));
                        }
                        names.into_iter().map(|name| (name, item.span)).collect()
                    } else {
                        vec![(cx.names.any(&item, "members")?, item.span)]
                    }
                }
            };
            for (name, span) in names {
                if !selected
                    .iter()
                    .any(|node| matches!(&node.value, Value::String(other) if *other == name))
                {
                    selected.push(tree::text(&name, span));
                }
            }
        }
        if selected.is_empty() && cx.open_groups.borrow().contains(&entry.key) {
            cx.warn(format!(
                "group `{}` is empty: it refuses new connections",
                entry.key
            ));
        }
        all.push(selected);
    }
    let names: Vec<String> = entries.iter().map(|entry| entry.key.clone()).collect();
    for (index, entry) in entries.iter().enumerate() {
        let mut stack = vec![index];
        if let Some(cycle) = find_cycle(&names, &all, &mut stack) {
            return Err(Error::at_span(
                entry.key_span,
                format!(
                    "group `{}` contains itself: {}",
                    entry.key,
                    cycle.join(" -> ")
                ),
            ));
        }
    }
    for entry in entries {
        groups.push(entry);
    }
    Ok(all)
}

fn find_cycle(
    names: &[String],
    members: &[Vec<Node>],
    stack: &mut Vec<usize>,
) -> Option<Vec<String>> {
    let current = *stack.last()?;
    for member in &members[current] {
        let Value::String(name) = &member.value else {
            continue;
        };
        let Some(next) = names.iter().position(|group| group == name) else {
            continue;
        };
        if next == stack[0] {
            let mut cycle: Vec<String> = stack.iter().map(|&index| names[index].clone()).collect();
            cycle.push(names[next].clone());
            return Some(cycle);
        }
        if stack.contains(&next) {
            continue;
        }
        stack.push(next);
        if let Some(cycle) = find_cycle(names, members, stack) {
            return Some(cycle);
        }
        stack.pop();
    }
    None
}

/// A group: its members resolved to the names they select now, the rest read by its module.
fn group(cx: &Context, entry: Member, selected: Vec<Node>) -> Result<String> {
    let mut fields = Map::new(entry.value.clone(), &entry.key)?;
    let members_member = fields.take("members").expect("checked in group_members");
    let reload = fields.take("reload");
    let mut native = vec![Member {
        value: array(selected.clone(), members_member.value.span),
        ..members_member
    }];
    if let Some(field) = fields.take("allow_empty") {
        return Err(Error::at_span(
            field.key_span,
            "unknown field \"allow_empty\"",
        ));
    }
    if let Some(rank) = fields.take("rank") {
        native.push(Member {
            value: chosen_by_default(cx, &entry.key, rank.value.clone(), &selected)?,
            ..rank
        });
    }
    native.extend(fields.drain());
    // A group whose members come from subscriptions may have none now.
    if cx.open_groups.borrow().contains(&entry.key) {
        native.push(member(
            "allow_empty",
            Node {
                value: Value::Bool(true),
                span: entry.key_span,
            },
        ));
    }
    let protocol = Member {
        key: GROUP.to_string(),
        value: object(native, entry.value.span),
        ..entry.clone()
    };
    let mut blocks = Blocks::of(GROUP, protocol_block(cx, "outbounds", &protocol)?);
    if let Some(reload) = reload {
        blocks.insert("reload", policy(cx, "outbound", reload)?);
    }
    cx.natives
        .borrow_mut()
        .push(("outbounds", entry.key.clone(), blocks));
    Ok(entry.key)
}

/// `rank: {manual: {default: <name>}}` with the name checked: a server of a subscription that is
/// not a member now is no default, and the first member is.
fn chosen_by_default(cx: &Context, group: &str, rank: Node, selected: &[Node]) -> Result<Node> {
    let Value::Object(kinds) = &rank.value else {
        return Ok(rank);
    };
    let [kind] = kinds.as_slice() else {
        return Ok(rank);
    };
    if kind.key != "manual" || !matches!(kind.value.value, Value::Object(_)) {
        return Ok(rank);
    }
    let mut manual = Map::new(kind.value.clone(), "manual")?;
    let Some(default) = manual.take("default") else {
        return Ok(rank);
    };
    let name = string(&default.value, "default")?;
    if !cx.names.in_subscription(&name) {
        cx.names.any(&default.value, "default")?;
        return Ok(rank);
    }
    if selected
        .iter()
        .any(|node| matches!(&node.value, Value::String(member) if *member == name))
    {
        return Ok(rank);
    }
    cx.warn(format!(
        "group `{group}`: default `{name}` is not a member now, the first member is"
    ));
    Ok(object(
        vec![Member {
            value: manual.into_node(),
            ..kind.clone()
        }],
        rank.span,
    ))
}
