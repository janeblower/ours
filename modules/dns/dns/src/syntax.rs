//! The `dns` section as the native configuration writes it: upstreams by name, their bootstrap,
//! the fakeip pool and the rules, read into the nodes the option types decode.

use std::collections::HashMap;
use std::net::IpAddr;

use ours_api::config::Scope;
use ours_codec::Result;
use ours_config::{self as config, error};
use ours_dns_types::options::{
    DNSFakeIPActionOptions, DNSRule, DNSRuleAction, RejectActionOptions, SkipFilter,
};
use ours_json::{Member, Node, Span, Value};

const UPSTREAM_KINDS: &[&str] = &[
    "udp", "tcp", "dot", "https", "quic", "h3", "local", "hosts", "mdns",
];

/// Kinds whose value is the server address.
const ADDRESSED_KINDS: &[&str] = &["udp", "tcp", "dot", "https", "quic", "h3"];

const PATTERN_CHARS: &[char] = &['*', '?', '[', ']', '{', '}'];

/// How an upstream's server is given, for bootstrap checks.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Host {
    /// An IP address, or the system resolver.
    Address,
    Name,
    /// No server: `hosts`, `mdns`.
    None,
}

struct Upstreams {
    hosts: HashMap<String, Host>,
}

impl Upstreams {
    fn check(&self, node: &Node, what: &str) -> Result<String> {
        let name = config::string(node, what)?;
        if self.hosts.contains_key(&name) {
            Ok(name)
        } else {
            Err(error(node.span, format!("{what}: no upstream `{name}`")))
        }
    }
}

fn member(key: &str, value: Node) -> Member {
    Member {
        key: key.to_string(),
        key_span: value.span,
        value,
    }
}

fn text(value: &str, span: Span) -> Node {
    Node {
        value: Value::String(value.to_string()),
        span,
    }
}

fn object(members: Vec<Member>, span: Span) -> Node {
    Node {
        value: Value::Object(members),
        span,
    }
}

fn array(items: Vec<Node>, span: Span) -> Node {
    Node {
        value: Value::Array(items),
        span,
    }
}

fn renamed(member: Member, key: &str) -> Member {
    Member {
        key: key.to_string(),
        ..member
    }
}

/// Adds `member` to the server's `dial` block.
fn push_dial(server: &mut Node, member: Member) {
    let Value::Object(members) = &mut server.value else {
        return;
    };
    if !members.iter().any(|written| written.key == "dial") {
        members.push(self::member("dial", object(Vec::new(), member.key_span)));
    }
    if let Some(Member {
        value: Node {
            value: Value::Object(dial),
            ..
        },
        ..
    }) = members.iter_mut().find(|written| written.key == "dial")
    {
        dial.push(member);
    }
}

/// The `dns` section as this module's value, with the resolvers it gives the outbounds.
pub fn section(node: &Node, scope: &dyn Scope) -> Result<ours_api::config::Decoded> {
    let (parts, rules, written, skip_filter) = parts(node, scope)?;
    let mut parts = config::members(&parts, "dns")?;
    let dns = config::take(&mut parts, "dns").map(|member| member.value);
    let resolver = |name: &str, node: &Node| -> Result<ours_api::config::Given> {
        let decoded =
            ours_api::config::Decoded::of::<ours_config::options::DomainResolveOptions>(node)?;
        Ok(match name {
            "" => ours_api::config::Given {
                section: "route",
                name: String::new(),
                block: "default_domain_resolver",
                decoded,
            },
            name => ours_api::config::Given {
                section: "outbounds",
                name: name.to_string(),
                block: "domain_resolver",
                decoded,
            },
        })
    };
    let mut gives = Vec::new();
    if let Some(resolvers) = config::take(&mut parts, "resolvers") {
        for entry in config::members(&resolvers.value, "resolvers")? {
            gives.push(resolver(&entry.key, &entry.value)?);
        }
    }
    if let Some(default) = config::take(&mut parts, "default_resolver") {
        gives.push(resolver("", &default.value)?);
    }
    let mut options: ours_dns_types::options::DNSOptions = ours_codec::decode_new(
        &dns.unwrap_or_else(|| Node::new(Value::Null)),
        &mut strict(),
    )?;
    options.raw.rules = rules;
    options.skip_filter = skip_filter;
    let mut decoded = ours_api::config::Decoded::new(options);
    decoded.written = written;
    decoded.gives = gives;
    if let Some(dns) = decoded
        .value
        .downcast_ref::<ours_dns_types::options::DNSOptions>()
    {
        decoded.parts = components(dns);
    }
    Ok(decoded)
}

fn strict() -> ours_codec::Cx {
    let mut cx = ours_codec::Cx::new();
    cx.exact_names = true;
    cx
}

/// Reads the members of a block into the fields of `target`, by their exact names.
fn read<T: ours_codec::Fields>(target: &mut T, members: Vec<Member>, span: Span) -> Result<()> {
    ours_codec::decode_struct(
        target,
        &Node {
            value: Value::Object(members),
            span,
        },
        &mut strict(),
    )
}

/// What a reload tells apart in the section: each server, and the rest of it as the DNS router.
pub fn components(dns: &ours_dns_types::options::DNSOptions) -> Vec<ours_api::config::Part> {
    use ours_dns_types::options::DNSTransportOptions;
    let mut parts = Vec::new();
    let tag = |index: usize| ours_api::component::effective_tag(&dns.raw.servers[index].tag, index);
    for (index, server) in dns.raw.servers.iter().enumerate() {
        let mut part =
            ours_api::config::Part::of(ours_api::ComponentKind::DnsServer, tag(index), server);
        // `neighbor_domain` answers from the route's lease files, which a reload may change.
        if let Some(DNSTransportOptions::Local(local)) = &server.options
            && !local.neighbor_domain.is_empty()
        {
            part.reads.push(("route", "dhcp_lease_files"));
        }
        parts.push(part);
    }
    let mut router = dns.clone();
    router.raw.servers.clear();
    let mut part = ours_api::config::Part::of(ours_api::ComponentKind::Dns, "", &router);
    if !dns.skip_filter.is_empty() {
        part.cold = Value::Array(vec![
            Node::new(std::mem::replace(&mut part.cold, Value::Null)),
            Node::new(dns.skip_filter.encode()),
        ]);
    }
    // With no `final` the router answers by the first server.
    if dns.raw.r#final.is_empty() && !dns.raw.servers.is_empty() {
        part.references.push(ours_codec::Reference {
            kind: ours_codec::RefKind::DnsServer,
            tag: tag(0),
        });
    }
    parts.push(part);
    parts
}

/// The section in four parts: `dns` as the option types have it, without the rules; `listen`,
/// the addresses to answer on; `resolvers`, what each outbound named by a leading rule resolves
/// its server with; `default_resolver`, the same for every other outbound. Beside them the
/// rules, each with the position of the first item it was written as.
fn parts(node: &Node, scope: &dyn Scope) -> Result<(Node, Vec<DNSRule>, Vec<Span>, SkipFilter)> {
    let span = node.span;
    let mut dns = config::members(node, "dns")?;
    let listen = match config::take(&mut dns, "listen") {
        Some(listen) => {
            let items = match &listen.value.value {
                Value::Array(items) => items.clone(),
                _ => vec![listen.value],
            };
            for item in &items {
                config::address(item, "listen")?
                    .1
                    .ok_or_else(|| error(item.span, "listen: a port is needed"))?;
            }
            items
        }
        None => Vec::new(),
    };
    if let Some(member) = config::take(&mut dns, "servers") {
        return Err(error(
            member.key_span,
            "dns: servers are `upstreams`, a map by name",
        ));
    }
    for (key, native) in [
        ("cache_capacity", "`cache.capacity`"),
        ("disable_cache", "`cache.disabled`"),
        ("disable_expire", "`cache.disable_expire`"),
        ("optimistic", "`cache.optimistic`"),
        (
            "independent_cache",
            "always on: each upstream has a cache of its own",
        ),
    ] {
        if let Some(member) = dns.iter().find(|member| member.key == key) {
            return Err(error(member.key_span, format!("dns: `{key}` is {native}")));
        }
    }

    let bootstrap_default = config::take(&mut dns, "bootstrap");
    let mut servers = Vec::new();
    let mut upstreams = Upstreams {
        hosts: HashMap::new(),
    };
    let mut pending_bootstraps: Vec<(usize, Member)> = Vec::new();
    let mut named: Vec<(usize, Span, String)> = Vec::new();
    let mut skip_filter = SkipFilter::default();
    if let Some(entry) = config::take(&mut dns, "upstreams") {
        for item in config::members(&entry.value, "upstreams")? {
            let (server, host, bootstrap, skip) = upstream(scope, &item)?;
            if skip {
                skip_filter.upstreams.push(item.key.clone());
            }
            if let Some(bootstrap) = bootstrap {
                pending_bootstraps.push((servers.len(), bootstrap));
            } else if host == Host::Name {
                named.push((servers.len(), item.key_span, item.key.clone()));
            }
            upstreams.hosts.insert(item.key, host);
            servers.push(server);
        }
    }
    // A bootstrap is an upstream's name, or `upstream:` with lookup options beside it.
    let bootstrap_resolver = |node: &Node| -> Result<Node> {
        let (target, options) = match &node.value {
            Value::Object(_) => {
                let mut map = config::members(node, "bootstrap")?;
                config::cache(&mut map)?;
                let Some(upstream) = config::take(&mut map, "upstream") else {
                    return Err(error(
                        node.span,
                        "bootstrap: an upstream's name, or `upstream:` with lookup options",
                    ));
                };
                (upstream.value, map)
            }
            _ => (node.clone(), Vec::new()),
        };
        let name = upstreams.check(&target, "bootstrap")?;
        if upstreams.hosts[&name] != Host::Address {
            return Err(error(
                target.span,
                format!("bootstrap `{name}` must be given by IP address or be `local`"),
            ));
        }
        if options.is_empty() {
            return Ok(text(&name, target.span));
        }
        let mut members = vec![member("server", text(&name, target.span))];
        members.extend(options);
        Ok(object(members, node.span))
    };
    for (index, bootstrap) in pending_bootstraps {
        let resolver = bootstrap_resolver(&bootstrap.value)?;
        push_dial(
            &mut servers[index],
            Member {
                key: "domain_resolver".to_string(),
                value: resolver,
                ..bootstrap
            },
        );
    }
    if let Some(default) = &bootstrap_default {
        let resolver = bootstrap_resolver(&default.value)?;
        for (index, _, _) in &named {
            push_dial(
                &mut servers[*index],
                Member {
                    key: "domain_resolver".to_string(),
                    value: resolver.clone(),
                    ..default.clone()
                },
            );
        }
    } else if let Some((_, key_span, name)) = named.first() {
        return Err(error(
            *key_span,
            format!("upstream `{name}` is given by name, but no `bootstrap` resolves it"),
        ));
    }

    let mut fakeip_tag = None;
    if let Some(pool) = config::take(&mut dns, "fakeip") {
        let mut tag = "fakeip".to_string();
        while upstreams.hosts.contains_key(&tag) {
            tag.push('_');
        }
        let mut members = vec![
            member("type", text("fakeip", pool.key_span)),
            member("tag", text(&tag, pool.key_span)),
        ];
        let mut fields = config::members(&pool.value, "fakeip")?;
        for (from, to) in [("inet4", "inet4_range"), ("inet6", "inet6_range")] {
            if let Some(field) = config::take(&mut fields, from) {
                members.push(renamed(field, to));
            }
        }
        config::finish(&fields, "fakeip", &["inet4", "inet6"])?;
        servers.push(object(members, pool.key_span));
        fakeip_tag = Some(tag);
    }

    let mut out: Vec<Member> = Vec::new();
    let mut rules = Vec::new();
    let mut written = Vec::new();
    let mut resolvers = Vec::new();
    let mut default_resolver = None;
    if let Some(entry) = config::take(&mut dns, "rules") {
        let items = config::list(&entry.value, "rules")?;
        let mut index = resolver_prefix(
            scope,
            &upstreams,
            &items,
            &mut resolvers,
            &mut default_resolver,
        )?;
        while index < items.len() {
            let fused = items
                .get(index + 1)
                .and_then(|next| config::fuse_options(&items[index], next));
            let ((rule, skip), taken) = match fused {
                Some((options, rule)) => (
                    dns_rule(
                        scope,
                        &upstreams,
                        fakeip_tag.as_deref(),
                        &rule,
                        Some(options),
                    )?,
                    2,
                ),
                None => (
                    dns_rule(
                        scope,
                        &upstreams,
                        fakeip_tag.as_deref(),
                        &items[index],
                        None,
                    )?,
                    1,
                ),
            };
            if skip {
                skip_filter.rules.push(rules.len());
            }
            written.push(items[index].span);
            rules.push(rule);
            index += taken;
        }
    }
    if !servers.is_empty() {
        out.push(member("servers", array(servers, span)));
    }
    match config::take(&mut dns, "final") {
        Some(entry) => {
            let choice = config::single(&entry.value, "final")?;
            if choice.key != "upstream" {
                return Err(error(choice.key_span, "final: expected `upstream: <name>`"));
            }
            let name = upstreams.check(&choice.value, "upstream")?;
            out.push(Member {
                value: text(&name, choice.value.span),
                ..entry
            });
        }
        None if !upstreams.hosts.is_empty() => return Err(error(span, "dns: `final` is required")),
        None => {}
    }
    out.push(member(
        "independent_cache",
        Node {
            value: Value::Bool(true),
            span,
        },
    ));
    if let Some(cache) = config::take(&mut dns, "cache") {
        let mut cache = config::members(&cache.value, "cache")?;
        if let Some(Value::Number(number)) = cache
            .iter()
            .find(|field| field.key == "capacity")
            .map(|field| &field.value.value)
            && number
                .as_str()
                .parse::<u64>()
                .is_ok_and(|capacity| capacity < crate::client::MIN_CAPACITY as u64)
        {
            scope.warn(format!(
                "dns.cache.capacity: {} is below the least the cache holds, {}",
                number.as_str(),
                crate::client::MIN_CAPACITY
            ));
        }
        for (from, to) in [
            ("capacity", "cache_capacity"),
            ("optimistic", "optimistic"),
            ("disabled", "disable_cache"),
            ("disable_expire", "disable_expire"),
        ] {
            if let Some(field) = config::take(&mut cache, from) {
                out.push(renamed(field, to));
            }
        }
        config::finish(
            &cache,
            "cache",
            &["capacity", "optimistic", "disabled", "disable_expire"],
        )?;
    }
    out.extend(dns);
    let mut parts = vec![
        member("dns", object(out, span)),
        member("listen", array(listen, span)),
        member("resolvers", object(resolvers, span)),
    ];
    parts.extend(default_resolver.map(|resolver| member("default_resolver", resolver)));
    Ok((object(parts, span), rules, written, skip_filter))
}

/// Takes the options filter modules add (`dns_filter`): whether one of them is set.
fn skip_filter(scope: &dyn Scope, members: &mut Vec<Member>) -> Result<bool> {
    let mut skip = false;
    let mut index = 0;
    while index < members.len() {
        if scope
            .extension(ours_dns_types::filter::POINT, &members[index].key)
            .is_none()
        {
            index += 1;
            continue;
        }
        let member = members.remove(index);
        match member.value.value {
            Value::Bool(set) => skip |= set,
            _ => {
                return Err(error(
                    member.value.span,
                    format!("{}: expected true or false", member.key),
                ));
            }
        }
    }
    Ok(skip)
}

/// Conditions on an answer match only what an `evaluate` action left, which these rules cannot
/// write: such a rule would never match.
fn refuse_response_conditions(node: &Node) -> Result<()> {
    const ON_ANSWERS: &[&str] = &[
        "match_response",
        "response_rcode",
        "response_answer",
        "response_ns",
        "response_extra",
    ];
    match &node.value {
        Value::Object(members) => {
            for member in members {
                if ON_ANSWERS.contains(&member.key.as_str()) {
                    return Err(error(
                        member.key_span,
                        format!(
                            "match: `{}` looks at an answer, and these rules ask before there is one",
                            member.key
                        ),
                    ));
                }
                refuse_response_conditions(&member.value)?;
            }
            Ok(())
        }
        Value::Array(items) => items.iter().try_for_each(refuse_response_conditions),
        _ => Ok(()),
    }
}

/// An upstream as the option types have a DNS server; its `bootstrap` is returned for checking.
fn upstream(scope: &dyn Scope, entry: &Member) -> Result<(Node, Host, Option<Member>, bool)> {
    let mut map = config::members(&entry.value, &entry.key)?;
    let skip = skip_filter(scope, &mut map)?;
    let kinds: Vec<&str> = UPSTREAM_KINDS
        .iter()
        .copied()
        .filter(|kind| map.iter().any(|member| member.key == *kind))
        .collect();
    let kind = match kinds.as_slice() {
        [kind] => *kind,
        [] => {
            return Err(error(
                entry.key_span,
                format!(
                    "upstream `{}`: expected one of {}",
                    entry.key,
                    UPSTREAM_KINDS.join(", ")
                ),
            ));
        }
        [first, second, ..] => {
            return Err(error(
                entry.key_span,
                format!(
                    "upstream `{}`: one kind expected, found `{first}` and `{second}`",
                    entry.key
                ),
            ));
        }
    };
    let value = config::take(&mut map, kind).expect("present");
    let mut members = vec![
        member(
            "type",
            text(if kind == "dot" { "tls" } else { kind }, value.key_span),
        ),
        Member {
            key: "tag".to_string(),
            key_span: entry.key_span,
            value: text(&entry.key, entry.key_span),
        },
    ];
    let host = if ADDRESSED_KINDS.contains(&kind) {
        let (address, _) = config::address(&value.value, kind)?;
        let mut server = vec![renamed(value, "server")];
        config::split_address(&mut server, "server", "server_port", true)?;
        members.extend(server);
        if address.parse::<IpAddr>().is_ok() {
            Host::Address
        } else {
            Host::Name
        }
    } else {
        let fields = config::members(&value.value, kind)?;
        if kind == "local" && fields.iter().any(|field| field.key == "prefer_go") {
            scope.warn(format!(
                "upstream `{}`: `prefer_go` changes nothing",
                entry.key
            ));
        }
        members.extend(fields);
        if kind == "local" {
            Host::Address
        } else {
            Host::None
        }
    };
    let mut dial = Vec::new();
    if let Some(via) = config::take(&mut map, "via") {
        scope.any(&via.value, "via")?;
        dial.push(renamed(via, "detour"));
    }
    if let Some(tls) = config::take(&mut map, "tls") {
        members.push(Member {
            value: ours_tls_options::block::checked(&tls.value, false)?,
            ..tls
        });
    }
    let mut span = dial.first().map_or(entry.key_span, |via| via.key_span);
    if let Some(written) = config::take(&mut map, "dial") {
        span = written.key_span;
        dial.extend(config::dial_members(&written.value)?);
    }
    if !dial.is_empty() {
        members.push(member("dial", object(dial, span)));
    }
    let bootstrap = config::take(&mut map, "bootstrap");
    if let Some(member) = config::take(&mut map, "domain_resolver") {
        return Err(error(
            member.key_span,
            "upstream: the resolver of its name is `bootstrap`",
        ));
    }
    config::flat(&map, &[("detour", "`via`")])?;
    let dialer = <ours_config::options::DialerOptions as ours_codec::Fields>::field_table();
    if let Some(member) = map
        .iter()
        .find(|member| dialer.names().any(|name| name == member.key))
    {
        return Err(error(
            member.key_span,
            format!("`{}` belongs in the `dial` block", member.key),
        ));
    }
    members.extend(map);
    Ok((object(members, entry.key_span), host, bootstrap, skip))
}

/// Leading rules that only pick how one outbound resolves its server's name: that outbound's
/// resolver, or for `*` the default one. They come first, so no other rule sees those queries
/// before them. Returns how many rules they take.
fn resolver_prefix(
    scope: &dyn Scope,
    upstreams: &Upstreams,
    items: &[Node],
    resolvers: &mut Vec<Member>,
    default: &mut Option<Node>,
) -> Result<usize> {
    let mut index = 0;
    let mut seen: Vec<String> = Vec::new();
    while index < items.len() {
        let (options, rule, taken) = match items
            .get(index + 1)
            .and_then(|next| config::fuse_options(&items[index], next))
        {
            Some((options, rule)) => (Some(options), rule, 2),
            None => (None, items[index].clone(), 1),
        };
        let Some((outbound, upstream)) = resolver_rule(&rule) else {
            break;
        };
        if seen.contains(&outbound) || seen.iter().any(|name| name == "*") {
            break;
        }
        if outbound != "*" && scope.kind(&outbound) != Some("outbound") {
            break;
        }
        let server = upstreams.check(&upstream, "upstream")?;
        let resolver = match options {
            None => text(&server, upstream.span),
            Some(options) => {
                let mut members = vec![member("server", text(&server, upstream.span))];
                members.extend(config::members(&options, "options")?);
                object(members, upstream.span)
            }
        };
        if outbound == "*" {
            *default = Some(resolver);
        } else {
            resolvers.push(member(&outbound, resolver));
        }
        seen.push(outbound);
        index += taken;
    }
    Ok(index)
}

fn resolver_rule(rule: &Node) -> Option<(String, Node)> {
    let Value::Object(members) = &rule.value else {
        return None;
    };
    if members.len() != 2 {
        return None;
    }
    let condition = members.iter().find(|member| member.key == "match")?;
    let to = members.iter().find(|member| member.key == "to")?;
    let Value::Object(conditions) = &condition.value.value else {
        return None;
    };
    let [only] = conditions.as_slice() else {
        return None;
    };
    let outbound = match (&only.key[..], &only.value.value) {
        ("outbound", Value::String(name)) if name == "*" || !name.contains(PATTERN_CHARS) => {
            name.clone()
        }
        _ => return None,
    };
    let Value::Object(targets) = &to.value.value else {
        return None;
    };
    let [target] = targets.as_slice() else {
        return None;
    };
    (target.key == "upstream").then(|| (outbound, target.value.clone()))
}

/// The options beside a DNS action, its target's. `race: false` is sing-box's default, so it
/// is let through.
fn action_options<T: ours_codec::Fields>(
    action: &mut DNSRuleAction,
    target: fn(&mut DNSRuleAction) -> &mut T,
    node: &Node,
) -> Result<()> {
    let mut members = config::members(node, "options")?;
    config::cache(&mut members)?;
    if let Some(race) = config::take(&mut members, "race") {
        let mut on = false;
        ours_codec::Decode::decode(&mut on, &race.value, &mut strict())?;
        if on {
            return Err(error(race.key_span, "`race` is not supported"));
        }
    }
    read(target(action), members, node.span)
}

fn reject(method: Option<&Node>) -> Result<DNSRuleAction> {
    let method = match method {
        Some(node) => match config::string(node, "block")?.as_str() {
            "" | "default" => "default".to_string(),
            method @ ("drop" | "reply") => method.to_string(),
            method => return Err(error(node.span, format!("unknown reject method: {method}"))),
        },
        None => "default".to_string(),
    };
    Ok(DNSRuleAction {
        action: "reject".to_string(),
        reject_options: RejectActionOptions {
            method,
            no_drop: false,
        },
        ..DNSRuleAction::default()
    })
}

/// A rule, and whether its queries skip the filters.
fn dns_rule(
    scope: &dyn Scope,
    upstreams: &Upstreams,
    fakeip: Option<&str>,
    node: &Node,
    options: Option<Node>,
) -> Result<(DNSRule, bool)> {
    let span = node.span;
    let mut rule = config::members(node, "rule")?;
    let mut built = match config::take(&mut rule, "match") {
        Some(condition) => {
            refuse_response_conditions(&condition.value)?;
            // The conditions of a DNS rule are the router's, which compiles them.
            let read = scope
                .extension("conditions", "dns")
                .and_then(|value| {
                    (value as &dyn std::any::Any)
                        .downcast_ref::<ours_dns_types::rules::ReadConditions>()
                })
                .ok_or_else(|| {
                    error(
                        condition.key_span,
                        "match: the module of rule conditions is not built in (feature `router`)",
                    )
                })?;
            read(&condition.value, scope)?
        }
        None => DNSRule {
            type_name: "default".to_string(),
            ..DNSRule::default()
        },
    };
    let mut skip = false;
    let mut to = config::take(&mut rule, "to");
    if let Some(Value::Object(members)) = to.as_mut().map(|to| &mut to.value.value) {
        skip = skip_filter(scope, members)?;
    }
    let action = match (config::take(&mut rule, "do"), to) {
        (Some(_), Some(to)) => {
            return Err(error(
                to.key_span,
                "a rule has either `do` or `to`, not both",
            ));
        }
        (None, None) => return Err(error(span, "a rule needs `do` or `to`")),
        (None, Some(to)) => match &to.value.value {
            Value::String(word) if word == "block" => reject(None)?,
            _ => {
                let choice = config::single(&to.value, "to")?;
                match choice.key.as_str() {
                    "upstream" => {
                        let mut action = DNSRuleAction {
                            action: "route".to_string(),
                            ..DNSRuleAction::default()
                        };
                        if let Some(options) = &options {
                            action_options(
                                &mut action,
                                |action| &mut action.route_options,
                                options,
                            )?;
                        }
                        action.route_options.server = upstreams.check(&choice.value, "upstream")?;
                        action
                    }
                    "block" if !skip => reject(Some(&choice.value))?,
                    "block" => {
                        return Err(error(
                            choice.key_span,
                            "to: only a rule to an upstream skips the filters",
                        ));
                    }
                    other => {
                        return Err(error(
                            choice.key_span,
                            format!(
                                "to: expected `upstream: <name>`, `block` or `block: <method>`, not `{other}`"
                            ),
                        ));
                    }
                }
            }
        },
        (Some(action), None) => match &action.value.value {
            Value::String(word) if word == "fakeip" => {
                let Some(tag) = fakeip else {
                    return Err(error(
                        action.value.span,
                        "do: fakeip needs the pool `dns.fakeip`",
                    ));
                };
                DNSRuleAction {
                    action: "fakeip".to_string(),
                    fakeip_options: DNSFakeIPActionOptions {
                        server: tag.to_string(),
                    },
                    ..DNSRuleAction::default()
                }
            }
            Value::String(word) if word == "route" => {
                return Err(error(
                    action.value.span,
                    "do: there is no `route` label: see `auto_nft.fakeip_for_direct`",
                ));
            }
            _ => {
                let choice = config::single(&action.value, "do")?;
                if choice.key != "options" {
                    return Err(error(
                        choice.key_span,
                        format!("do: expected `fakeip` or `options`, not `{}`", choice.key),
                    ));
                }
                let mut action = DNSRuleAction {
                    action: "route-options".to_string(),
                    ..DNSRuleAction::default()
                };
                action_options(
                    &mut action,
                    |action| &mut action.route_options_options.0,
                    &choice.value,
                )?;
                if action.route_options_options.0 == Default::default() {
                    return Err(error(choice.value.span, "empty DNS route option action"));
                }
                action
            }
        },
    };
    config::finish(&rule, "rule", &["match", "do", "to"])?;
    match built.type_name.as_str() {
        "logical" => built.logical_options.rule_action = action,
        _ => built.default_options.rule_action = action,
    }
    Ok((built, skip))
}

/// What `dns.listen` stands for: a `direct` inbound on each address, and before every written
/// rule the one that answers what they take.
pub fn listeners(
    node: &Node,
    scope: &dyn Scope,
    _: Option<&(dyn std::any::Any + Send + Sync)>,
) -> Result<ours_api::config::Expanded> {
    let listen = match &node.value {
        Value::Object(members) => members
            .iter()
            .find(|member| member.key == "listen")
            .map(|member| &member.value),
        _ => None,
    };
    let addresses: Vec<&Node> = match listen.map(|listen| (&listen.value, listen)) {
        Some((Value::Array(items), _)) => items.iter().collect(),
        Some((_, one)) => vec![one],
        None => Vec::new(),
    };
    let mut expanded = ours_api::config::Expanded::default();
    let mut names = Vec::new();
    for address in &addresses {
        let span = address.span;
        let (host, port) = config::address(address, "listen")?;
        let host = if host.contains(':') {
            format!("[{host}]")
        } else {
            host
        };
        let listen = member(
            "listen",
            text(&format!("{host}:{}", port.unwrap_or(53)), span),
        );
        let name = scope.unique("inbounds", "dns");
        names.push(text(&name, span));
        let node = object(vec![member("direct", object(vec![listen], span))], span);
        expanded.entities.push(ours_api::config::Entity {
            section: "inbounds",
            name,
            node,
            namespace: None,
        });
    }
    if let Some(first) = addresses.first() {
        // What reaches a listener is taken for DNS only once sniffed as a query; the rest is
        // refused rather than answered as one.
        let span = first.span;
        let inbound = || member("inbound", array(names.clone(), span));
        let dns = || array(vec![text("dns", span)], span);
        let rules = [
            vec![
                member("match", object(vec![inbound()], span)),
                member(
                    "do",
                    object(
                        vec![member(
                            "sniff",
                            object(vec![member("protocols", dns())], span),
                        )],
                        span,
                    ),
                ),
            ],
            vec![
                member(
                    "match",
                    object(vec![inbound(), member("protocol", dns())], span),
                ),
                member("to", text("hijack-dns", span)),
            ],
            vec![
                member("match", object(vec![inbound()], span)),
                member("to", text("block", span)),
            ],
        ];
        for rule in rules {
            expanded.entities.push(ours_api::config::Entity {
                section: "route.rules",
                name: String::new(),
                node: object(rule, span),
                namespace: None,
            });
        }
    }
    Ok(expanded)
}
