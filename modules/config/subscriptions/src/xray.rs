//! Xray JSON: whole client configurations, one per server or one for several, named by
//! `remarks`.

use std::collections::{HashMap, HashSet};

use ours_json::{Node, Value};

use crate::collector::{Collected, Collector};
use crate::common::{self, quic_security, split_early_data, xhttp_over_quic};
use crate::json::{Object, Outbound, Transport};
use crate::xhttp;

pub fn read(content: &str) -> Option<Collected> {
    let trimmed = content.trim();
    let documents = match ours_json::parse(trimmed.as_bytes()).ok()?.value {
        Value::Array(documents) => documents,
        object @ Value::Object(_) => vec![Node::new(object)],
        _ => return None,
    };
    let recognized = documents.iter().any(|document| {
        array(&document.value, "outbounds")
            .iter()
            .any(|outbound| !string(&outbound.value, "protocol").is_empty())
    });
    if !recognized {
        return None;
    }
    let mut collector = Collector::new("Xray");
    // The documents of single servers first: a balancer's document repeats them, and its
    // members are the servers already read.
    for balanced in [false, true] {
        for (index, document) in documents.iter().enumerate() {
            if !matches!(document.value, Value::Object(_)) {
                if !balanced {
                    collector.skip("", format!("Xray document {}", index + 1), "not an object");
                }
                continue;
            }
            if balancers(&document.value).is_empty() != balanced {
                read_document(&mut collector, &document.value, index);
            }
        }
    }
    Some(collector.finish())
}

fn get<'a>(value: &'a Value, key: &str) -> Option<&'a Value> {
    match value {
        Value::Object(members) => members
            .iter()
            .find(|member| member.key == key)
            .map(|member| &member.value.value),
        _ => None,
    }
}

fn string(value: &Value, key: &str) -> String {
    match get(value, key) {
        Some(Value::String(text)) => text.clone(),
        _ => String::new(),
    }
}

fn array<'a>(value: &'a Value, key: &str) -> &'a [Node] {
    match get(value, key) {
        Some(Value::Array(items)) => items,
        _ => &[],
    }
}

/// A port as generators write it: a number or a string.
fn port(value: &Value, key: &str) -> u16 {
    match get(value, key) {
        Some(Value::Number(number)) => number.as_str().parse().unwrap_or(0),
        Some(Value::String(text)) => text.trim().parse().unwrap_or(0),
        _ => 0,
    }
}

fn number(value: &Value, key: &str) -> i64 {
    match get(value, key) {
        Some(Value::Number(number)) => number.as_str().parse().unwrap_or(0),
        Some(Value::String(text)) => text.trim().parse().unwrap_or(0),
        _ => 0,
    }
}

fn flag(value: &Value, key: &str) -> bool {
    match get(value, key) {
        Some(Value::Bool(flag)) => *flag,
        Some(Value::String(text)) => matches!(text.trim().to_lowercase().as_str(), "1" | "true"),
        Some(Value::Number(number)) => number.as_str() != "0",
        _ => false,
    }
}

/// A string or a list of strings.
fn strings(value: &Value, key: &str) -> Vec<String> {
    match get(value, key) {
        Some(Value::String(text)) if !text.trim().is_empty() => text
            .split(',')
            .map(|item| item.trim().to_string())
            .filter(|item| !item.is_empty())
            .collect(),
        Some(Value::Array(items)) => items
            .iter()
            .filter_map(|item| {
                if let Value::String(text) = &item.value {
                    Some(text.trim().to_string())
                } else {
                    None
                }
            })
            .filter(|item| !item.is_empty())
            .collect(),
        _ => Vec::new(),
    }
}

/// Two spellings of one setting; different values are refused rather than guessed between.
fn unique(name: &str, values: &[String]) -> Result<String, String> {
    let mut selected = String::new();
    for value in values.iter().filter(|value| !value.is_empty()) {
        if !selected.is_empty() && *value != selected {
            return Err(format!("conflicting Xray {name}"));
        }
        selected = value.clone();
    }
    Ok(selected)
}

/// What an outbound of a document turned out to be.
enum Read {
    Server(Box<Parsed>),
    /// Plumbing a document carries beside its server: `true` for one that discards traffic.
    Plumbing(bool),
}

#[derive(Clone)]
struct Parsed {
    tag: String,
    detour: String,
    outbound: Outbound,
}

fn read_document(collector: &mut Collector, document: &Value, document_index: usize) {
    let mut nodes: Vec<Parsed> = Vec::new();
    let mut direct = HashSet::new();
    let mut refused = HashSet::new();
    for (index, outbound) in array(document, "outbounds").iter().enumerate() {
        let tag = string(&outbound.value, "tag");
        let mut label = format!("Xray server {}.{}", document_index + 1, index + 1);
        if !tag.is_empty() {
            label = format!("{label} ({tag})");
        }
        match server(
            &outbound.value,
            &format!("server-{}-{}", document_index + 1, index + 1),
        ) {
            Ok(Read::Server(parsed)) => nodes.push(*parsed),
            Ok(Read::Plumbing(drops)) => {
                if !tag.is_empty() {
                    if drops {
                        refused.insert(tag)
                    } else {
                        direct.insert(tag)
                    };
                }
            }
            Err(reason) => {
                if !tag.is_empty() {
                    refused.insert(tag);
                }
                collector.skip("", label, reason);
            }
        }
    }
    if nodes.is_empty() {
        return;
    }
    // A balancer over one server is that server; one over several is a group. When the group
    // has the document's first server, the document is the group; otherwise the document is
    // its first server as ever, and the group stands beside it.
    let groups: Vec<&Node> = balancers(document)
        .iter()
        .filter(|balancer| {
            nodes
                .iter()
                .filter(|node| selects(&balancer.value, node))
                .count()
                > 1
        })
        .collect();
    let leads = groups
        .iter()
        .any(|balancer| selects(&balancer.value, &nodes[0]));
    if leads {
        return read_balancers(collector, document, nodes, &groups, true);
    }
    let beside = (!groups.is_empty()).then(|| nodes.clone());
    let mut names: Vec<String> = nodes.iter().map(|node| node.tag.clone()).collect();
    let remarks = string(document, "remarks").trim().to_string();
    if !remarks.is_empty() {
        // The document dials its first server; the others are alternates for its routing rules,
        // except those the first one dials through.
        nodes = reachable(nodes);
        names = nodes.iter().map(|node| node.tag.clone()).collect();
        names[0] = remarks;
    }
    let mut tags: HashMap<String, String> = HashMap::new();
    let claimed: Vec<String> = names.iter().map(|name| collector.claim(name)).collect();
    for (node, claimed) in nodes.iter().zip(&claimed) {
        tags.entry(node.tag.clone())
            .or_insert_with(|| claimed.clone());
    }
    for ((node, tag), name) in nodes.into_iter().zip(claimed).zip(names) {
        let mut outbound = node.outbound;
        let detour = node.detour;
        if !detour.is_empty() {
            if direct.contains(&detour) {
                outbound.detour.clear();
            } else if let Some(mapped) = tags.get(&detour) {
                outbound.detour = mapped.clone();
            } else if refused.contains(&detour) {
                collector.skip(
                    &tag,
                    format!("Xray server {tag}"),
                    "dials through an outbound that could not be imported",
                );
                continue;
            }
        }
        let label = format!("Xray server {tag}");
        collector.add_claimed(&tag, &name, label, outbound);
    }
    if let Some(nodes) = beside {
        read_balancers(collector, document, nodes, &groups, false);
    }
}

fn balancers(document: &Value) -> &[Node] {
    get(document, "routing").map_or(&[], |routing| array(routing, "balancers"))
}

/// Whether a balancer has this server among those it chooses from. One that dials through
/// another server is left to the documents of single servers.
fn selects(balancer: &Value, node: &Parsed) -> bool {
    node.detour.is_empty()
        && strings(balancer, "selector")
            .iter()
            .any(|prefix| node.tag.starts_with(prefix.as_str()))
}

/// The balancers of a document that choose among several servers, as groups of those servers.
/// The one with the document's first server has the document's name when `leads`.
fn read_balancers(
    collector: &mut Collector,
    document: &Value,
    nodes: Vec<Parsed>,
    balancers: &[&Node],
    leads: bool,
) {
    let remarks = string(document, "remarks").trim().to_string();
    let first = nodes[0].clone();
    let mut entries: Vec<(Parsed, String)> = Vec::new();
    for node in nodes {
        if !balancers
            .iter()
            .any(|balancer| selects(&balancer.value, &node))
        {
            continue;
        }
        let entry = match collector.same(&node.outbound) {
            Some(tag) => tag.to_string(),
            None => {
                let name = if remarks.is_empty() {
                    node.tag.clone()
                } else {
                    format!("{remarks} {}", node.tag)
                };
                let tag = collector.claim(&name);
                collector.add_claimed(
                    &tag,
                    &name,
                    format!("Xray server {tag}"),
                    node.outbound.clone(),
                );
                tag
            }
        };
        entries.push((node, entry));
    }
    for balancer in balancers {
        let tag = string(&balancer.value, "tag");
        let name = match (
            remarks.is_empty(),
            leads && selects(&balancer.value, &first),
        ) {
            (true, _) => tag,
            (false, true) => remarks.clone(),
            (false, false) => format!("{remarks} {tag}"),
        };
        let members = entries
            .iter()
            .filter(|(node, _)| selects(&balancer.value, node))
            .map(|(_, entry)| entry.clone())
            .collect();
        collector.group(&name, members, balancer_rank(document, &balancer.value));
    }
}

/// How a balancer chooses, as the `rank` of a group: by the last ping, by the pings so far, or
/// by turns among all that answer.
fn balancer_rank(document: &Value, balancer: &Value) -> Value {
    let burst =
        get(document, "burstObservatory").and_then(|observatory| get(observatory, "pingConfig"));
    let plain = get(document, "observatory");
    let (url, interval, sampling) = match (burst, plain) {
        (Some(ping), _) => (
            string(ping, "destination"),
            string(ping, "interval"),
            number(ping, "sampling"),
        ),
        (None, Some(observatory)) => (
            [
                string(observatory, "probeUrl"),
                string(observatory, "probeURL"),
            ]
            .into_iter()
            .find(|url| !url.is_empty())
            .unwrap_or_default(),
            string(observatory, "probeInterval"),
            0,
        ),
        (None, None) => (String::new(), String::new(), 0),
    };
    let probe = common::probe(&url, &interval, 0);
    let strategy = get(balancer, "strategy");
    let all = |spread: &str| {
        common::rank(
            "order",
            Object::new()
                .string("pick", "all")
                .string("spread", spread)
                .object("probe", probe.clone()),
        )
    };
    match strategy
        .map(|strategy| string(strategy, "type").to_lowercase())
        .unwrap_or_default()
        .as_str()
    {
        "leastping" => common::rank("delay", Object::new().object("probe", probe.clone())),
        "leastload" => {
            let expected = strategy
                .and_then(|strategy| get(strategy, "settings"))
                .map_or(0, |settings| number(settings, "expected"));
            common::rank(
                "stable",
                Object::new()
                    .number("samples", sampling.clamp(0, 1000))
                    .number("pick", expected.clamp(0, 1000))
                    .string("spread", "random")
                    .object("probe", probe.clone()),
            )
        }
        "roundrobin" => all("round-robin"),
        _ => all("random"),
    }
}

/// The first server and those it dials through, in order.
fn reachable(nodes: Vec<Parsed>) -> Vec<Parsed> {
    let mut by_tag: HashMap<String, usize> = HashMap::new();
    for (index, node) in nodes.iter().enumerate() {
        by_tag.entry(node.tag.clone()).or_insert(index);
    }
    let mut order = vec![0];
    let mut detour = nodes[0].detour.clone();
    while let Some(&index) = by_tag.get(&detour) {
        if order.contains(&index) {
            break;
        }
        order.push(index);
        detour = nodes[index].detour.clone();
    }
    let mut nodes: Vec<Option<Parsed>> = nodes.into_iter().map(Some).collect();
    order
        .into_iter()
        .filter_map(|index| nodes[index].take())
        .collect()
}

fn server(source: &Value, fallback: &str) -> Result<Read, String> {
    let protocol = string(source, "protocol").to_lowercase();
    match protocol.as_str() {
        "" => return Err("missing protocol".to_string()),
        "freedom" | "direct" => return Ok(Read::Plumbing(false)),
        "blackhole" | "block" | "dns" | "loopback" => return Ok(Read::Plumbing(true)),
        _ => {}
    }
    let stream = get(source, "streamSettings")
        .cloned()
        .unwrap_or(Value::Object(Vec::new()));
    let proxy = get(source, "proxySettings")
        .map(|proxy| string(proxy, "tag"))
        .unwrap_or_default();
    let dialer = get(&stream, "sockopt")
        .map(|sockopt| string(sockopt, "dialerProxy"))
        .unwrap_or_default();
    let detour = unique("detour aliases", &[dialer, proxy])?;
    let tag = match string(source, "tag") {
        tag if tag.is_empty() => fallback.to_string(),
        tag => tag,
    };
    let settings = get(source, "settings")
        .cloned()
        .unwrap_or(Value::Object(Vec::new()));
    if protocol != "hysteria" && masks(&stream)?.is_some() {
        return Err("Xray finalmask salamander is not supported".to_string());
    }
    let outbound = match protocol.as_str() {
        "vless" => vless(&settings, &stream)?,
        "socks" => socks(&settings, &stream)?,
        "shadowsocks" | "ss" => shadowsocks(&settings, &stream)?,
        "trojan" => trojan(&settings, &stream)?,
        "http" => http(&settings, &stream)?,
        "hysteria" => hysteria2(&settings, &stream)?,
        "vmess" => return Err("protocol vmess is not supported".to_string()),
        _ => {
            return Err(format!(
                "unsupported protocol: {}",
                string(source, "protocol")
            ));
        }
    };
    let mut outbound = outbound;
    outbound.detour = detour.clone();
    Ok(Read::Server(Box::new(Parsed {
        tag,
        detour,
        outbound: xhttp_over_quic(outbound),
    })))
}

/// The one server and, where there is a list of them, its one user.
fn endpoint<'a>(
    settings: &'a Value,
    list: &str,
    users: &str,
    what: &str,
    user_required: bool,
) -> Result<(&'a Value, Option<&'a Value>), String> {
    let servers = array(settings, list);
    let [server] = servers else {
        let rule = if user_required {
            "exactly one server and one user"
        } else {
            "exactly one server"
        };
        return Err(format!("{what} requires {rule}"));
    };
    let user = match (array(&server.value, users), user_required) {
        ([user], _) => Some(&user.value),
        ([], false) => None,
        _ => {
            return Err(format!(
                "{what} requires exactly one server and {}",
                if user_required {
                    "one user"
                } else {
                    "at most one user"
                }
            ));
        }
    };
    Ok((&server.value, user))
}

fn vless(settings: &Value, stream: &Value) -> Result<Outbound, String> {
    let (server, user) = endpoint(settings, "vnext", "users", "VLESS", true)?;
    let user = user.expect("required");
    let (address, port, id) = (
        string(server, "address"),
        port(server, "port"),
        string(user, "id"),
    );
    if address.is_empty() || port == 0 || id.is_empty() {
        return Err("invalid VLESS server".to_string());
    }
    let flow = common::vless_flow(&string(user, "flow"))?;
    let transport = transport(stream)?;
    let tls = tls(stream)?;
    let encryption = common::vless_encryption(&string(user, "encryption"));
    common::check_vision(&flow, &encryption, tls.as_ref(), transport.as_ref())?;
    Ok(Outbound::new("vless", &address, port)
        .string("uuid", &id)
        .string("flow", &flow)
        .string("encryption", &encryption)
        .tls(tls)
        .transport(transport))
}

/// The protocols that carry no transport of their own: Xray refuses to give them one too.
fn plain(stream: &Value, allow_tls: bool) -> Result<(), String> {
    if network(stream) != "tcp" {
        return Err(format!(
            "unsupported Xray transport: {}",
            string(stream, "network")
        ));
    }
    let header = header(stream);
    if !header.is_empty() {
        return Err(format!("unsupported Xray TCP header: {header}"));
    }
    if !allow_tls && !security(stream).is_empty() {
        return Err(format!(
            "unsupported Xray security: {}",
            string(stream, "security")
        ));
    }
    Ok(())
}

fn socks(settings: &Value, stream: &Value) -> Result<Outbound, String> {
    plain(stream, false)?;
    let (server, user) = endpoint(settings, "servers", "users", "SOCKS", false)?;
    let (address, port) = (string(server, "address"), port(server, "port"));
    if address.is_empty() || port == 0 {
        return Err("invalid SOCKS server".to_string());
    }
    let mut outbound = Outbound::new("socks", &address, port).string("version", "5");
    if let Some(user) = user {
        outbound = outbound
            .string("username", &string(user, "user"))
            .string("password", &string(user, "pass"));
    }
    Ok(outbound)
}

fn shadowsocks(settings: &Value, stream: &Value) -> Result<Outbound, String> {
    plain(stream, false)?;
    let (server, _) = endpoint(settings, "servers", "", "Shadowsocks", false)?;
    let (address, port, method, password) = (
        string(server, "address"),
        port(server, "port"),
        string(server, "method"),
        string(server, "password"),
    );
    if address.is_empty() || port == 0 || method.is_empty() || password.is_empty() {
        return Err("invalid Shadowsocks server".to_string());
    }
    Ok(Outbound::new("shadowsocks", &address, port)
        .string("method", &method)
        .string("password", &password))
}

fn trojan(settings: &Value, stream: &Value) -> Result<Outbound, String> {
    let (server, _) = endpoint(settings, "servers", "", "Trojan", false)?;
    let (address, port, password) = (
        string(server, "address"),
        port(server, "port"),
        string(server, "password"),
    );
    if address.is_empty() || port == 0 || password.is_empty() {
        return Err("invalid Trojan server".to_string());
    }
    let transport = transport(stream)?;
    let tls = tls(stream)?.unwrap_or_else(|| Object::new().string("sni", &address));
    Ok(Outbound::new("trojan", &address, port)
        .string("password", &password)
        .tls(Some(tls))
        .transport(transport))
}

fn http(settings: &Value, stream: &Value) -> Result<Outbound, String> {
    plain(stream, true)?;
    let (server, user) = endpoint(settings, "servers", "users", "HTTP", false)?;
    let (address, port) = (string(server, "address"), port(server, "port"));
    if address.is_empty() || port == 0 {
        return Err("invalid HTTP server".to_string());
    }
    let mut outbound = Outbound::new("http", &address, port).tls(tls(stream)?);
    if let Some(user) = user {
        outbound = outbound
            .string("username", &string(user, "user"))
            .string("password", &string(user, "pass"));
    }
    Ok(outbound)
}

fn hysteria2(settings: &Value, stream: &Value) -> Result<Outbound, String> {
    let hysteria = get(stream, "hysteriaSettings")
        .cloned()
        .unwrap_or(Value::Null);
    let (own, aliased) = (number(settings, "version"), number(&hysteria, "version"));
    if own != 0 && aliased != 0 && own != aliased {
        return Err("conflicting Xray Hysteria version aliases".to_string());
    }
    if (if own == 0 { aliased } else { own }) != 2 {
        return Err("not a Hysteria2 outbound".to_string());
    }
    let (address, port, password) = (
        string(settings, "address"),
        port(settings, "port"),
        string(&hysteria, "auth"),
    );
    if address.is_empty() || port == 0 || password.is_empty() {
        return Err("invalid Hysteria2 server".to_string());
    }
    let mut tls = tls(stream)?.unwrap_or_else(|| Object::new().string("sni", &address));
    quic_security(&mut tls);
    Ok(Outbound::new("hysteria2", &address, port)
        .string("password", &password)
        .object("obfs", masks(stream)?)
        .tls(Some(tls)))
}

fn masks(stream: &Value) -> Result<Option<Object>, String> {
    get(stream, "finalmask").map_or(Ok(None), common::masks)
}

fn network(stream: &Value) -> String {
    match string(stream, "network").as_str() {
        "" | "tcp" | "raw" => "tcp",
        "ws" | "websocket" => "ws",
        "grpc" | "gun" => "grpc",
        "http" | "h2" | "h3" => "http",
        "httpupgrade" => "httpupgrade",
        "xhttp" | "splithttp" => "xhttp",
        other => return other.to_string(),
    }
    .to_string()
}

/// The header type of the TCP transport, when it is not none.
fn header(stream: &Value) -> String {
    let tcp = get(stream, "rawSettings").or_else(|| get(stream, "tcpSettings"));
    let header = tcp
        .and_then(|tcp| get(tcp, "header"))
        .map(|header| string(header, "type"))
        .unwrap_or_default();
    if header.is_empty() || header.eq_ignore_ascii_case("none") {
        String::new()
    } else {
        header
    }
}

/// The security Xray applies, decided by `security` alone.
fn security(stream: &Value) -> String {
    match string(stream, "security").to_lowercase().as_str() {
        "" | "none" => String::new(),
        // Xray removed the legacy XTLS handshake; what is left of it is TLS with a flow.
        "tls" | "xtls" => "tls".to_string(),
        "reality" => "reality".to_string(),
        _ => string(stream, "security"),
    }
}

/// The `tls` block of a stream's security; XHTTP's download has its own.
pub(crate) fn tls(stream: &Value) -> Result<Option<Object>, String> {
    let security = security(stream);
    let settings = match security.as_str() {
        "" => return Ok(None),
        "tls" => get(stream, "tlsSettings"),
        "reality" => Some(
            get(stream, "realitySettings")
                .ok_or("Xray Reality security without Reality settings")?,
        ),
        _ => {
            return Err(format!(
                "unsupported Xray security: {}",
                string(stream, "security")
            ));
        }
    };
    let empty = Value::Object(Vec::new());
    let settings = settings.unwrap_or(&empty);
    let mut tls = Object::new()
        .string("sni", &string(settings, "serverName"))
        .flag("insecure", flag(settings, "allowInsecure"))
        .strings("alpn", &strings(settings, "alpn"))
        .block("ech", common::ech(&string(settings, "echConfigList")));
    // Xray-core imitates Chrome when a document names no fingerprint.
    tls = tls.block(
        "utls",
        common::utls(
            &string(settings, "fingerprint"),
            "chrome",
            security == "reality",
        )?,
    );
    if security == "reality" {
        let public_key = unique(
            "Reality public key aliases",
            &[string(settings, "publicKey"), string(settings, "password")],
        )?;
        tls = tls.block(
            "reality",
            Some(
                Object::new()
                    .string("public_key", &public_key)
                    .string("short_id", &string(settings, "shortId"))
                    .string("mldsa65_verify", &string(settings, "mldsa65Verify")),
            ),
        );
    } else {
        tls = tls
            .strings("verify_names", &strings(settings, "verifyPeerCertByName"))
            .strings(
                "certificate_sha256",
                &strings(settings, "pinnedPeerCertSha256"),
            );
    }
    Ok(Some(tls))
}

fn headers(source: Option<&Value>, host: &str) -> Option<Object> {
    let mut headers = Object::new();
    let mut host = host.to_string();
    if let Some(Value::Object(members)) = source {
        for member in members {
            let Value::String(value) = &member.value.value else {
                continue;
            };
            if member.key.eq_ignore_ascii_case("host") {
                // Xray folds the deprecated Host header into the host field.
                if host.is_empty() {
                    host = value.clone();
                }
                continue;
            }
            headers.insert(&member.key, Value::String(value.clone()));
        }
    }
    if !host.is_empty() {
        headers.insert("Host", Value::String(host));
    }
    (!headers.is_empty()).then_some(headers)
}

/// The transport the stream selects; the settings of the others are ignored, as Xray ignores
/// them.
fn transport(stream: &Value) -> Result<Option<Transport>, String> {
    let empty = Value::Object(Vec::new());
    let settings = |key: &str| get(stream, key).unwrap_or(&empty).clone();
    match network(stream).as_str() {
        "tcp" => {
            let header = header(stream);
            if header.is_empty() {
                Ok(None)
            } else {
                Err(format!("unsupported Xray TCP header: {header}"))
            }
        }
        "ws" => {
            let ws = settings("wsSettings");
            let (path, early) = split_early_data(&string(&ws, "path"));
            let (mut max, mut name) = (
                number(&ws, "maxEarlyData"),
                string(&ws, "earlyDataHeaderName"),
            );
            if early > 0 {
                max = early.into();
                name = "Sec-WebSocket-Protocol".to_string();
            }
            Ok(Some(Transport::new(
                "ws",
                Object::new()
                    .string("path", &path)
                    .object(
                        "headers",
                        headers(get(&ws, "headers"), &string(&ws, "host")),
                    )
                    .number("max_early_data", max)
                    .string("early_data_header_name", &name),
            )))
        }
        "grpc" => Ok(Some(Transport::new(
            "grpc",
            Object::new().string(
                "service_name",
                &string(&settings("grpcSettings"), "serviceName"),
            ),
        ))),
        "http" => {
            let http = settings("httpSettings");
            let paths = strings(&http, "path");
            if paths.len() > 1 {
                return Err("multiple Xray HTTP paths cannot be represented".to_string());
            }
            Ok(Some(Transport::new(
                "http",
                Object::new()
                    .strings("host", &strings(&http, "host"))
                    .string("path", paths.first().map_or("", String::as_str)),
            )))
        }
        "httpupgrade" => {
            let upgrade = settings("httpupgradeSettings");
            let (path, _) = split_early_data(&string(&upgrade, "path"));
            Ok(Some(Transport::new(
                "httpupgrade",
                Object::new()
                    .string("host", &string(&upgrade, "host"))
                    .string("path", &path)
                    .object("headers", headers(get(&upgrade, "headers"), "")),
            )))
        }
        "xhttp" => {
            let value = get(stream, "xhttpSettings")
                .or_else(|| get(stream, "splithttpSettings"))
                .cloned()
                .unwrap_or(empty.clone());
            Ok(Some(xhttp::Settings::from_object(&value)?.transport()?))
        }
        _ => Err(format!(
            "unsupported Xray transport: {}",
            string(stream, "network")
        )),
    }
}
