//! Clash and mihomo configurations: their `proxies`, read the way Clash reads them.

use base64::Engine as _;
use ours_json::{Member, Node, Value};

use crate::collector::{Collected, Collector};
use crate::common::{
    self, bandwidth_mbps, port_ranges, quic_security, split_early_data, xhttp_over_quic,
};
use crate::json::{Object, Outbound, Transport};
use crate::xhttp;

/// What Clash speaks and we do not, with the reason a server of it is left out.
const REMOVED: &[(&str, &str)] = &[
    ("ssr", "ShadowsocksR is not supported"),
    ("shadowsocksr", "ShadowsocksR is not supported"),
    ("shadowquic", "ShadowQUIC is not supported"),
    ("gost-relay", "the GOST relay is not supported"),
    ("zerotier", "ZeroTier is not supported"),
    ("wireguard", "WireGuard is not supported"),
];

/// Entries that are no servers: dialing through `direct` is dialing directly, through the rest
/// leaves nothing.
const PLUMBING: &[&str] = &[
    "direct",
    "dns",
    "reject",
    "reject-drop",
    "pass",
    "compatible",
    "rematch",
];

/// Blocks whose keys are data, not option names: header names and plugin arguments.
const VERBATIM: &[&str] = &["headers", "ws-headers", "plugin-opts", "obfs-opts"];

/// Clash's `xhttp-opts` spelled as Xray spells the same settings, so a server reads the same
/// from either.
const XHTTP_KEYS: &[(&str, &str)] = &[
    ("no-grpc-header", "noGRPCHeader"),
    ("no-sse-header", "noSSEHeader"),
    ("x-padding-bytes", "xPaddingBytes"),
    ("x-padding-obfs-mode", "xPaddingObfsMode"),
    ("x-padding-key", "xPaddingKey"),
    ("x-padding-header", "xPaddingHeader"),
    ("x-padding-placement", "xPaddingPlacement"),
    ("x-padding-method", "xPaddingMethod"),
    ("uplink-http-method", "uplinkHTTPMethod"),
    ("uplink-data-placement", "uplinkDataPlacement"),
    ("uplink-data-key", "uplinkDataKey"),
    ("uplink-chunk-size", "uplinkChunkSize"),
    ("session-placement", "sessionIDPlacement"),
    ("session-key", "sessionIDKey"),
    ("session-table", "sessionIDTable"),
    ("session-length", "sessionIDLength"),
    ("seq-placement", "seqPlacement"),
    ("seq-key", "seqKey"),
    ("sc-max-each-post-bytes", "scMaxEachPostBytes"),
    ("sc-min-posts-interval-ms", "scMinPostsIntervalMs"),
    ("sc-stream-up-server-secs", "scStreamUpServerSecs"),
    ("sc-max-buffered-posts", "scMaxBufferedPosts"),
    ("server-max-header-bytes", "serverMaxHeaderBytes"),
    ("congestion-controller", "congestionController"),
    ("reuse-settings", "xmux"),
    ("download-settings", "downloadSettings"),
];

const XMUX_KEYS: &[(&str, &str)] = &[
    ("max-concurrency", "maxConcurrency"),
    ("max-connections", "maxConnections"),
    ("c-max-reuse-times", "cMaxReuseTimes"),
    ("h-max-request-times", "hMaxRequestTimes"),
    ("h-max-reusable-secs", "hMaxReusableSecs"),
    ("h-keep-alive-period", "hKeepAlivePeriod"),
];

pub fn read(content: &str) -> Option<Collected> {
    let looks_like_clash = content.lines().any(|line| line.starts_with("proxies:"));
    let document = match ours_yaml::clash::parse(content) {
        Ok(document) => document,
        // A document that plainly is Clash's gets the line that broke it.
        Err(error) if looks_like_clash => {
            let mut collector = Collector::new("Clash");
            collector.skip(
                "",
                "the configuration".to_string(),
                format!("invalid Clash configuration: {error}"),
            );
            return Some(collector.finish());
        }
        Err(_) => return None,
    };
    let proxies = match get(&document, "proxies")? {
        Value::Array(proxies) => proxies.clone(),
        Value::Null => Vec::new(),
        _ => return None,
    };
    let mut collector = Collector::new("Clash");
    for (index, node) in proxies.iter().enumerate() {
        let proxy = normalize(&node.value, false);
        if !matches!(proxy, Value::Object(_)) {
            collector.skip("", collector.label(index, ""), "proxy is not a mapping");
            continue;
        }
        let name = string(&proxy, "name");
        let label = collector.label(index, &name);
        let kind = string(&proxy, "type").trim().to_lowercase();
        if PLUMBING.contains(&kind.as_str()) {
            if kind == "direct" {
                collector.direct(&name);
            } else {
                collector.discard(&name);
            }
            continue;
        }
        if let Some((_, reason)) = REMOVED.iter().find(|(removed, _)| *removed == kind) {
            collector.skip(&name, label, *reason);
            continue;
        }
        match build(&kind, &proxy) {
            Ok(outbound) => collector.add(&name, &name, label, xhttp_over_quic(outbound)),
            Err(reason) => collector.skip(&name, label, reason),
        }
    }
    if let Some(Value::Array(groups)) = get(&document, "proxy-groups") {
        for (index, node) in groups.iter().enumerate() {
            read_group(&mut collector, &normalize(&node.value, false), index);
        }
    }
    Some(collector.finish())
}

/// What a group may list beside proxies and other groups: no servers.
const BUILT_IN: &[&str] = &[
    "DIRECT",
    "REJECT",
    "REJECT-DROP",
    "PASS",
    "COMPATIBLE",
    "GLOBAL",
];

/// One of `proxy-groups`: its members and how Clash chooses among them.
fn read_group(collector: &mut Collector, group: &Value, index: usize) {
    let name = string(group, "name");
    if name.is_empty() {
        return;
    }
    let members: Vec<String> = strings(group, "proxies")
        .into_iter()
        .filter(|member| !BUILT_IN.contains(&member.to_uppercase().as_str()))
        .collect();
    let seconds = number(group, "interval");
    let probe = common::probe(
        &string(group, "url"),
        &if seconds > 0 {
            format!("{seconds}s")
        } else {
            String::new()
        },
        number(group, "tolerance"),
    );
    let rank = match string(group, "type").trim().to_lowercase().as_str() {
        "select" => Value::Null,
        "url-test" => common::rank("delay", Object::new().object("probe", probe)),
        "fallback" => common::rank("order", Object::new().object("probe", probe)),
        "load-balance" => {
            let spread = match string(group, "strategy").as_str() {
                "round-robin" => "round-robin",
                "sticky-sessions" => "sticky",
                _ => "hash",
            };
            common::rank(
                "order",
                Object::new()
                    .string("pick", "all")
                    .string("spread", spread)
                    .object("probe", probe),
            )
        }
        // A relay is a chain, not a choice.
        other => {
            collector.skip(
                "",
                format!("Clash group {} ({name})", index + 1),
                format!("group type {other} is not supported"),
            );
            return;
        }
    };
    collector.group(&name, members, rank);
}

/// Option names in lower case with `-` for `_`, as Clash matches them.
fn normalize(value: &Value, verbatim: bool) -> Value {
    match value {
        Value::Object(members) => Value::Object(
            members
                .iter()
                .map(|member| {
                    let key = if verbatim {
                        member.key.clone()
                    } else {
                        member.key.to_lowercase().replace('_', "-")
                    };
                    let child = normalize(&member.value.value, VERBATIM.contains(&key.as_str()));
                    Member::new(key, child)
                })
                .collect(),
        ),
        Value::Array(items) => Value::Array(
            items
                .iter()
                .map(|item| Node::new(normalize(&item.value, verbatim)))
                .collect(),
        ),
        other => other.clone(),
    }
}

fn get<'a>(value: &'a Value, key: &str) -> Option<&'a Value> {
    match value {
        Value::Object(members) => members
            .iter()
            .rev()
            .find(|member| member.key == key)
            .map(|member| &member.value.value),
        _ => None,
    }
}

/// A text option a generator may have written as a number or a boolean.
fn string(value: &Value, key: &str) -> String {
    match get(value, key) {
        Some(Value::String(text)) => text.clone(),
        Some(Value::Number(number)) => number.as_str().to_string(),
        Some(Value::Bool(flag)) => flag.to_string(),
        _ => String::new(),
    }
}

fn number(value: &Value, key: &str) -> i64 {
    string(value, key)
        .trim()
        .parse::<f64>()
        .map_or(0, |number| number as i64)
}

fn port(value: &Value, key: &str) -> u16 {
    string(value, key).trim().parse().unwrap_or(0)
}

fn flag(value: &Value, key: &str) -> bool {
    match get(value, key) {
        Some(Value::Bool(flag)) => *flag,
        Some(Value::String(text)) => matches!(
            text.trim().to_lowercase().as_str(),
            "true" | "1" | "yes" | "on"
        ),
        Some(Value::Number(number)) => number.as_str() != "0",
        _ => false,
    }
}

fn strings(value: &Value, key: &str) -> Vec<String> {
    match get(value, key) {
        Some(Value::Array(items)) => items
            .iter()
            .filter_map(|item| match &item.value {
                Value::String(text) => Some(text.clone()),
                Value::Number(number) => Some(number.as_str().to_string()),
                _ => None,
            })
            .collect(),
        Some(Value::String(text)) if !text.is_empty() => text
            .split(',')
            .map(|item| item.trim().to_string())
            .filter(|item| !item.is_empty())
            .collect(),
        _ => Vec::new(),
    }
}

fn is_set(value: Option<&Value>) -> bool {
    match value {
        None | Some(Value::Null) => false,
        Some(Value::Object(members)) => members
            .iter()
            .any(|member| is_set(Some(&member.value.value))),
        Some(Value::String(text)) => !text.is_empty(),
        Some(Value::Bool(flag)) => *flag,
        Some(Value::Number(number)) => number.as_str() != "0",
        Some(Value::Array(items)) => !items.is_empty(),
    }
}

fn lines(content: &str) -> Vec<String> {
    content
        .split('\n')
        .filter(|line| !line.trim().is_empty())
        .map(str::to_string)
        .collect()
}

/// The server, the dialer fields and, unless `udp` is on, TCP only: Clash proxies speak UDP only
/// when asked.
fn base(kind: &'static str, proxy: &Value) -> Result<Outbound, String> {
    let server = string(proxy, "server");
    if server.is_empty() {
        return Err("missing server".to_string());
    }
    let port = port(proxy, "port");
    if port == 0 {
        return Err("missing port".to_string());
    }
    let detour = string(proxy, "dialer-proxy");
    let detour = if matches!(
        detour.to_uppercase().as_str(),
        "DIRECT" | "GLOBAL" | "COMPATIBLE"
    ) {
        String::new()
    } else {
        detour
    };
    let mut outbound = Outbound::new(kind, &server, port).dial(|dial| {
        dial.string("interface", &string(proxy, "interface-name"))
            .flag("tcp_fast_open", flag(proxy, "tfo"))
            .flag("tcp_multi_path", flag(proxy, "mptcp"))
            .number("fwmark", number(proxy, "routing-mark"))
    });
    outbound.detour = detour;
    Ok(outbound)
}

fn udp(outbound: Outbound, proxy: &Value) -> Outbound {
    if flag(proxy, "udp") {
        outbound
    } else {
        outbound.string("network", "tcp")
    }
}

/// The layers of a handshake sing-box does not do, and conflicting server names.
fn check_tls(proxy: &Value) -> Result<(), String> {
    for layer in ["shadow-tls-opts", "restls-opts", "jls-opts"] {
        if is_set(get(proxy, layer)) {
            return Err(format!(
                "Clash {layer} changes the handshake and is not supported"
            ));
        }
    }
    let (servername, sni) = (string(proxy, "servername"), string(proxy, "sni"));
    if !servername.is_empty() && !sni.is_empty() && servername != sni {
        return Err("conflicting Clash sni and servername".to_string());
    }
    Ok(())
}

/// The TLS of a proxy; `always` for protocols that are TLS by definition.
fn tls(proxy: &Value, always: bool) -> Option<Object> {
    if !always && !flag(proxy, "tls") {
        return None;
    }
    let name = [
        string(proxy, "servername"),
        string(proxy, "sni"),
        string(proxy, "server"),
    ]
    .into_iter()
    .find(|name| !name.is_empty())
    .unwrap_or_default();
    let mut tls = Object::new()
        .string("sni", &name)
        .flag("insecure", flag(proxy, "skip-cert-verify"))
        .strings("alpn", &strings(proxy, "alpn"))
        .string("certificate_path", &string(proxy, "ca"))
        .strings("certificate", &lines(&string(proxy, "ca-str")));
    let reality = get(proxy, "reality-opts").filter(|reality| is_set(Some(reality)));
    let utls = common::utls(&string(proxy, "client-fingerprint"), "", reality.is_some())
        .unwrap_or_else(|_| Some(Object::new().string("fingerprint", "chrome")));
    tls = tls.block("utls", utls);
    if let Some(reality) = reality {
        tls = tls.block(
            "reality",
            Some(
                Object::new()
                    .string("public_key", &string(reality, "public-key"))
                    .string("short_id", &string(reality, "short-id")),
            ),
        );
    }
    if let Some(ech) = get(proxy, "ech-opts").filter(|ech| flag(ech, "enable")) {
        let mut options =
            Object::new().string("query_server_name", &string(ech, "query-server-name"));
        if let Some(list) = base64::engine::general_purpose::STANDARD
            .decode(string(ech, "config"))
            .ok()
            .filter(|list| !list.is_empty())
        {
            let encoded = base64::engine::general_purpose::STANDARD.encode(list);
            let mut pem = vec!["-----BEGIN ECH CONFIGS-----".to_string()];
            pem.extend(
                encoded
                    .as_bytes()
                    .chunks(64)
                    .map(|chunk| String::from_utf8_lossy(chunk).into_owned()),
            );
            pem.push("-----END ECH CONFIGS-----".to_string());
            options = options.strings("config", &pem);
        }
        tls = tls.block("ech", Some(options));
    }
    let mut client = Object::new();
    for (field, inline, path) in [
        ("certificate", "certificate", "certificate_path"),
        ("private-key", "key", "key_path"),
    ] {
        let value = string(proxy, field);
        client = if value.starts_with("-----BEGIN ") {
            client.strings(inline, &lines(&value))
        } else {
            client.string(path, &value)
        };
    }
    if !client.is_empty() {
        tls = tls.block("client", Some(client));
    }
    Some(tls)
}

fn quic_tls(proxy: &Value) -> Object {
    let mut tls = tls(proxy, true).unwrap_or_default();
    quic_security(&mut tls);
    tls
}

/// The `mux` block of a proxy that has `smux` on: the protocol, `h2mux` unless named.
fn mux(proxy: &Value) -> Option<(String, Object)> {
    let mux = get(proxy, "smux").filter(|mux| flag(mux, "enabled"))?;
    let brutal = get(mux, "brutal-opts")
        .filter(|brutal| flag(brutal, "enabled"))
        .map(|brutal| {
            Object::new()
                .number("up_mbps", bandwidth_mbps(&string(brutal, "up")))
                .number("down_mbps", bandwidth_mbps(&string(brutal, "down")))
        });
    let protocol = match string(mux, "protocol") {
        protocol if protocol.is_empty() => "h2mux".to_string(),
        protocol => protocol,
    };
    Some((
        protocol,
        Object::new()
            .number("max_connections", number(mux, "max-connections"))
            .number("min_streams", number(mux, "min-streams"))
            .number("max_streams", number(mux, "max-streams"))
            .flag("padding", flag(mux, "padding"))
            .block("brutal", brutal),
    ))
}

fn headers(value: Option<&Value>) -> Option<Object> {
    let Some(Value::Object(members)) = value else {
        return None;
    };
    let mut headers = Object::new();
    for member in members {
        if let Value::String(text) = &member.value.value {
            headers.insert(&member.key, Value::String(text.clone()));
        }
    }
    (!headers.is_empty()).then_some(headers)
}

fn transport(proxy: &Value) -> Result<Option<Transport>, String> {
    let empty = Value::Object(Vec::new());
    let options = |key: &str| get(proxy, key).unwrap_or(&empty).clone();
    match string(proxy, "network").as_str() {
        "" | "tcp" | "raw" => Ok(None),
        "http" => Err("Clash HTTP masquerading is not supported".to_string()),
        "h2" => {
            let h2 = options("h2-opts");
            Ok(Some(Transport::new(
                "http",
                Object::new()
                    .strings("host", &strings(&h2, "host"))
                    .string("path", &string(&h2, "path")),
            )))
        }
        "grpc" => Ok(Some(Transport::new(
            "grpc",
            Object::new().string(
                "service_name",
                &string(&options("grpc-opts"), "grpc-service-name"),
            ),
        ))),
        "ws" => {
            let ws = options("ws-opts");
            let headers =
                headers(get(&ws, "headers")).or_else(|| headers(get(proxy, "ws-headers")));
            let (path, early) = split_early_data(&string(&ws, "path"));
            let (mut max, mut name) = (
                number(&ws, "max-early-data"),
                string(&ws, "early-data-header-name"),
            );
            if early > 0 {
                max = early.into();
                name = "Sec-WebSocket-Protocol".to_string();
            }
            if flag(&ws, "v2ray-http-upgrade") {
                let host = headers
                    .as_ref()
                    .and_then(|headers| headers.get_str("Host"))
                    .unwrap_or("")
                    .to_string();
                return Ok(Some(Transport::new(
                    "httpupgrade",
                    Object::new()
                        .string("host", &host)
                        .string("path", &path)
                        .object("headers", headers),
                )));
            }
            Ok(Some(Transport::new(
                "ws",
                Object::new()
                    .string("path", &path)
                    .object("headers", headers)
                    .number("max_early_data", max)
                    .string("early_data_header_name", &name),
            )))
        }
        "xhttp" => {
            let renamed = rename(&options("xhttp-opts"), XHTTP_KEYS);
            let renamed = match renamed {
                Value::Object(members) => Value::Object(
                    members
                        .into_iter()
                        .map(|member| {
                            if member.key == "xmux" {
                                Member::new("xmux", rename(&member.value.value, XMUX_KEYS))
                            } else {
                                member
                            }
                        })
                        .collect(),
                ),
                other => other,
            };
            Ok(Some(xhttp::Settings::from_object(&renamed)?.transport()?))
        }
        other => Err(format!("unsupported Clash transport: {other}")),
    }
}

fn rename(value: &Value, names: &[(&str, &str)]) -> Value {
    match value {
        Value::Object(members) => Value::Object(
            members
                .iter()
                .map(|member| {
                    let key = names
                        .iter()
                        .find(|(from, _)| *from == member.key)
                        .map_or(member.key.as_str(), |(_, to)| to);
                    Member::new(key, member.value.value.clone())
                })
                .collect(),
        ),
        other => other.clone(),
    }
}

fn build(kind: &str, proxy: &Value) -> Result<Outbound, String> {
    match kind {
        "ss" | "shadowsocks" => shadowsocks(proxy),
        "vless" => vless(proxy),
        "trojan" => trojan(proxy),
        "hysteria" => hysteria(proxy),
        "hysteria2" | "hy2" => hysteria2(proxy),
        "tuic" => tuic(proxy),
        "anytls" => anytls(proxy),
        "socks5" => socks(proxy),
        "http" => http(proxy),
        "vmess" | "snell" | "mieru" | "ssh" | "trusttunnel" => {
            Err(format!("protocol {kind} is not supported"))
        }
        _ => Err(format!("unsupported proxy type: {}", string(proxy, "type"))),
    }
}

fn shadowsocks(proxy: &Value) -> Result<Outbound, String> {
    let outbound = base("shadowsocks", proxy)?;
    let cipher = string(proxy, "cipher");
    if cipher.is_empty() {
        return Err("missing cipher".to_string());
    }
    let opts = get(proxy, "plugin-opts").cloned().unwrap_or(Value::Null);
    let (plugin, arguments) = match string(proxy, "plugin").as_str() {
        "" => (String::new(), Vec::new()),
        "obfs" | "obfs-local" | "simple-obfs" => {
            let mut arguments = Vec::new();
            for (key, prefix) in [("mode", "obfs="), ("host", "obfs-host=")] {
                let value = string(&opts, key);
                if !value.is_empty() {
                    arguments.push(format!("{prefix}{value}"));
                }
            }
            ("obfs-local".to_string(), arguments)
        }
        "v2ray-plugin" => {
            let mut arguments = Vec::new();
            for key in ["mode", "host", "path"] {
                let value = string(&opts, key);
                if !value.is_empty() {
                    arguments.push(format!("{key}={value}"));
                }
            }
            if flag(&opts, "tls") {
                arguments.push("tls".to_string());
            }
            arguments.push(if flag(&opts, "mux") { "mux=1" } else { "mux=0" }.to_string());
            ("v2ray-plugin".to_string(), arguments)
        }
        other => return Err(format!("unsupported Shadowsocks plugin: {other}")),
    };
    if !plugin.is_empty() {
        common::shadowsocks_plugin(&plugin, &arguments.join(";"))?;
    }
    let mut outbound = udp(outbound, proxy)
        .string("password", &string(proxy, "password"))
        .string("method", if cipher == "dummy" { "none" } else { &cipher })
        .string("plugin", &plugin)
        .string("plugin_opts", &arguments.join(";"))
        .mux(mux(proxy));
    if flag(proxy, "udp-over-tcp") {
        let version = number(proxy, "udp-over-tcp-version");
        outbound = outbound.block(
            "udp_over_tcp",
            Some(Object::new().number("version", if version == 0 { 2 } else { version })),
        );
    }
    Ok(outbound)
}

fn vless(proxy: &Value) -> Result<Outbound, String> {
    let outbound = base("vless", proxy)?;
    let uuid = string(proxy, "uuid");
    if uuid.is_empty() {
        return Err("missing uuid".to_string());
    }
    check_tls(proxy)?;
    let flow = common::vless_flow(&string(proxy, "flow"))?;
    let transport = transport(proxy)?;
    let tls = tls(proxy, false);
    let encryption = common::vless_encryption(&string(proxy, "encryption"));
    common::check_vision(&flow, &encryption, tls.as_ref(), transport.as_ref())?;
    let encoding = match string(proxy, "packet-encoding").as_str() {
        "packet" => "packetaddr".to_string(),
        "" if flag(proxy, "packet-addr") => "packetaddr".to_string(),
        other => other.to_string(),
    };
    Ok(udp(outbound, proxy)
        .string("uuid", &uuid)
        .string("flow", &flow)
        .string("encryption", &encryption)
        .string("packet_encoding", &encoding)
        .tls(tls)
        .mux(mux(proxy))
        .transport(transport))
}

fn trojan(proxy: &Value) -> Result<Outbound, String> {
    let outbound = base("trojan", proxy)?;
    let password = string(proxy, "password");
    if password.is_empty() {
        return Err("missing password".to_string());
    }
    check_tls(proxy)?;
    if get(proxy, "ss-opts").is_some_and(|ss| flag(ss, "enabled")) {
        return Err("trojan-go Shadowsocks layer is not supported".to_string());
    }
    let transport = transport(proxy)?;
    Ok(udp(outbound, proxy)
        .string("password", &password)
        .tls(tls(proxy, true))
        .mux(mux(proxy))
        .transport(transport))
}

fn hysteria(proxy: &Value) -> Result<Outbound, String> {
    let outbound = base("hysteria", proxy)?;
    check_tls(proxy)?;
    for protocol in [string(proxy, "protocol"), string(proxy, "obfs-protocol")] {
        if !matches!(protocol.as_str(), "" | "udp") {
            return Err(format!("unsupported Hysteria protocol: {protocol}"));
        }
    }
    let mut outbound = outbound
        .dial(|dial| dial.flag("tcp_fast_open", flag(proxy, "fast-open")))
        .strings("server_ports", &port_ranges(&string(proxy, "ports")));
    let hop = number(proxy, "hop-interval");
    if hop > 0 {
        outbound = outbound.string("hop_interval", &format!("{hop}s"));
    }
    for (key, value) in [("up", string(proxy, "up")), ("down", string(proxy, "down"))] {
        let mbps = bandwidth_mbps(&value);
        if mbps > 0 {
            outbound = outbound.string(key, &format!("{mbps} Mbps"));
        }
    }
    let auth = string(proxy, "auth");
    Ok(outbound
        .number("up_mbps", number(proxy, "up-speed"))
        .number("down_mbps", number(proxy, "down-speed"))
        .string("obfs", &string(proxy, "obfs"))
        .string(
            "auth",
            &if auth.is_empty() {
                String::new()
            } else {
                base64::engine::general_purpose::STANDARD.encode(auth)
            },
        )
        .string("auth_str", &string(proxy, "auth-str"))
        .number("recv_window_conn", number(proxy, "recv-window-conn"))
        .number("recv_window", number(proxy, "recv-window"))
        .flag(
            "disable_mtu_discovery",
            flag(proxy, "disable-mtu-discovery"),
        )
        .tls(Some(quic_tls(proxy))))
}

fn hysteria2(proxy: &Value) -> Result<Outbound, String> {
    let outbound = base("hysteria2", proxy)?;
    check_tls(proxy)?;
    let (hop, hop_max) = common::hop_interval(&string(proxy, "hop-interval"))?;
    let mut outbound = outbound
        .strings("server_ports", &port_ranges(&string(proxy, "ports")))
        .string("hop_interval", hop.as_deref().unwrap_or(""))
        .string("hop_interval_max", hop_max.as_deref().unwrap_or(""))
        .number("up_mbps", bandwidth_mbps(&string(proxy, "up")))
        .number("down_mbps", bandwidth_mbps(&string(proxy, "down")))
        .string("password", &string(proxy, "password"));
    let obfs = string(proxy, "obfs");
    if !obfs.is_empty() {
        if obfs != "salamander" && obfs != "gecko" {
            return Err(format!("unsupported Hysteria 2 obfuscation: {obfs}"));
        }
        outbound = outbound.object(
            "obfs",
            Some(
                Object::new()
                    .string("type", &obfs)
                    .string("password", &string(proxy, "obfs-password")),
            ),
        );
    }
    Ok(outbound.tls(Some(quic_tls(proxy))))
}

fn tuic(proxy: &Value) -> Result<Outbound, String> {
    let mut outbound = base("tuic", proxy)?;
    check_tls(proxy)?;
    if !string(proxy, "token").is_empty() {
        return Err("TUIC v4 is not supported".to_string());
    }
    let uuid = string(proxy, "uuid");
    if uuid.is_empty() {
        return Err("missing uuid".to_string());
    }
    let ip = string(proxy, "ip");
    if !ip.is_empty() {
        outbound = outbound.host(&ip);
    }
    let over_stream = flag(proxy, "udp-over-stream");
    let heartbeat = number(proxy, "heartbeat-interval");
    let tls = quic_tls(proxy).flag("disable_sni", flag(proxy, "disable-sni"));
    let relay = if over_stream {
        String::new()
    } else {
        string(proxy, "udp-relay-mode")
    };
    Ok(outbound
        .dial(|dial| dial.flag("tcp_fast_open", flag(proxy, "fast-open")))
        .string("uuid", &uuid)
        .string("password", &string(proxy, "password"))
        .string(
            "congestion_control",
            &string(proxy, "congestion-controller"),
        )
        .string("udp_relay_mode", &relay)
        .flag("udp_over_stream", over_stream)
        .flag("zero_rtt_handshake", flag(proxy, "reduce-rtt"))
        .string(
            "heartbeat",
            &if heartbeat > 0 {
                format!("{heartbeat}ms")
            } else {
                String::new()
            },
        )
        .tls(Some(tls)))
}

fn anytls(proxy: &Value) -> Result<Outbound, String> {
    let outbound = base("anytls", proxy)?;
    let password = string(proxy, "password");
    if password.is_empty() {
        return Err("missing password".to_string());
    }
    check_tls(proxy)?;
    let seconds = |key: &str| {
        let value = number(proxy, key);
        if value > 0 {
            format!("{value}s")
        } else {
            String::new()
        }
    };
    Ok(outbound
        .string("password", &password)
        .string(
            "idle_session_check_interval",
            &seconds("idle-session-check-interval"),
        )
        .string("idle_session_timeout", &seconds("idle-session-timeout"))
        .number("min_idle_session", number(proxy, "min-idle-session"))
        .tls(tls(proxy, true)))
}

fn socks(proxy: &Value) -> Result<Outbound, String> {
    let outbound = base("socks", proxy)?;
    if flag(proxy, "tls") {
        return Err("SOCKS over TLS is not supported".to_string());
    }
    Ok(udp(outbound, proxy)
        .string("version", "5")
        .string("username", &string(proxy, "username"))
        .string("password", &string(proxy, "password")))
}

fn http(proxy: &Value) -> Result<Outbound, String> {
    let outbound = base("http", proxy)?;
    check_tls(proxy)?;
    Ok(outbound
        .string("username", &string(proxy, "username"))
        .string("password", &string(proxy, "password"))
        .tls(tls(proxy, false))
        .object("headers", headers(get(proxy, "headers"))))
}
