//! A list of share links, one per line: what most providers hand out.

use crate::collector::{Collected, Collector};
use crate::common::{
    self, bandwidth_mbps, port_ranges, quic_security, split_early_data, xhttp_over_quic,
};
use crate::json::{Object, Outbound, Transport};
use crate::url::{self, Link, Query};
use crate::xhttp;

const FORMAT: &str = "share links";

pub fn read(content: &str) -> Option<Collected> {
    let lines: Vec<&str> = content.lines().collect();
    if !lines.iter().any(|line| line.contains("://")) {
        return None;
    }
    let mut collector = Collector::new(FORMAT);
    for (index, line) in lines.iter().enumerate() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        match parse(line) {
            Ok((name, outbound)) => {
                let label = collector.label(index, &name);
                collector.add(&name, &name, label, outbound);
            }
            Err(reason) => collector.skip("", label(index, line), reason),
        }
    }
    Some(collector.finish())
}

/// Names a link for a report without repeating it: it carries the address and the credentials.
fn label(index: usize, line: &str) -> String {
    let scheme = line
        .split_once("://")
        .map_or("", |(scheme, _)| scheme)
        .to_lowercase();
    match url::parse(line)
        .ok()
        .map(|link| link.fragment)
        .filter(|fragment| !fragment.is_empty())
    {
        Some(fragment) => format!("link {} ({scheme}, {fragment})", index + 1),
        None => format!("link {} ({scheme})", index + 1),
    }
}

/// One share link: its name and the outbound.
pub fn parse(line: &str) -> Result<(String, Outbound), String> {
    let (scheme, _) = line.split_once("://").ok_or("not a share link")?;
    let link = match scheme.to_lowercase().as_str() {
        "http" | "https" => http(line)?,
        "socks" | "socks4" | "socks4a" | "socks5" | "socks5h" => socks(line)?,
        "tuic" => tuic(line)?,
        "trojan" => trojan(line)?,
        "vless" => vless(line)?,
        "hysteria" | "hy" => hysteria(line)?,
        "hy2" | "hysteria2" => hysteria2(line)?,
        "anytls" => anytls(line)?,
        "ss" => shadowsocks(line)?,
        // sing-box removed ShadowsocksR in 1.6.0.
        "ssr" => return Err("ShadowsocksR is not supported".to_string()),
        "vmess" | "http2" | "http3" | "naive+https" | "naive+quic" | "mieru" | "mierus" | "tt" => {
            return Err(format!("protocol {scheme} is not supported"));
        }
        _ => return Err(format!("unsupported scheme: {scheme}")),
    };
    Ok(link)
}

fn port(link: &Link, fallback: u16) -> Result<u16, String> {
    if link.port.is_empty() {
        return if fallback == 0 {
            Err("missing server port".to_string())
        } else {
            Ok(fallback)
        };
    }
    link.port
        .parse::<u16>()
        .ok()
        .filter(|port| *port != 0)
        .ok_or_else(|| format!("invalid server port: {}", link.port))
}

/// The server, the port and the parameters of a link, which every protocol needs.
fn endpoint(link: &Link, fallback: u16) -> Result<(String, u16, Query), String> {
    if link.host.is_empty() {
        return Err("missing server".to_string());
    }
    Ok((link.host.clone(), port(link, fallback)?, link.query()))
}

fn fast_open(outbound: Outbound, query: &Query) -> Outbound {
    let on = query.flag(&["tfo", "tcp-fast-open", "tcp_fast_open"]);
    outbound.dial(|dial| dial.flag("tcp_fast_open", on))
}

/// The TLS of a link. `always` for protocols that are TLS by definition, where `security` only
/// selects REALITY.
fn tls(query: &Query, server_name: &str, always: bool) -> Result<Option<Object>, String> {
    let security = query.get(&["security"]).to_lowercase();
    if !matches!(security.as_str(), "" | "none" | "tls" | "xtls" | "reality") {
        return Err(format!("unsupported security: {security}"));
    }
    if !(always || matches!(security.as_str(), "tls" | "xtls" | "reality")) {
        return Ok(None);
    }
    let name = query.get(&["sni", "peer", "servername"]);
    let mut tls = Object::new()
        .string("sni", if name.is_empty() { server_name } else { &name })
        .flag(
            "insecure",
            query.flag(&[
                "insecure",
                "allowInsecure",
                "allow_insecure",
                "skip-cert-verify",
            ]),
        )
        .strings("alpn", &query.list(&["alpn"]))
        .flag("disable_sni", query.flag(&["disable_sni", "nosni"]));
    let certificate = query.get(&["cert"]);
    if certificate.starts_with("-----BEGIN ") {
        // NekoBox and husi carry the certificate to trust in the link itself.
        let lines: Vec<String> = certificate
            .replace("\r\n", "\n")
            .split('\n')
            .map(str::to_string)
            .collect();
        tls = tls.strings("certificate", &lines);
    }
    tls = tls.block("ech", common::ech(&query.get(&["ech"])));
    let reality = security == "reality" || !query.get(&["pbk"]).is_empty();
    // Xray-core imitates Chrome when a link names no fingerprint.
    tls = tls.block(
        "utls",
        common::utls(&query.get(&["fp", "client-fingerprint"]), "chrome", reality)?,
    );
    if reality {
        let reality = Object::new()
            .string("public_key", &query.get(&["pbk", "public-key"]))
            .string("short_id", &query.get(&["sid", "short-id"]))
            .string("mldsa65_verify", &query.get(&["pqv"]));
        tls = tls.block("reality", Some(reality));
    } else {
        tls = tls
            .strings("verify_names", &query.list(&["vcn"]))
            .strings("certificate_sha256", &query.list(&["pcs"]));
    }
    Ok(Some(tls))
}

/// The transport of a link: Xray's parameter names and meanings.
fn transport(query: &Query, tls: Option<&mut Object>) -> Result<Option<Transport>, String> {
    let masks = query.get(&["fm"]);
    if !masks.is_empty() {
        let masks = ours_json::parse(masks.as_bytes())
            .map_err(|error| format!("invalid Xray finalmask: {}", error.message))?;
        if common::masks(&masks.value)?.is_some() {
            return Err("Xray finalmask salamander is not supported".to_string());
        }
    }
    let kind = query.get(&["type", "net"]).to_lowercase();
    let own_alpn = |tls: Option<&mut Object>| {
        // Xray-core asks for the transport's own ALPN whatever the link says; panels write
        // `h2,http/1.1` for every host, and HTTP/2 carries no WebSocket.
        if let Some(tls) = tls {
            tls.remove("alpn");
        }
    };
    match kind.as_str() {
        "" | "tcp" | "raw" | "none" => tcp_header(
            &query.get(&["headerType"]),
            &query.list(&["host"]),
            &query.get(&["path"]),
            tls.is_some(),
        ),
        "ws" | "websocket" => {
            let (path, mut early) = split_early_data(&query.get(&["path"]));
            let mut options = Object::new().string("path", &path);
            let host = match query.get(&["host"]) {
                // Without a host Xray-core asks for the TLS server name, which a CDN routes by.
                host if host.is_empty() => tls
                    .as_ref()
                    .and_then(|tls| tls.get_str("sni"))
                    .unwrap_or("")
                    .to_string(),
                host => host,
            };
            if !host.is_empty() {
                options = options.set("headers", Object::new().string("Host", &host).into_value());
            }
            // The length usually rides in the path, but some clients write it on its own.
            let ed = query.get(&["ed"]);
            if !ed.is_empty() {
                early = ed
                    .parse()
                    .map_err(|_| "invalid early data length".to_string())?;
            }
            if early > 0 {
                let header = query.get(&["eh"]);
                options = options.number("max_early_data", early).string(
                    "early_data_header_name",
                    if header.is_empty() {
                        "Sec-WebSocket-Protocol"
                    } else {
                        &header
                    },
                );
            }
            own_alpn(tls);
            Ok(Some(Transport::new("ws", options)))
        }
        "httpupgrade" => {
            let (path, _) = split_early_data(&query.get(&["path"]));
            own_alpn(tls);
            Ok(Some(Transport::new(
                "httpupgrade",
                Object::new()
                    .string("host", &query.get(&["host"]))
                    .string("path", &path),
            )))
        }
        "http" | "h2" | "h3" => {
            own_alpn(tls);
            Ok(Some(Transport::new(
                "http",
                Object::new()
                    .strings("host", &query.list(&["host"]))
                    .string("path", &query.get(&["path"])),
            )))
        }
        "grpc" | "gun" => {
            own_alpn(tls);
            Ok(Some(Transport::new(
                "grpc",
                Object::new().string(
                    "service_name",
                    &query.get(&["serviceName", "grpc-service-name", "servicename"]),
                ),
            )))
        }
        "xhttp" | "splithttp" => {
            let settings = xhttp::Settings::from_link(
                &query.get(&["host"]),
                &query.get(&["path"]),
                &query.get(&["mode"]),
                &query.get(&["extra"]),
            )?;
            Ok(Some(settings.transport()?))
        }
        "quic" => Err("unsupported QUIC transport".to_string()),
        _ => Err(format!(
            "unsupported transport: {}",
            query.get(&["type", "net"])
        )),
    }
}

/// Xray's TCP transport with an HTTP header is the HTTP transport without TLS; over TLS
/// that transport would speak HTTP/2.
fn tcp_header(
    header: &str,
    hosts: &[String],
    path: &str,
    tls: bool,
) -> Result<Option<Transport>, String> {
    match header {
        "" | "none" => Ok(None),
        "http" if tls => Err("unsupported TCP header over TLS: http".to_string()),
        "http" => {
            // Xray takes a list of paths and asks for one at random.
            let path = path.split(',').next().unwrap_or("");
            Ok(Some(Transport::new(
                "http",
                Object::new().strings("host", hosts).string("path", path),
            )))
        }
        _ => Err(format!("unsupported TCP header: {header}")),
    }
}

fn vless(line: &str) -> Result<(String, Outbound), String> {
    let link = url::parse(line)?;
    if link.username().is_empty() {
        return Err("missing uuid".to_string());
    }
    let (host, port, query) = endpoint(&link, 0)?;
    let flow = common::vless_flow(&query.get(&["flow"]))?;
    let mut tls = tls(&query, &host, false)?;
    let transport = transport(&query, tls.as_mut())?;
    let encryption = common::vless_encryption(&query.get(&["encryption"]));
    common::check_vision(&flow, &encryption, tls.as_ref(), transport.as_ref())?;
    if let Some(tls) = tls.as_mut()
        && tls.get("alpn").is_none()
        && transport
            .as_ref()
            .is_some_and(|transport| transport.kind == "xhttp")
    {
        // XHTTP runs over HTTP; offering no protocol gets what the CDN in front prefers.
        *tls = std::mem::take(tls).strings("alpn", &["h2".to_string(), "http/1.1".to_string()]);
    }
    let mut outbound = Outbound::new("vless", &host, port)
        .string("uuid", link.username())
        .string("flow", &flow)
        .string("encryption", &encryption);
    match query
        .get(&["packetEncoding", "packet_encoding", "packet-encoding"])
        .as_str()
    {
        "" | "none" => {}
        // The name NekoBox and mihomo give packetaddr.
        "packet" => outbound = outbound.string("packet_encoding", "packetaddr"),
        encoding => outbound = outbound.string("packet_encoding", encoding),
    }
    let outbound = fast_open(outbound.tls(tls).transport(transport), &query);
    Ok((link.fragment, xhttp_over_quic(outbound)))
}

fn trojan(line: &str) -> Result<(String, Outbound), String> {
    let link = url::parse(line)?;
    if link.username().is_empty() {
        return Err("missing password".to_string());
    }
    let (host, port, query) = endpoint(&link, 0)?;
    let mut tls = if query.get(&["security"]).eq_ignore_ascii_case("none") {
        None
    } else {
        tls(&query, &host, true)?
    };
    let transport = transport(&query, tls.as_mut())?;
    let outbound = Outbound::new("trojan", &host, port)
        .string("password", link.username())
        .tls(tls)
        .transport(transport);
    Ok((link.fragment, xhttp_over_quic(fast_open(outbound, &query))))
}

fn shadowsocks(line: &str) -> Result<(String, Outbound), String> {
    let (method, password, host, port, query, name) =
        shadowsocks_link(line.strip_prefix("ss://").unwrap_or(line))?;
    let kind = query.get(&["type", "net"]).to_lowercase();
    if !matches!(kind.as_str(), "" | "tcp" | "raw" | "none") {
        return Err(format!(
            "unsupported transport of Xray for Shadowsocks: {kind}"
        ));
    }
    let security = query.get(&["security"]);
    if !matches!(security.to_lowercase().as_str(), "" | "none") {
        return Err(format!(
            "unsupported security of Xray for Shadowsocks: {security}"
        ));
    }
    let mut outbound = Outbound::new("shadowsocks", &host, port)
        .string("method", &method)
        .string("password", &password);
    let plugin = query.get(&["plugin"]);
    if !plugin.is_empty() {
        let (name, arguments) = plugin.split_once(';').unwrap_or((&plugin, ""));
        if arguments.split(';').any(|argument| {
            argument
                .split('=')
                .next()
                .unwrap_or("")
                .trim()
                .eq_ignore_ascii_case("cert")
        }) {
            return Err("unsupported plugin option: cert names a file of this router".to_string());
        }
        let name = crate::common::shadowsocks_plugin(name, arguments)?;
        outbound = outbound
            .string("plugin", name)
            .string("plugin_opts", arguments);
    }
    if query.flag(&["udp-over-tcp"]) || query.get(&["uot"]) == "1" {
        outbound = outbound.block("udp_over_tcp", Some(Object::new().number("version", 2)));
    }
    Ok((name, outbound))
}

/// The three shapes of a Shadowsocks link: the original, all of `method:password@host:port` in
/// base64; SIP002, only the credentials in base64; and the plain one.
fn shadowsocks_link(body: &str) -> Result<(String, String, String, u16, Query, String), String> {
    let (body, fragment) = body.split_once('#').unwrap_or((body, ""));
    let (payload, mut query) = match body.split_once('?') {
        Some((payload, query)) => (payload, Some(query.to_string())),
        None => (body, None),
    };
    let decode = |text: &str| {
        crate::decode_base64(text).map(|bytes| String::from_utf8_lossy(&bytes).into_owned())
    };
    let (credentials, mut endpoint, encoded) = match payload.rsplit_once('@') {
        None => {
            let decoded = decode(payload).ok_or("invalid Shadowsocks link")?;
            // The password may itself contain an `@`, so the endpoint follows the last one.
            let (credentials, endpoint) =
                decoded.rsplit_once('@').ok_or("invalid Shadowsocks link")?;
            (credentials.to_string(), endpoint.to_string(), true)
        }
        Some((credentials, endpoint)) => match decode(credentials) {
            Some(decoded) => (decoded, endpoint.to_string(), true),
            None => (credentials.to_string(), endpoint.to_string(), false),
        },
    };
    // SIP002 separates the query from the port with a slash, and generators fold the path and
    // the query into an encoded payload.
    if let Some(cut) = endpoint.find(['/', '?', '#']) {
        let tail = endpoint[cut..].to_string();
        endpoint.truncate(cut);
        if let Some(inner) = tail.trim_start_matches('/').strip_prefix('?')
            && query.is_none()
        {
            query = Some(inner.to_string()).filter(|inner| !inner.is_empty());
        }
    }
    let (method, password) = credentials
        .split_once(':')
        .map(|(method, password)| (method.to_string(), password.to_string()))
        .ok_or("invalid Shadowsocks credentials")?;
    let (method, password) = if encoded {
        (method, password)
    } else {
        (
            url::unescape(&method).unwrap_or(method),
            url::unescape(&password).unwrap_or(password),
        )
    };
    let link = url::parse(&format!("ss://{endpoint}?{}", query.unwrap_or_default()))?;
    let (host, port, query) = endpoint_of(&link)?;
    let name = url::unescape(fragment).unwrap_or_else(|| fragment.to_string());
    Ok((method, password, host, port, query, name))
}

fn endpoint_of(link: &Link) -> Result<(String, u16, Query), String> {
    endpoint(link, 0)
}

fn socks(line: &str) -> Result<(String, Outbound), String> {
    let link = url::parse(line)?;
    if link.host.is_empty() || link.port.is_empty() {
        return Err("missing server or port".to_string());
    }
    let port = link
        .port
        .parse::<u16>()
        .ok()
        .filter(|port| *port != 0)
        .ok_or("invalid server port")?;
    let version = match link.scheme.as_str() {
        "socks4" => "4",
        "socks4a" => "4a",
        _ => "5",
    };
    let (mut username, mut password) = (
        link.username().to_string(),
        link.password().unwrap_or("").to_string(),
    );
    if link.password().is_none()
        && link.scheme == "socks"
        && let Some(decoded) =
            crate::decode_base64(&username).and_then(|bytes| String::from_utf8(bytes).ok())
        && let Some((user, pass)) = decoded.split_once(':')
    {
        // v2rayN writes `user:password` in base64.
        (username, password) = (user.to_string(), pass.to_string());
    }
    let outbound = Outbound::new("socks", &link.host, port)
        .string("version", version)
        .string("username", &username)
        .string("password", &password);
    Ok((link.fragment, outbound))
}

fn http(line: &str) -> Result<(String, Outbound), String> {
    let link = url::parse(line)?;
    if link.host.is_empty() {
        return Err("missing server".to_string());
    }
    // A subscription can also hold ordinary web links: only one naming a proxy endpoint by
    // credentials, an explicit port or a node name is a proxy.
    if link.user.is_none() && link.port.is_empty() && link.fragment.is_empty() {
        return Err("not an HTTP proxy link".to_string());
    }
    let https = link.scheme == "https";
    let port =
        port(&link, if https { 443 } else { 80 }).map_err(|_| "invalid server port".to_string())?;
    let mut outbound = Outbound::new("http", &link.host, port)
        .string("path", &link.path)
        .string("username", link.username())
        .string("password", link.password().unwrap_or(""));
    if https {
        outbound = outbound.tls(Some(Object::new()));
    }
    Ok((link.fragment, outbound))
}

fn anytls(line: &str) -> Result<(String, Outbound), String> {
    let link = url::parse(line)?;
    if link.username().is_empty() {
        return Err("missing password".to_string());
    }
    let (host, port, query) = endpoint(&link, 0)?;
    let tls = tls(&query, &host, true)?;
    let outbound = Outbound::new("anytls", &host, port)
        .string("password", link.username())
        .tls(tls);
    Ok((link.fragment, fast_open(outbound, &query)))
}

fn tuic(line: &str) -> Result<(String, Outbound), String> {
    let link = url::parse(line)?;
    if link.username().is_empty() {
        return Err("missing uuid".to_string());
    }
    let (host, port, query) = endpoint(&link, 0)?;
    let mut tls = tls(&query, &host, true)?.unwrap_or_default();
    quic_security(&mut tls);
    tls.remove("disable_sni");
    let tls = tls.flag("disable_sni", query.flag(&["disable_sni", "disable-sni"]));
    // A link with one credential rather than a pair is TUIC v4, whose handshake version 5
    // replaced; sing-box only speaks version 5.
    let Some(password) = link.password() else {
        return Err("TUIC v4 is not supported".to_string());
    };
    let over_stream = query.flag(&["udp_over_stream", "udp-over-stream"]);
    let mut outbound = Outbound::new("tuic", &host, port)
        .string("uuid", link.username())
        .string("password", password);
    if !over_stream {
        outbound = outbound.string(
            "udp_relay_mode",
            &query.get(&["udp_relay_mode", "udp-relay-mode"]),
        );
    }
    outbound = outbound.flag("udp_over_stream", over_stream).flag(
        "zero_rtt_handshake",
        query.flag(&["zero_rtt_handshake", "reduce_rtt", "reduce-rtt"]),
    );
    let control = query.get(&["congestion_control", "congestion-control"]);
    if control != "cubic" {
        outbound = outbound.string("congestion_control", &control);
    }
    let heartbeat = query.get(&["heartbeat_interval", "heartbeat-interval"]);
    if !heartbeat.is_empty() {
        let duration = ours_codec::types::Duration::parse(&heartbeat)
            .map_err(|error| format!("invalid heartbeat interval: {error}"))?;
        outbound = outbound.string("heartbeat", &duration.to_string());
    }
    Ok((link.fragment, fast_open(outbound.tls(Some(tls)), &query)))
}

fn hysteria(line: &str) -> Result<(String, Outbound), String> {
    let link = url::parse(line)?;
    let (host, port, query) = endpoint(&link, 0)?;
    let mut tls = tls(&query, &host, true)?.unwrap_or_default();
    quic_security(&mut tls);
    let certificate = query.get(&["ca_str", "ca-str"]);
    if !certificate.is_empty() {
        tls.insert("certificate", crate::json::strings(&[certificate]));
    }
    if !query.get(&["ca"]).is_empty() {
        return Err("unsupported option: ca names a file of this router".to_string());
    }
    let protocol = query.get(&["protocol"]).to_lowercase();
    if !matches!(protocol.as_str(), "" | "udp") {
        // faketcp and wechat-video are transports of the Hysteria client sing-box does not have.
        return Err(format!("unsupported Hysteria protocol: {protocol}"));
    }
    let mut outbound = Outbound::new("hysteria", &host, port)
        .string("auth_str", &query.get(&["auth", "auth_str", "auth-str"]))
        .string("obfs", &query.get(&["obfsParam", "obfs-param", "obfs"]))
        .number(
            "up_mbps",
            query
                .get(&["upmbps", "up_mbps"])
                .parse::<i64>()
                .unwrap_or(0),
        )
        .number(
            "down_mbps",
            query
                .get(&["downmbps", "down_mbps"])
                .parse::<i64>()
                .unwrap_or(0),
        );
    for (key, value) in [("up", query.get(&["up"])), ("down", query.get(&["down"]))] {
        let mbps = bandwidth_mbps(&value);
        if mbps > 0 {
            outbound = outbound.string(key, &format!("{mbps} Mbps"));
        }
    }
    Ok((link.fragment, fast_open(outbound.tls(Some(tls)), &query)))
}

fn hysteria2(line: &str) -> Result<(String, Outbound), String> {
    let (line, mut ports) = split_hop_ports(line);
    let link = url::parse(&line)?;
    // The Hysteria 2 URI leaves the port out when the server listens on 443.
    let (host, port, query) = endpoint(&link, 443)?;
    let mut tls = tls(&query, &host, true)?.unwrap_or_default();
    quic_security(&mut tls);
    if ports.is_empty() {
        // Some clients write the port hopping list as a parameter.
        ports = port_ranges(&query.get(&["mport"]));
    }
    let (hop, hop_max) = common::hop_interval(&query.get(&["hop-interval", "hopInterval"]))?;
    let mut password = link.username().to_string();
    if let Some(rest) = link.password().filter(|rest| !rest.is_empty()) {
        // Hysteria 2 authenticates with one string; a link that splits it around a colon
        // means all of it.
        password = format!("{password}:{rest}");
    }
    let mut outbound = Outbound::new("hysteria2", &host, port)
        .strings("server_ports", &ports)
        .string("hop_interval", hop.as_deref().unwrap_or(""))
        .string("hop_interval_max", hop_max.as_deref().unwrap_or(""))
        .number("up_mbps", bandwidth_mbps(&query.get(&["up"])))
        .number("down_mbps", bandwidth_mbps(&query.get(&["down"])))
        .string("password", &password);
    let obfs = query.get(&["obfs"]);
    if !obfs.is_empty() {
        if obfs != "salamander" && obfs != "gecko" {
            return Err(format!("unsupported obfuscation: {obfs}"));
        }
        outbound = outbound.object(
            "obfs",
            Some(
                Object::new()
                    .string("type", &obfs)
                    .string("password", &query.get(&["obfs-password", "obfs_password"])),
            ),
        );
    }
    Ok((link.fragment, outbound.tls(Some(tls))))
}

/// Takes a Hysteria port hopping list out of the authority, `host:443,20000-30000`, which is no
/// URL until it is gone.
fn split_hop_ports(line: &str) -> (String, Vec<String>) {
    let Some(scheme) = line.find("://") else {
        return (line.to_string(), Vec::new());
    };
    let (head, rest) = line.split_at(scheme + 3);
    let (authority, tail) = match rest.find(['/', '?', '#']) {
        Some(end) => rest.split_at(end),
        None => (rest, ""),
    };
    let (userinfo, authority) = match authority.rfind('@') {
        Some(at) => authority.split_at(at + 1),
        None => ("", authority),
    };
    if authority.contains(']') {
        return (line.to_string(), Vec::new());
    }
    let Some((host, ports)) = authority.rsplit_once(':') else {
        return (line.to_string(), Vec::new());
    };
    if !ports.contains([',', '-']) {
        return (line.to_string(), Vec::new());
    }
    let first = ports.split([',', '-']).next().unwrap_or("");
    if first.parse::<u16>().is_err() {
        return (line.to_string(), Vec::new());
    }
    (
        format!("{head}{userinfo}{host}:{first}{tail}"),
        port_ranges(ports),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn outbound(line: &str) -> String {
        ours_json::to_string_pretty(&parse(line).unwrap().1.into_value())
            .split_whitespace()
            .collect()
    }

    #[test]
    fn vless_reality() {
        let json = outbound(
            "vless://b831381d-6324-4d53-ad4f-8cda48b30811@de.example:443?security=reality&pbk=key&sid=ab&sni=www.example&flow=xtls-rprx-vision&type=tcp#DE",
        );
        assert!(
            json.contains(r#""reality":{"public_key":"key","short_id":"ab"}"#),
            "{json}"
        );
        let signed = outbound(
            "vless://b831381d-6324-4d53-ad4f-8cda48b30811@de.example:443?security=reality&pbk=key&sid=ab&pqv=verify-key&sni=www.example#DE",
        );
        assert!(
            signed.contains(
                r#""reality":{"public_key":"key","short_id":"ab","mldsa65_verify":"verify-key"}"#
            ),
            "{signed}"
        );
        assert!(
            json.contains(r#""utls":{"fingerprint":"chrome"}"#),
            "{json}"
        );
        assert!(json.contains(r#""flow":"xtls-rprx-vision""#), "{json}");
    }

    #[test]
    fn websocket_takes_early_data_and_drops_alpn() {
        let json = outbound(
            "trojan://pw@t.example:443?type=ws&path=%2Fws%3Fed%3D2048&alpn=h2,http/1.1&host=cdn.example#T",
        );
        assert!(
            json.contains(r#""max_early_data":2048"#)
                && json.contains(r#""path":"/ws""#)
                && !json.contains("alpn"),
            "{json}"
        );
    }

    #[test]
    fn shadowsocks_shapes() {
        let plain = parse("ss://2022-blake3-aes-128-gcm:pass@s.example:8388#S").unwrap();
        assert_eq!(plain.0, "S");
        let sip002 = outbound(
            "ss://YWVzLTI1Ni1nY206cGFzcw@s.example:8388/?plugin=obfs-local%3Bobfs%3Dhttp#S",
        );
        assert!(
            sip002.contains(r#""method":"aes-256-gcm""#)
                && sip002.contains(r#""plugin":{"obfs-local":"obfs=http"}"#),
            "{sip002}"
        );
        let legacy = outbound("ss://YWVzLTI1Ni1nY206cGFzc0BzLmV4YW1wbGU6ODM4OA#L");
        assert!(legacy.contains(r#""server":"s.example:8388""#), "{legacy}");
        let simple = outbound(
            "ss://YWVzLTI1Ni1nY206cGFzcw@s.example:8388/?plugin=simple-obfs%3Bobfs%3Dtls#S",
        );
        assert!(
            simple.contains(r#""plugin":{"obfs-local":"obfs=tls"}"#),
            "{simple}"
        );
        let v2ray = outbound(
            "ss://YWVzLTI1Ni1nY206cGFzcw@s.example:443/?plugin=v2ray-plugin%3Btls%3Bhost%3Dcdn.example#V",
        );
        assert!(
            v2ray.contains(r#""plugin":{"v2ray-plugin":"tls;host=cdn.example"}"#),
            "{v2ray}"
        );
        for (link, reason) in [
            (
                "ss://YWVzLTI1Ni1nY206cGFzcw@s.example:443/?plugin=v2ray-plugin%3Bmode%3Dquic#Q",
                "unsupported v2ray-plugin mode: quic",
            ),
            (
                "ss://YWVzLTI1Ni1nY206cGFzcw@s.example:443/?plugin=kcptun%3Bkey%3Dx#K",
                "unsupported Shadowsocks plugin: kcptun",
            ),
        ] {
            assert_eq!(parse(link).err().as_deref(), Some(reason), "{link}");
        }
    }

    #[test]
    fn hysteria2_port_hopping() {
        let json = outbound(
            "hy2://pw@h.example:443,20000-30000/?sni=h.example&obfs=salamander&obfs-password=o#H",
        );
        assert!(
            json.contains(r#""hop":{"ports":["443:443","20000:30000"]"#),
            "{json}"
        );
        assert!(
            json.contains(r#""obfs":{"salamander":{"password":"o"}}"#),
            "{json}"
        );
    }

    #[test]
    fn hysteria2_gecko() {
        let json = outbound("hysteria2://pw@h.example/?sni=h.example&obfs=gecko&obfs-password=o#G");
        assert!(
            json.contains(r#""obfs":{"gecko":{"password":"o"}}"#),
            "{json}"
        );
    }

    #[test]
    fn refusals_keep_the_rest() {
        assert!(parse("vmess://abc").unwrap_err().contains("not supported"));
        assert!(
            parse("tuic://uuid@t.example:443")
                .unwrap_err()
                .contains("TUIC v4")
        );
        assert!(
            parse("vless://u@v.example:443?flow=xtls-rprx-vision&type=ws&security=tls").is_err()
        );
        assert!(parse("https://example.com/page").is_err());
    }
}
