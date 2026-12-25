//! Share links of the proxy inbounds' users, as v2rayN, NekoBox, Hiddify and the Xray and
//! sing-box link importers read them: `vless://` (Xray's VMessAEAD/VLESS share link proposal),
//! `hysteria2://` (Hysteria 2's URI scheme), `tuic://` (as v2rayN and NekoBox write it).

use base64::Engine;
use ours_json::Value;

/// The inbound protocols that have links.
pub const PROTOCOLS: &[&str] = &["vless", "hysteria2", "tuic"];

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

fn text<'a>(value: &'a Value, key: &str) -> &'a str {
    match get(value, key) {
        Some(Value::String(text)) => text,
        _ => "",
    }
}

/// A list the runtime view writes as one string when it holds one item.
fn texts(value: &Value, key: &str) -> Vec<String> {
    match get(value, key) {
        Some(Value::String(text)) => vec![text.clone()],
        Some(Value::Array(items)) => items
            .iter()
            .filter_map(|item| {
                if let Value::String(text) = &item.value {
                    Some(text.clone())
                } else {
                    None
                }
            })
            .collect(),
        _ => Vec::new(),
    }
}

fn port(value: &Value) -> u64 {
    match get(value, "listen_port") {
        Some(Value::Number(number)) => number.as_str().parse().unwrap_or(0),
        _ => 0,
    }
}

/// RFC 3986 percent-encoding of everything but the unreserved characters.
pub fn escape(text: &str) -> String {
    let mut out = String::new();
    for byte in text.bytes() {
        if byte.is_ascii_alphanumeric() || b"-._~".contains(&byte) {
            out.push(byte as char);
        } else {
            out.push_str(&format!("%{byte:02X}"));
        }
    }
    out
}

fn query(pairs: &[(&str, String)]) -> String {
    pairs
        .iter()
        .filter(|(_, value)| !value.is_empty())
        .map(|(key, value)| format!("{key}={}", escape(value)))
        .collect::<Vec<_>>()
        .join("&")
}

fn authority(host: &str, port: u64) -> String {
    if host.contains(':') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    }
}

/// The REALITY public key of the inbound's private one, as clients take it.
fn reality_public(private: &str) -> Result<String, String> {
    let engine = base64::engine::general_purpose::URL_SAFE_NO_PAD;
    let bytes: [u8; 32] = engine
        .decode(private.trim_end_matches('='))
        .ok()
        .and_then(|bytes| bytes.try_into().ok())
        .ok_or("tls.reality.private_key: not 32 bytes of base64url")?;
    let public = x25519_dalek::PublicKey::from(&x25519_dalek::StaticSecret::from(bytes));
    Ok(engine.encode(public.as_bytes()))
}

/// The host a client is given when the request names none: the certificate's name, unless it
/// is REALITY's borrowed one.
pub fn default_host(inbound: &Value) -> Option<String> {
    let tls = get(inbound, "tls")?;
    if get(tls, "reality").is_some() {
        return None;
    }
    Some(text(tls, "sni").to_string()).filter(|name| !name.is_empty())
}

fn vless(protocol: &Value, inbound: &Value, user: &Value, host: &str) -> Result<String, String> {
    let decryption = text(protocol, "decryption");
    if !decryption.is_empty() && decryption != "none" {
        return Err("vless: VLESS Encryption has no share link here: give the client its encryption string by hand".into());
    }
    let mut pairs = vec![("encryption", "none".to_string())];
    let tls = get(inbound, "tls");
    match tls.and_then(|tls| get(tls, "reality")) {
        Some(reality) => {
            pairs.push(("security", "reality".into()));
            pairs.push((
                "sni",
                text(tls.expect("reality is in tls"), "sni").to_string(),
            ));
            pairs.push(("fp", "chrome".into()));
            pairs.push(("pbk", reality_public(text(reality, "private_key"))?));
            pairs.push((
                "sid",
                texts(reality, "short_id")
                    .into_iter()
                    .next()
                    .unwrap_or_default(),
            ));
        }
        None if tls.is_some() => {
            let tls = tls.expect("checked");
            pairs.push(("security", "tls".into()));
            pairs.push(("sni", text(tls, "sni").to_string()));
            pairs.push(("alpn", texts(tls, "alpn").join(",")));
        }
        None => pairs.push(("security", "none".into())),
    }
    pairs.push(("flow", text(user, "flow").to_string()));
    match get(inbound, "transport") {
        None => pairs.push(("type", "tcp".into())),
        Some(transport) => {
            let Value::Object(members) = transport else {
                return Err("vless: transport: not an object".into());
            };
            let member = members.first().ok_or("vless: transport: empty")?;
            let options = &member.value.value;
            let header_host = get(options, "headers")
                .map(|headers| text(headers, "Host").to_string())
                .unwrap_or_default();
            match member.key.as_str() {
                "ws" | "httpupgrade" => {
                    pairs.push(("type", member.key.clone()));
                    pairs.push(("path", text(options, "path").to_string()));
                    pairs.push((
                        "host",
                        if header_host.is_empty() {
                            text(options, "host").to_string()
                        } else {
                            header_host
                        },
                    ));
                }
                "grpc" => {
                    pairs.push(("type", "grpc".into()));
                    pairs.push(("serviceName", text(options, "service_name").to_string()));
                }
                "http" => {
                    pairs.push(("type", "http".into()));
                    pairs.push(("path", text(options, "path").to_string()));
                    pairs.push(("host", texts(options, "host").join(",")));
                }
                "xhttp" => {
                    pairs.push(("type", "xhttp".into()));
                    pairs.push(("path", text(options, "path").to_string()));
                    pairs.push(("host", text(options, "host").to_string()));
                    pairs.push(("mode", text(options, "mode").to_string()));
                }
                other => return Err(format!("vless: transport `{other}` has no share link")),
            }
        }
    }
    Ok(format!(
        "vless://{}@{}?{}",
        text(user, "uuid"),
        authority(host, port(protocol)),
        query(&pairs)
    ))
}

fn tls_pairs(inbound: &Value) -> Vec<(&'static str, String)> {
    let Some(tls) = get(inbound, "tls") else {
        return Vec::new();
    };
    vec![
        ("sni", text(tls, "sni").to_string()),
        ("alpn", texts(tls, "alpn").join(",")),
    ]
}

fn hysteria2(
    protocol: &Value,
    inbound: &Value,
    user: &Value,
    host: &str,
) -> Result<String, String> {
    let mut pairs = tls_pairs(inbound);
    // The kind is the key: `obfs: {salamander: {password}}`.
    if let Some(Value::Object(kinds)) = get(protocol, "obfs")
        && let Some(kind) = kinds.first()
    {
        pairs.push(("obfs", kind.key.clone()));
        pairs.push((
            "obfs-password",
            text(&kind.value.value, "password").to_string(),
        ));
    }
    Ok(format!(
        "hysteria2://{}@{}/?{}",
        escape(text(user, "password")),
        authority(host, port(protocol)),
        query(&pairs)
    ))
}

fn tuic(protocol: &Value, inbound: &Value, user: &Value, host: &str) -> Result<String, String> {
    let mut pairs = vec![
        (
            "congestion_control",
            Some(text(protocol, "congestion_control"))
                .filter(|control| !control.is_empty())
                .unwrap_or("cubic")
                .to_string(),
        ),
        ("udp_relay_mode", "native".to_string()),
    ];
    pairs.extend(tls_pairs(inbound));
    Ok(format!(
        "tuic://{}:{}@{}?{}",
        text(user, "uuid"),
        escape(text(user, "password")),
        authority(host, port(protocol)),
        query(&pairs)
    ))
}

/// A user of an inbound; one without a name is `user1`, `user2`, … by its place.
#[derive(Clone)]
pub struct User {
    pub name: String,
    pub enabled: bool,
    /// As the runtime view has it.
    pub value: Value,
}

/// The link of `user` of the inbound `inbound` (its runtime view: `type`, the protocol block,
/// `tls`, `transport`).
pub fn link(inbound: &Value, user: &User, host: &str) -> Result<String, String> {
    let kind = kind(inbound);
    let protocol = get(inbound, kind).ok_or_else(|| format!("{kind}: no options"))?;
    let link = match kind {
        "vless" => vless(protocol, inbound, &user.value, host)?,
        "hysteria2" => hysteria2(protocol, inbound, &user.value, host)?,
        "tuic" => tuic(protocol, inbound, &user.value, host)?,
        other => {
            return Err(format!(
                "{other}: no share links for this protocol (only {})",
                PROTOCOLS.join(", ")
            ));
        }
    };
    Ok(format!("{link}#{}", escape(&user.name)))
}

/// A subscription: the links one per line, in base64, as v2rayN serves and reads one.
pub fn subscription(links: &[String]) -> String {
    base64::engine::general_purpose::STANDARD.encode(links.join("\n"))
}

/// The inbound's protocol.
pub fn kind(inbound: &Value) -> &str {
    text(inbound, "type")
}

/// The users of an inbound, in their order.
pub fn users(inbound: &Value) -> Vec<User> {
    let Some(Value::Array(users)) =
        get(inbound, kind(inbound)).and_then(|protocol| get(protocol, "users"))
    else {
        return Vec::new();
    };
    users
        .iter()
        .enumerate()
        .map(|(index, user)| User {
            name: Some(text(&user.value, "name").to_string())
                .filter(|name| !name.is_empty())
                .unwrap_or_else(|| format!("user{}", index + 1)),
            enabled: get(&user.value, "enabled") != Some(&Value::Bool(false)),
            value: user.value.clone(),
        })
        .collect()
}

/// What a new user of `inbound` signs in with, by key: Vision where its first user has it, or
/// where REALITY leaves nothing else to hide TLS in TLS.
pub fn new_credentials(inbound: &Value) -> Vec<(&'static str, String)> {
    const VISION: &str = "xtls-rprx-vision";
    match kind(inbound) {
        "vless" => {
            let reality = get(inbound, "tls").is_some_and(|tls| get(tls, "reality").is_some());
            let vision = users(inbound)
                .first()
                .is_some_and(|user| text(&user.value, "flow") == VISION)
                || reality && get(inbound, "transport").is_none();
            let mut user = vec![("uuid", uuid())];
            if vision {
                user.push(("flow", VISION.to_string()));
            }
            user
        }
        "tuic" => vec![("uuid", uuid()), ("password", password())],
        _ => vec![("password", password())],
    }
}

/// A random UUID, version 4.
pub fn uuid() -> String {
    let random = ours_wireguard::keys::random();
    let mut bytes = [0; 16];
    bytes.copy_from_slice(&random[..16]);
    bytes[6] = (bytes[6] & 0x0f) | 0x40;
    bytes[8] = (bytes[8] & 0x3f) | 0x80;
    let hex = hex(&bytes);
    format!(
        "{}-{}-{}-{}-{}",
        &hex[..8],
        &hex[8..12],
        &hex[12..16],
        &hex[16..20],
        &hex[20..]
    )
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

/// 24 characters of base64url.
fn password() -> String {
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(&ours_wireguard::keys::random()[..18])
}

/// A key pair and a short id for `reality`.
pub fn reality_keys() -> Result<[(&'static str, String); 3], String> {
    let private =
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(ours_wireguard::keys::generate());
    let public = reality_public(&private)?;
    let short_id = hex(&ours_wireguard::keys::random()[..8]);
    Ok([
        ("private_key", private),
        ("public_key", public),
        ("short_id", short_id),
    ])
}
