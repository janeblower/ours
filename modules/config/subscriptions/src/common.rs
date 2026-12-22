//! What several formats share: reading fingerprints, flows, port ranges and bandwidths as the
//! clients that write them do.
#![cfg_attr(
    not(all(feature = "links", feature = "xray", feature = "clash")),
    allow(dead_code, reason = "each format uses part of them")
)]

use ours_json::Value;

use crate::json::{Object, Outbound, Transport};

/// The fingerprints sing-box knows by these names.
const UTLS_FINGERPRINTS: &[&str] = &[
    "chrome",
    "firefox",
    "edge",
    "safari",
    "360",
    "qq",
    "ios",
    "android",
    "random",
    "randomized",
    "chrome_psk",
    "chrome_psk_shuffle",
    "chrome_padding_psk_shuffle",
    "chrome_pq",
    "chrome_pq_psk",
];

/// The fingerprints only Xray-core knows by name, by browser.
const XRAY_FINGERPRINTS: &[(&str, &str)] = &[
    ("hellochrome_", "chrome"),
    ("hellofirefox_", "firefox"),
    ("hellosafari_", "safari"),
    ("helloios_", "ios"),
    ("helloedge_", "edge"),
    ("hello360_", "360"),
    ("helloqq_", "qq"),
    ("helloandroid_", "android"),
    ("hellorandomized", "randomized"),
    ("randomizednoalpn", "randomized"),
];

/// A client fingerprint read as Xray-core reads it: `fallback` when there is none, and no
/// imitation for `unsafe`, `none` or an unknown name, except under REALITY, which needs one.
pub fn utls(name: &str, fallback: &str, reality: bool) -> Result<Option<Object>, String> {
    let mut name = name.trim().to_lowercase();
    if name.is_empty() {
        name = fallback.to_string();
    }
    let fingerprint = |name: &str| Some(Object::new().string("fingerprint", name));
    if UTLS_FINGERPRINTS.contains(&name.as_str()) {
        return Ok(fingerprint(&name));
    }
    if !name.is_empty() && !matches!(name.as_str(), "unsafe" | "hellogolang" | "none") {
        if let Some((_, browser)) = XRAY_FINGERPRINTS
            .iter()
            .find(|(prefix, _)| name.starts_with(prefix))
        {
            return Ok(fingerprint(browser));
        }
        if reality {
            return Err(format!(
                "unsupported fingerprint {name}, which REALITY needs"
            ));
        }
        return Ok(None);
    }
    // REALITY passes for the site it borrows only with a browser's hello.
    Ok(if reality { fingerprint("chrome") } else { None })
}

/// ECH of a share link or Xray-core's `echConfigList`: the configuration list in base64, or where
/// to ask for it. sing-box asks its own DNS for it.
pub fn ech(value: &str) -> Option<Object> {
    // Form decoding has made a space of every `+`.
    let value = value.replace(' ', "+");
    if value.is_empty() {
        return None;
    }
    if value.contains("://") {
        let mut options = Object::new();
        if let Some((name, _)) = value.split_once('+')
            && !name.contains("://")
        {
            options = options.string("query_server_name", name);
        }
        return Some(options);
    }
    use base64::Engine as _;
    use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD};
    let list = [&STANDARD, &STANDARD_NO_PAD, &URL_SAFE, &URL_SAFE_NO_PAD]
        .into_iter()
        .find_map(|engine| engine.decode(&value).ok().filter(|list| !list.is_empty()))?;
    let encoded = STANDARD.encode(list);
    let mut lines = vec!["-----BEGIN ECH CONFIGS-----".to_string()];
    lines.extend(
        encoded
            .as_bytes()
            .chunks(64)
            .map(|chunk| String::from_utf8_lossy(chunk).into_owned()),
    );
    lines.push("-----END ECH CONFIGS-----".to_string());
    Some(Object::new().strings("config", &lines))
}

/// What Xray's `finalmask` makes of the connection. Fragmenting and noise change how packets
/// are cut, which a server does not notice; Salamander is the `obfs` of Hysteria 2, and Gecko
/// when it has a `packetSize`; any other mask is a framing the server expects, and there is none
/// of those here.
pub fn masks(finalmask: &Value) -> Result<Option<Object>, String> {
    struct Mask {
        kind: String,
        password: String,
        packet_size: Option<Value>,
    }
    let of = |side: &str| -> Vec<Mask> {
        let Value::Object(sides) = finalmask else {
            return Vec::new();
        };
        let Some(Value::Array(masks)) = sides
            .iter()
            .find(|member| member.key == side)
            .map(|member| &member.value.value)
        else {
            return Vec::new();
        };
        let text = |mask: &Value, key: &str| match mask {
            Value::Object(members) => members
                .iter()
                .find(|member| member.key == key)
                .map(|member| member.value.value.clone()),
            _ => None,
        };
        masks
            .iter()
            .map(|mask| {
                let kind = match text(&mask.value, "type") {
                    Some(Value::String(kind)) => kind,
                    _ => String::new(),
                };
                let settings = text(&mask.value, "settings");
                let password = match settings
                    .as_ref()
                    .and_then(|settings| text(settings, "password"))
                {
                    Some(Value::String(password)) => password,
                    _ => String::new(),
                };
                let packet_size = settings
                    .as_ref()
                    .and_then(|settings| text(settings, "packetSize"));
                Mask {
                    kind,
                    password,
                    packet_size,
                }
            })
            .collect()
    };
    let unsupported = |kind: &str| Err(format!("Xray finalmask {kind} is not supported"));
    if let Some(mask) = of("tcp").into_iter().find(|mask| mask.kind != "fragment") {
        return unsupported(&mask.kind);
    }
    let udp: Vec<Mask> = of("udp")
        .into_iter()
        .filter(|mask| mask.kind != "noise")
        .collect();
    match udp.as_slice() {
        [] => Ok(None),
        [mask] if mask.kind == "salamander" => {
            let (min, max) = match &mask.packet_size {
                Some(size) => packet_size(size)?,
                None => (0, 0),
            };
            if max <= 0 {
                return Ok(Some(
                    Object::new()
                        .string("type", "salamander")
                        .string("password", &mask.password),
                ));
            }
            if min <= 0 || max > 2048 {
                return Err("gecko: invalid min/max packet size".to_string());
            }
            Ok(Some(
                Object::new()
                    .string("type", "gecko")
                    .string("password", &mask.password)
                    .number("min_packet_size", min)
                    .number("max_packet_size", max),
            ))
        }
        [mask, ..] => unsupported(&mask.kind),
    }
}

/// Xray's `Int32Range`: a number, or a string of one or of two joined by a dash, in either order.
fn packet_size(value: &Value) -> Result<(i64, i64), String> {
    let invalid = || {
        Err(
            "Invalid integer range, expected either string of form \"1-2\" or plain integer."
                .to_string(),
        )
    };
    let (left, right) = match value {
        Value::Number(number) => match number.as_str().parse::<i64>() {
            Ok(number) => (number, number),
            Err(_) => return invalid(),
        },
        Value::String(text) => {
            let text = text.trim();
            // The second dash splits, so a negative bound stays whole.
            let split = text
                .char_indices()
                .skip(1)
                .find(|&(_, c)| c == '-')
                .map(|(at, _)| at);
            let parse = |part: &str| part.trim().parse::<i64>();
            match split {
                None => match parse(text) {
                    Ok(number) => (number, number),
                    Err(_) => return invalid(),
                },
                Some(at) => match (parse(&text[..at]), parse(&text[at + 1..])) {
                    (Ok(left), Ok(right)) => (left, right),
                    _ => return invalid(),
                },
            }
        }
        _ => return invalid(),
    };
    Ok((left.min(right), left.max(right)))
}

/// Hysteria 2's `obfs` block: `None` without a type.
pub fn hysteria2_obfs(kind: &str, password: &str) -> Result<Option<Object>, String> {
    match kind {
        "" => Ok(None),
        "salamander" | "gecko" => Ok(Some(
            Object::new()
                .string("type", kind)
                .string("password", password),
        )),
        _ => Err(format!("unsupported Hysteria 2 obfuscation: {kind}")),
    }
}

/// How a group a provider describes probes its members: the address, when it is one of HTTP, and
/// the interval. A group stops probing when idle for less than its interval otherwise, so a
/// long interval takes the idle time with it.
pub fn probe(url: &str, interval: &str, tolerance: i64) -> Option<Object> {
    let url = if url.starts_with("http://") || url.starts_with("https://") {
        url
    } else {
        ""
    };
    let interval = ours_codec::types::Duration::parse(interval)
        .ok()
        .filter(|interval| interval.as_nanos() > 0);
    let long = interval.is_some_and(|interval| {
        i128::from(interval.as_nanos())
            > i128::from(ours_config::defaults::GROUP_IDLE_TIMEOUT_SECS) * 1_000_000_000
    });
    let interval = interval
        .map(|interval| interval.to_string())
        .unwrap_or_default();
    let probe = Object::new()
        .string("url", url)
        .string("interval", &interval)
        .string("idle_timeout", if long { &interval } else { "" })
        .number("tolerance", tolerance.clamp(0, i64::from(u16::MAX)));
    (!probe.is_empty()).then_some(probe)
}

/// The `rank` of a group: its name alone, or with its members.
pub fn rank(name: &str, members: Object) -> Value {
    if members.is_empty() {
        Value::String(name.to_string())
    } else {
        Object::new().set(name, members.into_value()).into_value()
    }
}

/// A VLESS flow sing-box can speak. The flow is announced to the server, so a client that
/// dropped it would be answered in another framing.
/// The Shadowsocks plugin `name` as the outbound knows it, refusing what it does not build in:
/// sing-box carries `obfs-local` and `v2ray-plugin`, the latter not in its QUIC mode.
pub fn shadowsocks_plugin(name: &str, options: &str) -> Result<&'static str, String> {
    let option = |key: &str| {
        options.split(';').find_map(|pair| {
            let (name, value) = pair.split_once('=').unwrap_or((pair, "1"));
            (name.trim() == key).then(|| value.trim().to_string())
        })
    };
    match name {
        "obfs-local" | "simple-obfs" | "obfs" => match option("obfs").as_deref() {
            None | Some("http" | "tls") => Ok("obfs-local"),
            Some(mode) => Err(format!("unsupported obfs mode: {mode}")),
        },
        "v2ray-plugin" => match option("mode").as_deref() {
            None | Some("websocket") => Ok("v2ray-plugin"),
            Some(mode) => Err(format!("unsupported v2ray-plugin mode: {mode}")),
        },
        other => Err(format!("unsupported Shadowsocks plugin: {other}")),
    }
}

pub fn vless_flow(flow: &str) -> Result<String, String> {
    match flow {
        "" | "xtls-rprx-vision" => Ok(flow.to_string()),
        // Xray-core's client lets UDP to port 443 through with it and announces plain Vision.
        "xtls-rprx-vision-udp443" => Ok("xtls-rprx-vision".to_string()),
        _ => Err(format!("unsupported VLESS flow: {flow}")),
    }
}

/// Vision needs the TLS of a raw TCP connection itself, unless VLESS Encryption carries it.
pub fn check_vision(
    flow: &str,
    encryption: &str,
    tls: Option<&Object>,
    transport: Option<&Transport>,
) -> Result<(), String> {
    if flow.is_empty() || !encryption.is_empty() {
        return Ok(());
    }
    if let Some(kind) = transport.map(|transport| transport.kind) {
        return Err(format!(
            "flow {flow} does not work over the {kind} transport"
        ));
    }
    if tls.is_none() {
        return Err(format!("flow {flow} does not work without TLS"));
    }
    Ok(())
}

/// VLESS Encryption as written; any other value, which Xray-core refuses, is none.
pub fn vless_encryption(setting: &str) -> String {
    if setting.starts_with("mlkem768x25519plus.") {
        setting.to_string()
    } else {
        String::new()
    }
}

/// Drops what a QUIC handshake cannot carry: uTLS and REALITY, which Clash and Xray write next
/// to every TLS field.
pub fn quic_security(tls: &mut Object) {
    tls.remove("utls");
    tls.remove("reality");
}

/// A port hopping list, `443,20000-30000` (with `/` for `,` in some documents), as the ranges
/// sing-box takes; a single port is a range of one.
pub fn port_ranges(ports: &str) -> Vec<String> {
    ports
        .replace('/', ",")
        .split(',')
        .map(str::trim)
        .filter(|port| !port.is_empty())
        .map(|port| {
            let (start, end) = port.split_once('-').unwrap_or((port, port));
            format!("{}:{}", start.trim(), end.trim())
        })
        .collect()
}

/// A Hysteria 2 hop interval: seconds, a duration, or a range of either.
pub fn hop_interval(value: &str) -> Result<(Option<String>, Option<String>), String> {
    let value = value.trim();
    let (lower, upper) = match value.split_once('-') {
        Some((lower, upper)) => (lower, Some(upper)),
        None => (value, None),
    };
    let minimum = hop_bound(lower);
    let Some(upper) = upper else {
        return Ok((minimum.map(|(_, text)| text), None));
    };
    match (minimum, hop_bound(upper)) {
        (Some((low, low_text)), Some((high, high_text))) if low > 0 && high >= low => {
            Ok((Some(low_text), Some(high_text)))
        }
        _ => Err(format!("invalid Hysteria 2 hop interval range: {value}")),
    }
}

fn hop_bound(value: &str) -> Option<(i64, String)> {
    let value = value.trim();
    if let Ok(seconds) = value.parse::<i64>() {
        return Some((seconds * 1_000_000_000, format!("{seconds}s")));
    }
    let duration = ours_codec::types::Duration::parse(value).ok()?;
    Some((duration.as_nanos(), duration.to_string()))
}

/// A bandwidth as whole megabits per second: a bare number is Mbps, else a number and a unit as
/// in `30 Mbps`.
pub fn bandwidth_mbps(value: &str) -> i64 {
    let value = value.trim();
    if value.is_empty() {
        return 0;
    }
    if let Ok(mbps) = value.parse::<i64>() {
        return mbps;
    }
    let digits = value
        .find(|c: char| !(c.is_ascii_digit() || c == '.'))
        .unwrap_or(value.len());
    let Ok(number) = value[..digits].parse::<f64>() else {
        return 0;
    };
    let unit = value[digits..].trim();
    let bits = match unit.to_lowercase().as_str() {
        "bps" | "b" => number,
        "kbps" | "kb" | "k" => number * 1e3,
        "mbps" | "mb" | "m" => number * 1e6,
        "gbps" | "gb" | "g" => number * 1e9,
        "tbps" | "tb" | "t" => number * 1e12,
        _ => match unit {
            "KBps" => number * 8e3,
            "MBps" => number * 8e6,
            "GBps" => number * 8e9,
            _ => return 0,
        },
    };
    (bits / 1e6) as i64
}

/// Takes the early data length out of a WebSocket path, `/ws?ed=2048`: Xray and Clash strip it
/// before the request; left in the path, it asks the server for a resource it does not serve.
pub fn split_early_data(path: &str) -> (String, u32) {
    let Some((base, query)) = path.split_once('?') else {
        return (path.to_string(), 0);
    };
    let mut length = None;
    let mut kept = Vec::new();
    for pair in query.split('&') {
        match pair.strip_prefix("ed=").map(str::parse::<u32>) {
            Some(Ok(value)) if length.is_none() => length = Some(value),
            _ => kept.push(pair),
        }
    }
    match length {
        Some(length) if kept.is_empty() => (base.to_string(), length),
        Some(length) => (format!("{base}?{}", kept.join("&")), length),
        None => (path.to_string(), 0),
    }
}

/// An XHTTP leg over HTTP/3 has no TLS fingerprint: one is a Client Hello of TCP, which the TLS
/// client refuses over QUIC.
pub fn xhttp_over_quic(mut outbound: Outbound) -> Outbound {
    if !outbound
        .transport
        .as_ref()
        .is_some_and(|transport| transport.kind == "xhttp")
    {
        return outbound;
    }
    if let Some(tls) = &mut outbound.tls {
        let h3 = matches!(tls.get("alpn"), Some(Value::Array(items)) if matches!(items.as_slice(), [only] if matches!(&only.value, Value::String(protocol) if protocol == "h3")));
        if h3 && tls.get("reality").is_none() {
            tls.remove("utls");
        }
    }
    outbound
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fingerprints() {
        assert_eq!(
            utls("", "chrome", false)
                .unwrap()
                .unwrap()
                .get_str("fingerprint"),
            Some("chrome")
        );
        assert_eq!(
            utls("HelloFirefox_120", "", false)
                .unwrap()
                .unwrap()
                .get_str("fingerprint"),
            Some("firefox")
        );
        assert!(utls("unsafe", "chrome", false).unwrap().is_none());
        assert_eq!(
            utls("none", "", true)
                .unwrap()
                .unwrap()
                .get_str("fingerprint"),
            Some("chrome")
        );
        assert!(utls("weird", "", true).is_err());
    }

    #[test]
    fn masks_that_change_the_wire_are_told_from_those_that_do_not() {
        let masks = |text: &str| masks(&ours_json::parse(text.as_bytes()).unwrap().value);
        assert!(masks(r#"{"tcp": [{"type": "fragment", "settings": {"packets": "tlshello"}}], "udp": [{"type": "noise"}]}"#).unwrap().is_none());
        let obfs = masks(r#"{"udp": [{"type": "salamander", "settings": {"password": "p"}}]}"#)
            .unwrap()
            .unwrap();
        assert_eq!(
            (obfs.get_str("type"), obfs.get_str("password")),
            (Some("salamander"), Some("p"))
        );
        assert_eq!(
            masks(r#"{"tcp": [{"type": "sudoku", "settings": {"password": "p"}}]}"#).unwrap_err(),
            "Xray finalmask sudoku is not supported"
        );
        for size in [r#""1200-600""#, r#"" 600 - 1200 ""#] {
            let obfs = masks(&format!(r#"{{"udp": [{{"type": "salamander", "settings": {{"password": "p", "packetSize": {size}}}}}]}}"#)).unwrap().unwrap();
            assert_eq!(obfs.get_str("type"), Some("gecko"), "{size}");
            let gecko = Object::new()
                .string("type", "gecko")
                .string("password", "p")
                .number("min_packet_size", 600)
                .number("max_packet_size", 1200);
            assert_eq!(obfs, gecko, "{size}");
        }
        let obfs = masks(r#"{"udp": [{"type": "salamander", "settings": {"password": "p", "packetSize": 1000}}]}"#).unwrap().unwrap();
        assert_eq!(
            obfs,
            Object::new()
                .string("type", "gecko")
                .string("password", "p")
                .number("min_packet_size", 1000)
                .number("max_packet_size", 1000)
        );
        assert!(masks(r#"{"udp": [{"type": "salamander", "settings": {"password": "p", "packetSize": "0-4096"}}]}"#).is_err());
        assert!(masks(r#"{"udp": [{"type": "salamander", "settings": {"password": "p", "packetSize": "big"}}]}"#).is_err());
    }

    #[test]
    fn ranges_and_bandwidths() {
        assert_eq!(port_ranges("443,20000-30000"), ["443:443", "20000:30000"]);
        assert_eq!(bandwidth_mbps("100"), 100);
        assert_eq!(bandwidth_mbps("30 Mbps"), 30);
        assert_eq!(bandwidth_mbps("1 Gbps"), 1000);
        assert_eq!(hop_interval("30").unwrap(), (Some("30s".to_string()), None));
        assert!(hop_interval("30-10").is_err());
        assert_eq!(split_early_data("/ws?ed=2048"), ("/ws".to_string(), 2048));
        assert_eq!(
            split_early_data("/ws?a=1&ed=2048"),
            ("/ws?a=1".to_string(), 2048)
        );
    }
}
