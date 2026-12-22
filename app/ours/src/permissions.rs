//! Read-only permission hints for the user running `check`.

use ours_api::config::Config;
use ours_config::options::{DialerOptions, RouteOptions};
use ours_json::Value;

const CAP_NET_BIND_SERVICE: u64 = 1 << 10;
const CAP_NET_ADMIN: u64 = 1 << 12;
const CAP_NET_RAW: u64 = 1 << 13;

fn effective() -> Option<u64> {
    let status = std::fs::read_to_string("/proc/self/status").ok()?;
    let hex = status
        .lines()
        .find_map(|line| line.strip_prefix("CapEff:"))?;
    u64::from_str_radix(hex.trim(), 16).ok()
}

pub fn may_admin() -> bool {
    effective().is_some_and(|caps| caps & CAP_NET_ADMIN != 0)
}

pub fn warn(config: &Config) {
    let Some(caps) = effective() else { return };
    let first_port = ours_net_sys::unprivileged_port_start();
    for (tag, blocks) in &config.inbounds {
        let Some(kind) = blocks.kind() else { continue };
        let Some(Value::Object(fields)) = blocks.canonical_of(kind) else {
            continue;
        };
        // Capabilities and the port threshold in a different namespace can differ.
        if fields.iter().any(|field| {
            field.key == "listener"
                && matches!(&field.value.value, Value::Object(listener) if listener.iter().any(|field| {
                    field.key == "netns"
                        && matches!(&field.value.value, Value::String(name) if !name.is_empty())
                }))
        }) {
            continue;
        }
        if kind == "tproxy" && caps & (CAP_NET_ADMIN | CAP_NET_RAW) == 0 {
            eprintln!(
                "WARN inbound/{kind}[{tag}]: IP_TRANSPARENT needs CAP_NET_ADMIN or CAP_NET_RAW; this process has neither"
            );
        }
        if caps & CAP_NET_ADMIN == 0 {
            if kind == "tun" {
                eprintln!(
                    "WARN inbound/{kind}[{tag}]: creating the TUN device needs CAP_NET_ADMIN; this process lacks it"
                );
            }
            if fields.iter().any(|field| {
                field.key == "auto_nft" && matches!(field.value.value, Value::Object(_))
            }) {
                eprintln!(
                    "WARN inbound/{kind}[{tag}]: auto_nft needs CAP_NET_ADMIN; this process lacks it"
                );
            }
        }
        if caps & CAP_NET_BIND_SERVICE == 0
            && let Some(first) = first_port
            && let Some(port) = fields.iter().find_map(|field| match &field.value.value {
                Value::Number(port) if field.key == "listen_port" => {
                    port.as_str().parse::<u16>().ok()
                }
                _ => None,
            })
            && port != 0
            && port < first
        {
            eprintln!(
                "WARN inbound/{kind}[{tag}]: port {port} needs CAP_NET_BIND_SERVICE; this process lacks it"
            );
        }
    }
    let hint = |label: &str, interface: &str, mark: u32, netns: bool| {
        // Another namespace has interfaces of its own; ours may also create one (tun, WireGuard).
        if !interface.is_empty()
            && !netns
            && !std::path::Path::new("/sys/class/net")
                .join(interface)
                .exists()
        {
            eprintln!(
                "WARN {label}: dial.interface {interface} is not on this host; connections fail until it is"
            );
        }
        if mark != 0 && caps & (CAP_NET_ADMIN | CAP_NET_RAW) == 0 {
            eprintln!(
                "WARN {label}: dial.fwmark needs CAP_NET_ADMIN or CAP_NET_RAW; this process has neither"
            );
        }
    };
    if let Some(route) = config.sections.get::<RouteOptions>("route") {
        hint("route", &route.dial.interface, route.dial.fwmark.0, false);
    }
    for (side, entities) in [
        ("outbound", &config.outbounds),
        ("endpoint", &config.endpoints),
    ] {
        for (tag, blocks) in entities {
            let kind = blocks.kind().unwrap_or(side);
            if side == "endpoint" && kind == "wireguard" && caps & CAP_NET_ADMIN == 0 {
                eprintln!(
                    "WARN {side}/{kind}[{tag}]: creating the interface needs CAP_NET_ADMIN; this process lacks it"
                );
            }
            if let Some(dial) = blocks.get::<DialerOptions>("dial") {
                let dial = &dial.dialer;
                hint(
                    &format!("{side}/{kind}[{tag}]"),
                    &dial.bind_interface,
                    dial.routing_mark.0,
                    !dial.netns.is_empty(),
                );
            }
        }
    }
    if let Some(Value::Array(servers)) = config
        .sections
        .canonical_of("dns")
        .and_then(|dns| field(dns, "servers"))
    {
        for server in servers {
            let dial = field(&server.value, "dial");
            let of_dial = |key| text(dial.and_then(|dial| field(dial, key)));
            hint(
                &format!("dns upstream `{}`", text(field(&server.value, "tag"))),
                of_dial("interface"),
                mark(dial.and_then(|dial| field(dial, "fwmark"))),
                !of_dial("netns").is_empty(),
            );
        }
    }
}

/// A mark as `FwMark` reads it: a number, or a string in any base; 0 for none or a bad one.
fn mark(value: Option<&Value>) -> u32 {
    match value {
        Some(Value::Number(number)) => number.as_str().parse().unwrap_or(0),
        Some(Value::String(text)) => {
            ours_codec::strconv::parse_uint(text, 0, 32).map_or(0, |mark| mark as u32)
        }
        _ => 0,
    }
}

fn field<'a>(value: &'a Value, key: &str) -> Option<&'a Value> {
    match value {
        Value::Object(fields) => fields
            .iter()
            .find(|field| field.key == key)
            .map(|field| &field.value.value),
        _ => None,
    }
}

fn text(value: Option<&Value>) -> &str {
    match value {
        Some(Value::String(text)) => text,
        _ => "",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_mark_is_read_in_every_form_it_is_written() {
        for (written, expected) in [
            ("100", 100),
            ("\"0x64\"", 100),
            ("\"100\"", 100),
            ("\"0o144\"", 100),
            ("\"x\"", 0),
            ("null", 0),
        ] {
            let value = ours_json::parse(written.as_bytes()).unwrap().value;
            assert_eq!(mark(Some(&value)), expected, "{written}");
        }
    }
}
