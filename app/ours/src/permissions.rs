//! Read-only permission hints for the user running `check`.

use ours_api::config::Config;
use ours_config::options::DialerOptions;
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
    for (tag, blocks) in &config.outbounds {
        let Some(dial) = blocks.get::<DialerOptions>("dial") else {
            continue;
        };
        let kind = blocks.kind().unwrap_or("outbound");
        let interface = &dial.dialer.bind_interface;
        // Another namespace has interfaces of its own; ours may also create one (tun, WireGuard).
        if !interface.is_empty()
            && dial.dialer.netns.is_empty()
            && !std::path::Path::new("/sys/class/net")
                .join(interface)
                .exists()
        {
            eprintln!(
                "WARN outbound/{kind}[{tag}]: dial.interface {interface} is not on this host; connections fail until it is"
            );
        }
        if dial.dialer.routing_mark.0 != 0 && caps & (CAP_NET_ADMIN | CAP_NET_RAW) == 0 {
            eprintln!(
                "WARN outbound/{kind}[{tag}]: dial.fwmark needs CAP_NET_ADMIN or CAP_NET_RAW; this process has neither"
            );
        }
    }
}
